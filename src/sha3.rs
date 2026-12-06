//! SHA-3 and the SHAKE extendable-output functions (FIPS 202): KECCAK-p[1600, 24], the sponge, SHA3-224, SHA3-256,
//! SHA3-384, SHA3-512, SHAKE128 and SHAKE256.
//!
//! Everything is read from FIPS 202 (`docs/notes/sha3.md`): the lane layout of section 3.1.2, the five step mappings of
//! sections 3.2.1 to 3.2.5, KECCAK-p[b, nr] of section 3.3 (Algorithm 7, here with `nr = 24`, which is `KECCAK-f[1600]`),
//! the sponge of section 4 (Algorithm 8), pad10*1 of section 5.1 (Algorithm 9) and the suffixes of section 6 with the
//! padded bytes of Appendix B.2, Table 6. The round constants (Algorithms 5 and 6) and the rotation offsets (Algorithm 2,
//! Table 2) are not typed in: `ROUND_CONSTANTS` and `RHO_OFFSETS` are evaluated at compile time from the standard's own
//! generators, and a test compares the offsets with Table 2.
//!
//! # API
//!
//! * [`Sha3_224`], [`Sha3_256`], [`Sha3_384`], [`Sha3_512`]: `new`, `update`, `finalize`, with one-shot
//!   [`sha3_224`], [`sha3_256`], [`sha3_384`], [`sha3_512`]. They deliberately do not implement [`crate::hash::Hash`]:
//!   that trait's [`MAX_BLOCK_LEN`](crate::hash::MAX_BLOCK_LEN) is 128 and the rate of SHA3-224 is 144 octets.
//! * [`Shake128`] and [`Shake256`]: `new`, `absorb`, [`finalize_xof`](Shake128::finalize_xof) giving an [`Xof`], whose
//!   [`squeeze`](Xof::squeeze) may be called any number of times with any lengths (the concatenation of the outputs
//!   is the one long output), with one-shot [`shake128`] and [`shake256`]. ML-KEM (FIPS 203) and ML-DSA (FIPS 204)
//!   use exactly this incremental interface.
//!
//! Not provided: `cSHAKE`, `KMAC`, `TupleHash`, `ParallelHash` (SP 800-185), and bit-granular input (every message here is a
//! whole number of octets, the byte-aligned case of Table 6).
//!
//! # Constant time and secrets
//!
//! The permutation is XOR, AND, NOT and fixed rotations of 64-bit lanes with loop bounds and indices that do not depend
//! on the data; the only data-dependent control flow is the position within the rate block and the input and output
//! lengths, which are public. The sponge holds secrets in ML-KEM and ML-DSA (seeds, keys), so every state is overwritten
//! on drop (best effort, [`ct`]), `Debug` prints no state, and a squeezed [`Xof`] is wiped like a hash.

use crate::ct;
use core::fmt;

/// The number of rounds of KECCAK-f[1600]: `nr = 24`, `12 + 2l` with `l = 6` (section 3.3, Algorithm 7).
const ROUNDS: usize = 24;

/// `rc(t)` of Algorithm 5: the output bit of the degree-8 linear feedback shift register after `t mod 255` steps.
///
/// `R` is the 8-bit string with `R[0]` the leftmost; step 3 prepends a 0 (so `R` is 9 bits), XORs `R[8]` into `R[0]`,
/// `R[4]`, `R[5]` and `R[6]`, and truncates to 8 bits.
const fn rc(step: usize) -> bool {
    let step = step % 255;
    if step == 0 {
        return true;
    }
    let mut reg = [false; 8];
    reg[0] = true;
    let mut count = 1;
    while count <= step {
        let mut wide = [false; 9];
        let mut k = 0usize;
        while k < 8 {
            wide[k + 1] = reg[k];
            k += 1;
        }
        let top = wide[8];
        wide[0] ^= top;
        wide[4] ^= top;
        wide[5] ^= top;
        wide[6] ^= top;
        let mut k = 0usize;
        while k < 8 {
            reg[k] = wide[k];
            k += 1;
        }
        count += 1;
    }
    reg[0]
}

/// The 24 round constants of ι (Algorithm 6, `w = 64`, `l = 6`): for round `ir`, bit `2^j - 1` of the lane is
/// `rc(j + 7 ir)` for `j` from 0 to 6 and every other bit is 0.
const fn build_round_constants() -> [u64; ROUNDS] {
    let mut out = [0u64; ROUNDS];
    let mut ir = 0;
    while ir < ROUNDS {
        let mut j = 0;
        while j <= 6 {
            if rc(j + 7 * ir) {
                out[ir] |= 1u64 << ((1usize << j) - 1);
            }
            j += 1;
        }
        ir += 1;
    }
    out
}

/// The ρ offsets by lane index `x + 5 y` (Algorithm 2): lane (0, 0) is not rotated; starting at `(x, y) = (1, 0)`, step `t`
/// from 0 to 23 rotates lane `(x, y)` by `(t + 1)(t + 2) / 2 mod 64` and moves to `(y, (2x + 3y) mod 5)`.
#[allow(clippy::cast_possible_truncation)] // the offset is reduced mod 64 first
const fn build_rho_offsets() -> [u32; 25] {
    let mut out = [0u32; 25];
    let (mut x, mut y) = (1usize, 0usize);
    let mut t = 0usize;
    while t < 24 {
        out[x + 5 * y] = (((t + 1) * (t + 2) / 2) % 64) as u32;
        let ny = (2 * x + 3 * y) % 5;
        x = y;
        y = ny;
        t += 1;
    }
    out
}

/// The round constants, from Algorithms 5 and 6.
const ROUND_CONSTANTS: [u64; ROUNDS] = build_round_constants();

/// The rotation offsets, from Algorithm 2 (compare Table 2).
const RHO_OFFSETS: [u32; 25] = build_rho_offsets();

/// KECCAK-f[1600] = KECCAK-p[1600, 24] on the state as 25 lanes, lane `x + 5 y` being `A[x, y, *]` with bit `z` of the lane
/// the bit `64 (5 y + x) + z` of the string (section 3.1.2): the lanes are the string read in 64-bit little-endian words.
fn keccak_f(a: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        // θ (Algorithm 1): C[x] is the parity of column x, D[x] = C[x-1] ^ rot(C[x+1], 1).
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ (Algorithm 2) and π (Algorithm 3): A'[x, y] = rot(A[(x + 3y) mod 5, x], offset of that lane).
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let src = (x + 3 * y) % 5 + 5 * x;
                b[x + 5 * y] = a[src].rotate_left(RHO_OFFSETS[src]);
            }
        }
        // χ (Algorithm 4): A'[x] = B[x] ^ (!B[x+1] & B[x+2]) within each row.
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // ι (Algorithm 6).
        a[0] ^= rc;
    }
}

/// The sponge of Algorithm 8 over KECCAK-f[1600], absorbing and squeezing whole octets.
///
/// `pos` is the number of octets of the current rate block already used (absorbed, or squeezed once `squeezing`).
/// `pos < rate` while absorbing. The state is permuted when a block fills, not before the next octet is needed, so a
/// squeeze of exactly `rate` octets does no extra permutation.
#[derive(Clone)]
struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

impl Sponge {
    const fn new(rate: usize) -> Self {
        Self {
            state: [0; 25],
            rate,
            pos: 0,
        }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let room = self.rate - self.pos;
            let n = room.min(data.len());
            let (head, rest) = data.split_at(n);
            self.xor_in(head);
            self.pos += n;
            data = rest;
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// XOR `data` into the state at octet offset `self.pos` (`data` does not cross the end of the rate block).
    fn xor_in(&mut self, data: &[u8]) {
        let mut pos = self.pos;
        let mut rest = data;
        // Whole lanes when aligned.
        while pos % 8 == 0 && rest.len() >= 8 {
            let (w, tail) = rest.split_at(8);
            let mut lane = [0u8; 8];
            lane.copy_from_slice(w);
            self.state[pos / 8] ^= u64::from_le_bytes(lane);
            pos += 8;
            rest = tail;
        }
        for &byte in rest {
            self.state[pos / 8] ^= u64::from(byte) << (8 * (pos % 8));
            pos += 1;
        }
    }

    /// pad10*1 with the domain suffix, as bytes (Table 6): XOR `suffix` at `pos` and `0x80` at `rate - 1` (the same octet when
    /// `q = 1`, giving 0x86 or 0x9F), permute, and start squeezing at the beginning of the block.
    fn finish(&mut self, suffix: u8) {
        self.state[self.pos / 8] ^= u64::from(suffix) << (8 * (self.pos % 8));
        let last = self.rate - 1;
        self.state[last / 8] ^= 0x80u64 << (8 * (last % 8));
        keccak_f(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
            let n = (self.rate - self.pos).min(out.len());
            let (head, rest) = out.split_at_mut(n);
            for (i, o) in head.iter_mut().enumerate() {
                let p = self.pos + i;
                *o = self.state[p / 8].to_le_bytes()[p % 8];
            }
            self.pos += n;
            out = rest;
        }
    }
}

impl Sponge {
    /// Overwrite the state and the position with zeros, best effort.
    fn wipe(&mut self) {
        ct::zeroize_u64(&mut self.state);
        self.pos = 0;
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The domain suffix and padding start of the SHA-3 hash functions: the bits `01` then the first `1` of pad10*1, as the
/// byte `0x06` (Table 6).
const SUFFIX_SHA3: u8 = 0x06;

/// The same for SHAKE: the bits `1111` then the first `1` of pad10*1, as the byte `0x1F` (Table 6).
const SUFFIX_SHAKE: u8 = 0x1F;

macro_rules! sha3_hash {
    ($(#[$doc:meta])* $name:ident, $oneshot:ident, $out:expr, $rate:expr) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name {
            sponge: Sponge,
        }

        impl $name {
            /// The digest length in octets.
            pub const OUTPUT_LEN: usize = $out;
            /// The rate (block size) in octets, `200 - 2 * OUTPUT_LEN`.
            pub const RATE: usize = $rate;

            /// A fresh state.
            #[must_use]
            pub const fn new() -> Self {
                Self { sponge: Sponge::new($rate) }
            }

            /// Absorb `data`.
            pub fn update(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            /// Pad, permute and return the digest.
            #[must_use]
            pub fn finalize(mut self) -> [u8; $out] {
                self.sponge.finish(SUFFIX_SHA3);
                let mut out = [0u8; $out];
                self.sponge.squeeze(&mut out);
                out
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

        /// The digest of `data` in one call.
        #[must_use]
        pub fn $oneshot(data: &[u8]) -> [u8; $out] {
            let mut h = $name::new();
            h.update(data);
            h.finalize()
        }
    };
}

sha3_hash!(
    /// SHA3-224: `KECCAK[448](M || 01, 224)`, rate 144 octets (section 6.1).
    Sha3_224,
    sha3_224,
    28,
    144
);
sha3_hash!(
    /// SHA3-256: `KECCAK[512](M || 01, 256)`, rate 136 octets (section 6.1).
    Sha3_256,
    sha3_256,
    32,
    136
);
sha3_hash!(
    /// SHA3-384: `KECCAK[768](M || 01, 384)`, rate 104 octets (section 6.1).
    Sha3_384,
    sha3_384,
    48,
    104
);
sha3_hash!(
    /// SHA3-512: `KECCAK[1024](M || 01, 512)`, rate 72 octets (section 6.1).
    Sha3_512,
    sha3_512,
    64,
    72
);

/// The output side of SHAKE128 or SHAKE256 after [`Shake128::finalize_xof`] or [`Shake256::finalize_xof`].
///
/// [`squeeze`](Xof::squeeze) can be called repeatedly; the octets it returns, concatenated, are the prefix of the
/// unbounded output `SHAKE(M, d)` for every `d` (section 4, Algorithm 8, steps 8 to 10).
#[derive(Clone)]
pub struct Xof {
    sponge: Sponge,
}

impl Xof {
    /// Fill `out` with the next octets of the output (nothing is produced for an empty slice).
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

impl fmt::Debug for Xof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Xof { .. }")
    }
}

macro_rules! shake {
    ($(#[$doc:meta])* $name:ident, $oneshot:ident, $rate:expr) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name {
            sponge: Sponge,
        }

        impl $name {
            /// The rate (block size) in octets, `200 - 2 * (security strength / 8)`.
            pub const RATE: usize = $rate;

            /// A fresh state.
            #[must_use]
            pub const fn new() -> Self {
                Self { sponge: Sponge::new($rate) }
            }

            /// Absorb `data`.
            pub fn absorb(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            /// Pad with the SHAKE suffix, permute, and return the output side.
            #[must_use]
            pub fn finalize_xof(mut self) -> Xof {
                self.sponge.finish(SUFFIX_SHAKE);
                Xof { sponge: self.sponge.clone() }
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

        /// `SHAKE(data, out.len() octets)` in one call.
        pub fn $oneshot(data: &[u8], out: &mut [u8]) {
            let mut h = $name::new();
            h.absorb(data);
            h.finalize_xof().squeeze(out);
        }
    };
}

shake!(
    /// SHAKE128: `KECCAK[256](M || 1111, d)`, rate 168 octets (section 6.2).
    Shake128,
    shake128,
    168
);
shake!(
    /// SHAKE256: `KECCAK[512](M || 1111, d)`, rate 136 octets (section 6.2).
    Shake256,
    shake256,
    136
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rho_offsets_are_table_2() {
        // Table 2 of FIPS 202, rows y, columns x = 3, 4, 0, 1, 2, as printed; the lane index is x + 5 y.
        let rows: [(usize, [u32; 5]); 5] = [
            (2, [153, 231, 3, 10, 171]),
            (1, [55, 276, 36, 300, 6]),
            (0, [28, 91, 0, 1, 190]),
            (4, [120, 78, 210, 66, 253]),
            (3, [21, 136, 105, 45, 15]),
        ];
        for (y, offs) in rows {
            for (k, off) in offs.into_iter().enumerate() {
                let x = (3 + k) % 5;
                assert_eq!(RHO_OFFSETS[x + 5 * y], off % 64, "lane ({x}, {y})");
            }
        }
    }

    #[test]
    fn wipe_clears_the_state() {
        // Dropping calls `wipe` (not observable from safe Rust after the drop); this pins what it does.
        let mut s = Sponge::new(136);
        s.absorb(&[0xa5; 100]);
        assert!(s.state.iter().any(|&l| l != 0) && s.pos == 100);
        s.wipe();
        assert!(s.state.iter().all(|&l| l == 0) && s.pos == 0);
    }

    #[test]
    fn round_constants_are_the_standards_generator() {
        // rc(0) = 1 by step 1 of Algorithm 5; round 0 sets only bit 0 (j = 0 gives bit 2^0 - 1).
        assert!(rc(0));
        assert_eq!(ROUND_CONSTANTS[0], 1);
        // Every constant has bits only at positions 2^j - 1 (Algorithm 6, step 3).
        let allowed: u64 = (0..7).fold(0, |m, j| m | 1u64 << ((1usize << j) - 1));
        for c in ROUND_CONSTANTS {
            assert_eq!(c & !allowed, 0);
        }
        // The register has period 255 (Algorithm 5 reduces t mod 255).
        assert_eq!(rc(255 + 5), rc(5));
    }
}
