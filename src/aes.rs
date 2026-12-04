//! AES-128, AES-192 and AES-256 block encryption and decryption (FIPS 197).
//!
//! # How the cipher is computed
//!
//! There is no table in this file. The cipher is *bitsliced*: four blocks (64 state bytes) are held as eight
//! `u64` bit planes, plane `b` carrying bit `b` of every state byte, so one machine instruction advances 64 bytes.
//! `SubBytes` is evaluated from its definition in FIPS 197 section 5.1.1 on those planes: the multiplicative
//! inverse in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (as `x^254` by an addition chain of four bitsliced field
//! multiplications and a few GF(2)-linear squarings, with `0` mapping to `0`), followed by the affine
//! transformation with constant `0x63`; the inverse S-box applies the inverse affine map first. `ShiftRows`,
//! `MixColumns` and their inverses are masks, shifts and XORs on the planes. A single block occupies one of the
//! four slots, so single-block calls cost as much as four; callers with many blocks (CTR in GCM, CBC decryption)
//! use [`Aes::encrypt_blocks`] and [`Aes::decrypt_blocks`] to fill all four slots.
//!
//! # Side channels
//!
//! [`BACKEND`] names the stance: [`Backend::BitslicedConstantTime`]. No memory address and no branch depends on
//! a key byte or a state byte (the only branches are on public loop counters, the public round count and
//! compile-time constant matrices), so the classic cache-timing attacks on table-driven AES (Bernstein, Osvik
//! et al.) do not apply to this code. The key schedule uses the same S-box on the same planes. Whether the
//! *compiler* preserves the constant-time shape of the integer operations cannot be guaranteed from safe Rust;
//! that residual risk is not measured here.

use crate::{ct, error::Error};

/// The AES block length in bytes.
pub const BLOCK_LEN: usize = 16;

/// How the cipher is implemented, for callers that must state a side-channel position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    /// The S-box is computed arithmetically in GF(2^8) on bit planes (four blocks at a time); there is no
    /// secret-indexed table lookup and no secret-dependent branch. Slower than a hardware instruction, much
    /// faster than a per-byte computation.
    BitslicedConstantTime,
}

/// The backend this crate uses for AES.
pub const BACKEND: Backend = Backend::BitslicedConstantTime;

/// Eight bit planes: plane `b` holds bit `b` of 64 state bytes, byte `p` at bit position `p`.
type Planes = [u64; 8];

/// Blocks processed per bitsliced pass.
const LANES: usize = 4;

// ------------------------------------------------------------------------------------------ constants

/// Doubling in GF(2^8), branch free (used for round constants and the constant matrices).
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}

/// Multiplication in GF(2^8), branch free (constants only).
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    r
}

/// Matrix of `x -> x^(2^k)`, which is GF(2)-linear: entry `b` is the image of the basis element `1 << b`.
const fn square_matrix(k: u32) -> [u8; 8] {
    let mut mat = [0u8; 8];
    let mut bit = 0;
    while bit < 8 {
        let mut val = 1u8 << bit;
        let mut n = 0;
        while n < k {
            val = gmul(val, val);
            n += 1;
        }
        mat[bit] = val;
        bit += 1;
    }
    mat
}

const SQ1: [u8; 8] = square_matrix(1);
const SQ2: [u8; 8] = square_matrix(2);
const SQ4: [u8; 8] = square_matrix(4);

const REP: u64 = 0x0101_0101_0101_0101 * 0x11;

/// Bits of a 64-bit lane whose state index is in row `r` and column in `c_lo..c_hi` (index `r + 4c` in each block).
const fn pos_mask(r: usize, c_lo: usize, c_hi: usize) -> u64 {
    let mut m = 0u64;
    let mut p = 0;
    while p < 64 {
        let c = (p % 16) / 4;
        if p % 4 == r && c >= c_lo && c < c_hi {
            m |= 1 << p;
        }
        p += 1;
    }
    m
}

// ------------------------------------------------------------------------------------ bit plane helpers

/// Transposes an 8x8 bit matrix held row-major in a `u64` (bit `j` of byte `i` goes to bit `i` of byte `j`).
const fn transpose8(mut x: u64) -> u64 {
    let t = (x ^ (x >> 7)) & 0x00AA_00AA_00AA_00AA;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_CCCC_0000_CCCC;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_F0F0_F0F0;
    x ^ t ^ (t << 28)
}

/// 64 bytes to eight planes.
fn pack(bytes: &[u8; 64]) -> Planes {
    let mut q = [0u64; 8];
    for (j, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut w = [0u8; 8];
        w.copy_from_slice(chunk);
        let t = transpose8(u64::from_le_bytes(w));
        for (b, plane) in q.iter_mut().enumerate() {
            *plane |= ((t >> (8 * b)) & 0xff) << (8 * j);
        }
    }
    q
}

/// Eight planes to 64 bytes.
fn unpack(q: &Planes, out: &mut [u8; 64]) {
    for (j, chunk) in out.chunks_exact_mut(8).enumerate() {
        let mut t = 0u64;
        for (b, plane) in q.iter().enumerate() {
            t |= ((plane >> (8 * j)) & 0xff) << (8 * b);
        }
        chunk.copy_from_slice(&transpose8(t).to_le_bytes());
    }
}

/// Applies the GF(2)-linear map with the given matrix to the planes.
fn linear(m: [u8; 8], x: &Planes) -> Planes {
    let mut out = [0u64; 8];
    for (b, plane) in x.iter().enumerate() {
        for (j, o) in out.iter_mut().enumerate() {
            // `m` is a compile-time constant, so this branch is on public data and is unrolled away.
            if (m[b] >> j) & 1 == 1 {
                *o ^= plane;
            }
        }
    }
    out
}

/// Bitsliced multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`.
fn mul(a: &Planes, b: &Planes) -> Planes {
    let mut c = [0u64; 15];
    for (i, ai) in a.iter().enumerate() {
        for (j, bj) in b.iter().enumerate() {
            c[i + j] ^= ai & bj;
        }
    }
    for k in (8..15).rev() {
        let t = c[k];
        c[k - 8] ^= t;
        c[k - 7] ^= t;
        c[k - 5] ^= t;
        c[k - 4] ^= t;
    }
    let mut out = [0u64; 8];
    out.copy_from_slice(&c[..8]);
    out
}

/// `x^254` on the planes, which is the inverse for non-zero `x` and `0` for zero.
fn invert(x: &Planes) -> Planes {
    let x2 = linear(SQ1, x);
    let x3 = mul(&x2, x);
    let x12 = linear(SQ2, &x3);
    let x15 = mul(&x12, &x3);
    let x14 = mul(&x12, &x2);
    let x240 = linear(SQ4, &x15);
    mul(&x240, &x14)
}

/// The forward S-box on every byte of the planes.
fn sub_bytes(q: &mut Planes) {
    let i = invert(q);
    for (j, o) in q.iter_mut().enumerate() {
        // Affine map: bit j is i_j ^ i_(j-1) ^ i_(j-2) ^ i_(j-3) ^ i_(j-4) ^ c_j, with c = 0x63.
        let mut v = i[j] ^ i[(j + 7) % 8] ^ i[(j + 6) % 8] ^ i[(j + 5) % 8] ^ i[(j + 4) % 8];
        if (0x63u8 >> j) & 1 == 1 {
            v = !v;
        }
        *o = v;
    }
}

/// The inverse S-box on every byte of the planes.
fn inv_sub_bytes(q: &mut Planes) {
    let mut t = [0u64; 8];
    for (j, o) in t.iter_mut().enumerate() {
        // Inverse affine map: bit j is s_(j-1) ^ s_(j-3) ^ s_(j-6) ^ d_j, with d = 0x05.
        let mut v = q[(j + 7) % 8] ^ q[(j + 5) % 8] ^ q[(j + 2) % 8];
        if (0x05u8 >> j) & 1 == 1 {
            v = !v;
        }
        *o = v;
    }
    *q = invert(&t);
}

// State layout: byte `r + 4*c` is row `r`, column `c`, which is the input byte order of FIPS 197 section 3.4.
// Block `n` of the four occupies bit positions `16n .. 16n + 15` of every plane.

fn shift_rows(q: &mut Planes) {
    const KEEP: [(u64, u64); 4] = [
        (pos_mask(0, 0, 4), 0),
        (pos_mask(1, 0, 3), pos_mask(1, 3, 4)),
        (pos_mask(2, 0, 2), pos_mask(2, 2, 4)),
        (pos_mask(3, 0, 1), pos_mask(3, 1, 4)),
    ];
    for plane in q.iter_mut() {
        let x = *plane;
        let mut out = 0u64;
        for (r, (lo, hi)) in KEEP.iter().enumerate() {
            let row = x & pos_mask(r, 0, 4);
            out |= ((row >> (4 * r)) & lo) | ((row << (16 - 4 * r)) & hi);
        }
        *plane = out;
    }
}

fn inv_shift_rows(q: &mut Planes) {
    const KEEP: [(u64, u64); 4] = [
        (pos_mask(0, 0, 4), 0),
        (pos_mask(1, 1, 4), pos_mask(1, 0, 1)),
        (pos_mask(2, 2, 4), pos_mask(2, 0, 2)),
        (pos_mask(3, 3, 4), pos_mask(3, 0, 3)),
    ];
    for plane in q.iter_mut() {
        let x = *plane;
        let mut out = 0u64;
        for (r, (lo, hi)) in KEEP.iter().enumerate() {
            let row = x & pos_mask(r, 0, 4);
            out |= ((row << (4 * r)) & lo) | ((row >> (16 - 4 * r)) & hi);
        }
        *plane = out;
    }
}

/// Rotates the four rows of every column so that row `r` receives row `(r + k) % 4` (`k` in 1..=3).
fn rows_up(x: u64, k: u32) -> u64 {
    let low_rows = ((1u64 << (4 - k)) - 1) * REP;
    let high_rows = (0xf * REP) ^ low_rows;
    ((x >> k) & low_rows) | ((x << (4 - k)) & high_rows)
}

/// Multiplication by `x` of every byte, on planes.
fn xtime_planes(t: &Planes) -> Planes {
    [
        t[7],
        t[0] ^ t[7],
        t[1],
        t[2] ^ t[7],
        t[3] ^ t[7],
        t[4],
        t[5],
        t[6],
    ]
}

fn mix_columns(q: &mut Planes) {
    let mut a1 = [0u64; 8];
    let mut a2 = [0u64; 8];
    let mut a3 = [0u64; 8];
    let mut t = [0u64; 8];
    for b in 0..8 {
        a1[b] = rows_up(q[b], 1);
        a2[b] = rows_up(q[b], 2);
        a3[b] = rows_up(q[b], 3);
        t[b] = q[b] ^ a1[b];
    }
    let xt = xtime_planes(&t);
    for b in 0..8 {
        q[b] = xt[b] ^ a1[b] ^ a2[b] ^ a3[b];
    }
}

fn inv_mix_columns(q: &mut Planes) {
    // InvMixColumns = MixColumns after a[r] ^= 4 * (a[r] ^ a[r + 2]) in GF(2^8), the standard factorisation.
    let mut t = [0u64; 8];
    for b in 0..8 {
        t[b] = q[b] ^ rows_up(q[b], 2);
    }
    let t = xtime_planes(&xtime_planes(&t));
    for b in 0..8 {
        q[b] ^= t[b];
    }
    mix_columns(q);
}

fn add_round_key(q: &mut Planes, rk: &Planes) {
    for (a, b) in q.iter_mut().zip(rk) {
        *a ^= b;
    }
}

/// Substitutes four bytes through the S-box (key schedule).
fn sub_word(w: [u8; 4]) -> [u8; 4] {
    let mut buf = [0u8; 64];
    buf[..4].copy_from_slice(&w);
    let mut q = pack(&buf);
    sub_bytes(&mut q);
    unpack(&q, &mut buf);
    let mut out = [0u8; 4];
    out.copy_from_slice(&buf[..4]);
    ct::zeroize(&mut buf);
    ct::zeroize_u64(&mut q);
    out
}

/// An expanded AES key. The key schedule is wiped on drop (best effort, see `ct::zeroize`).
pub struct Aes {
    /// Round keys as bit planes, the 16-byte key repeated in all four lanes.
    round_keys: [Planes; 15],
    rounds: usize,
}

impl core::fmt::Debug for Aes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Aes{{ rounds: {}, key: <redacted> }}", self.rounds)
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            ct::zeroize_u64(rk);
        }
    }
}

impl Aes {
    /// Expands `key`, which must be 16, 24 or 32 bytes (FIPS 197 section 5.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other key length.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err(Error::Invalid("AES key length")),
        };
        let rounds = nk + 6;
        let words = 4 * (rounds + 1);
        let mut w = [[0u8; 4]; 60];
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            w[i].copy_from_slice(chunk);
        }
        let mut rcon = 1u8;
        for i in nk..words {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t.rotate_left(1);
                t = sub_word(t);
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = sub_word(t);
            }
            let prev = w[i - nk];
            for j in 0..4 {
                w[i][j] = prev[j] ^ t[j];
            }
        }
        let mut round_keys = [[0u64; 8]; 15];
        for (r, planes) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            let mut rk = [0u8; 64];
            for c in 0..4 {
                for lane in 0..LANES {
                    rk[16 * lane + 4 * c..16 * lane + 4 * c + 4].copy_from_slice(&w[4 * r + c]);
                }
            }
            *planes = pack(&rk);
            ct::zeroize(&mut rk);
        }
        for word in &mut w {
            ct::zeroize(word);
        }
        Ok(Self { round_keys, rounds })
    }

    /// The key length in bytes this schedule was built from.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        (self.rounds - 6) * 4
    }

    fn encrypt_planes(&self, q: &mut Planes) {
        add_round_key(q, &self.round_keys[0]);
        for rk in &self.round_keys[1..self.rounds] {
            sub_bytes(q);
            shift_rows(q);
            mix_columns(q);
            add_round_key(q, rk);
        }
        sub_bytes(q);
        shift_rows(q);
        add_round_key(q, &self.round_keys[self.rounds]);
    }

    fn decrypt_planes(&self, q: &mut Planes) {
        add_round_key(q, &self.round_keys[self.rounds]);
        for r in (1..self.rounds).rev() {
            inv_shift_rows(q);
            inv_sub_bytes(q);
            add_round_key(q, &self.round_keys[r]);
            inv_mix_columns(q);
        }
        inv_shift_rows(q);
        inv_sub_bytes(q);
        add_round_key(q, &self.round_keys[0]);
    }

    /// Runs `f` over `blocks` four at a time; a short final group is padded with zero blocks.
    fn run(&self, blocks: &mut [[u8; 16]], f: fn(&Self, &mut Planes)) {
        for group in blocks.chunks_mut(LANES) {
            let mut buf = [0u8; 64];
            for (slot, block) in buf.chunks_exact_mut(16).zip(group.iter()) {
                slot.copy_from_slice(block);
            }
            let mut q = pack(&buf);
            f(self, &mut q);
            unpack(&q, &mut buf);
            for (block, slot) in group.iter_mut().zip(buf.chunks_exact(16)) {
                block.copy_from_slice(slot);
            }
            ct::zeroize(&mut buf);
            ct::zeroize_u64(&mut q);
        }
    }

    /// Encrypts every block of `blocks` in place, four per bitsliced pass (the fast path for many blocks).
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        self.run(blocks, Self::encrypt_planes);
    }

    /// Decrypts every block of `blocks` in place, four per bitsliced pass (the fast path for many blocks).
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        self.run(blocks, Self::decrypt_planes);
    }

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.encrypt_blocks(core::slice::from_mut(block));
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.decrypt_blocks(core::slice::from_mut(block));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The S-box (or its inverse) of every byte value, through the bitsliced code.
    fn sbox_table(inverse: bool) -> [u8; 256] {
        let mut out = [0u8; 256];
        for (n, chunk) in out.chunks_exact_mut(64).enumerate() {
            let mut buf = [0u8; 64];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = u8::try_from(64 * n + i).unwrap();
            }
            let mut q = pack(&buf);
            if inverse {
                inv_sub_bytes(&mut q);
            } else {
                sub_bytes(&mut q);
            }
            unpack(&q, &mut buf);
            chunk.copy_from_slice(&buf);
        }
        out
    }

    fn sub_byte(x: u8) -> u8 {
        sbox_table(false)[usize::from(x)]
    }

    fn inv_sub_byte(x: u8) -> u8 {
        sbox_table(true)[usize::from(x)]
    }

    #[test]
    fn pack_unpack_round_trip_and_plane_layout() {
        let mut buf = [0u8; 64];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from(i * 37 % 251).unwrap();
        }
        let q = pack(&buf);
        for (p, byte) in buf.iter().enumerate() {
            for (b, plane) in q.iter().enumerate() {
                assert_eq!((plane >> p) & 1, u64::from((byte >> b) & 1));
            }
        }
        let mut back = [0u8; 64];
        unpack(&q, &mut back);
        assert_eq!(back, buf);
    }

    #[test]
    fn sbox_is_a_permutation_and_inverts() {
        let mut seen = [false; 256];
        for x in 0..=255u8 {
            let s = sub_byte(x);
            assert!(!seen[usize::from(s)], "S-box value repeated");
            seen[usize::from(s)] = true;
            assert_eq!(inv_sub_byte(s), x);
        }
    }

    #[test]
    fn sbox_spot_values_from_fips_197() {
        // FIPS 197 section 5.1.1 worked example: S(0x53) = 0xed; the first S-box entry is 0x63.
        assert_eq!(sub_byte(0x53), 0xed);
        assert_eq!(sub_byte(0x00), 0x63);
        assert_eq!(sub_byte(0x01), 0x7c);
        assert_eq!(sub_byte(0xff), 0x16);
    }

    #[test]
    fn sbox_matches_fips_197_table_4() {
        let rows = [
            "63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76",
            "ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0",
            "b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15",
            "04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75",
            "09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84",
            "53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf",
            "d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8",
            "51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2",
            "cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73",
            "60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db",
            "e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79",
            "e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08",
            "ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a",
            "70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e",
            "e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df",
            "8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16",
        ];
        for (hi, row) in rows.iter().enumerate() {
            for (lo, hex) in row.split(' ').enumerate() {
                let want = u8::from_str_radix(hex, 16).unwrap();
                let x = u8::try_from(hi * 16 + lo).unwrap();
                assert_eq!(sub_byte(x), want, "S({x:#04x})");
                assert_eq!(inv_sub_byte(want), x, "inverse S({want:#04x})");
            }
        }
    }

    #[test]
    fn gf_multiplication_worked_example() {
        // FIPS 197 (2023) section 4.2, Eq. 4.7: {57} . {13} = {fe}. {57} . {83} = {c1} is not in that text (section 4.1 has {57} xor {83} = {d4}); the {c1} product is unverified.

        assert_eq!(gmul(0x57, 0x83), 0xc1);
        assert_eq!(gmul(0x57, 0x13), 0xfe);
    }

    #[test]
    fn rejects_bad_key_lengths() {
        for n in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
            assert!(Aes::new(&[0u8; 64][..n]).is_err(), "length {n}");
        }
    }
}
