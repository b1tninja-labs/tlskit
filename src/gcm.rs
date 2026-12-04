//! AES-GCM authenticated encryption (NIST SP 800-38D), with 96-bit nonces and 128-bit tags, as TLS uses it
//! (the `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` of RFC 5116 sections 5.1 and 5.2).
//!
//! # Limits enforced
//!
//! SP 800-38D section 5.2.1.1 bounds the plaintext at `2^39 - 256` bits, that is `2^36 - 32` bytes, and the AAD at
//! `2^64 - 1` bits. RFC 5116 section 5.1 states `P_MAX = 2^36 - 31`; this crate applies the tighter NIST figure.
//! The IV is exactly 12 bytes (the length SP 800-38D recommends restricting to), the tag exactly 16 bytes.
//! The specification contains no "all-zero" rejection rule that applies to this profile; the only failure
//! outcome of decryption is `FAIL` on a tag mismatch, here [`Error::Invalid`].
//!
//! # Side channels
//!
//! The AES layer is the bitsliced constant-time implementation of [`crate::aes`], run four counter blocks at a
//! time. GHASH multiplies in GF(2^128) with 64-bit carry-less products built from integer multiplications over
//! operands masked to every fourth bit (so the partial sums cannot carry into each other), as in `BearSSL`'s
//! `ghash_ctmul64`: Karatsuba over 64-bit halves, bit reversal for the high half, a fixed shift-and-xor reduction.
//! Multiplication instructions are assumed to take operand-independent time (true of the 64-bit multipliers of
//! current x86-64 and `AArch64` cores; not guaranteed by Rust). There is no table indexed by the hash subkey `H`,
//! no branch on key, data or tag bits. The tag comparison is constant time.
//! The nonce must never repeat under one key; this type cannot enforce it (SP 800-38D section 8).

use crate::{aead::Aead, aes::Aes, ct, error::Error};

/// The GCM tag length used here.
pub const TAG_LEN: usize = 16;
/// The GCM nonce (IV) length used here.
pub const NONCE_LEN: usize = 12;
/// Maximum plaintext length in bytes: `2^36 - 32` (SP 800-38D section 5.2.1.1).
pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;
/// Maximum AAD length in bytes (`2^64 - 1` bits, rounded down to whole bytes, never reachable by a slice).
pub const MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// The low 64 bits of the carry-less product of `x` and `y`, by integer multiplication over operands split into
/// four interleaved sets of bits (each set has 16 bits spaced 4 apart, so a column sum never carries into the
/// next kept bit).
fn clmul_low(x: u64, y: u64) -> u64 {
    const M: [u64; 4] = [
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
        0x4444_4444_4444_4444,
        0x8888_8888_8888_8888,
    ];
    let xs = [x & M[0], x & M[1], x & M[2], x & M[3]];
    let ys = [y & M[0], y & M[1], y & M[2], y & M[3]];
    let mut out = 0u64;
    for k in 0..4 {
        let mut z = 0u64;
        for i in 0..4 {
            z ^= xs[i].wrapping_mul(ys[(k + 4 - i) % 4]);
        }
        out |= z & M[k];
    }
    out
}

/// The full 128-bit carry-less product of two 64-bit values. The high half is the bit-reversed low half of the
/// product of the bit-reversed operands.
fn clmul(x: u64, y: u64) -> u128 {
    let lo = clmul_low(x, y);
    let hi = clmul_low(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (u128::from(hi) << 64) | u128::from(lo)
}

/// Low and high 64-bit halves.
fn halves(x: u128) -> (u64, u64) {
    let b = x.to_le_bytes();
    let (lo, hi) = b.split_at(8);
    (
        u64::from_le_bytes(lo.try_into().unwrap_or([0; 8])),
        u64::from_le_bytes(hi.try_into().unwrap_or([0; 8])),
    )
}

/// Multiplication in GF(2^128) of two blocks in the *reflected* representation (`u128::from_be_bytes` of the block,
/// then `reverse_bits`, so that the coefficient of `x^i` is bit `i`): a carry-less product, Karatsuba over 64-bit
/// halves, and reduction modulo `x^128 + x^7 + x^2 + x + 1` (SP 800-38D section 6.3).
fn gf_mul(a: u128, b: u128) -> u128 {
    let (a0, a1) = halves(a);
    let (b0, b1) = halves(b);
    let lo = clmul(a0, b0);
    let hi = clmul(a1, b1);
    let mid = clmul(a0 ^ a1, b0 ^ b1) ^ lo ^ hi;
    let p_lo = lo ^ (mid << 64);
    let p_hi = hi ^ (mid >> 64);
    // x^128 = x^7 + x^2 + x + 1: fold the high half in, then the few bits that overflowed.
    let fold = p_hi ^ (p_hi << 1) ^ (p_hi << 2) ^ (p_hi << 7);
    let over = (p_hi >> 127) ^ (p_hi >> 126) ^ (p_hi >> 121);
    p_lo ^ fold ^ over ^ (over << 1) ^ (over << 2) ^ (over << 7)
}

/// A block as the reflected field element.
fn to_field(block: u128) -> u128 {
    block.reverse_bits()
}

struct Ghash {
    h: u128,
    y: u128,
}

impl Ghash {
    const fn new(h: u128) -> Self {
        Self { h, y: 0 }
    }

    /// Absorbs `data`, zero-padded to a whole block at its end.
    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            self.y = gf_mul(self.y ^ to_field(u128::from_be_bytes(block)), self.h);
        }
    }

    fn finish(mut self, aad_len: u64, ct_len: u64) -> u128 {
        let lens = (u128::from(aad_len) * 8) << 64 | (u128::from(ct_len) * 8);
        self.y = gf_mul(self.y ^ to_field(lens), self.h);
        to_field(self.y)
    }
}

/// AES-GCM over any AES key size, shared by the typed wrappers.
struct Gcm {
    aes: Aes,
    h: u128,
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Gcm {
    fn new(key: &[u8]) -> Result<Self, Error> {
        let aes = Aes::new(key)?;
        let mut zero = [0u8; 16];
        aes.encrypt_block(&mut zero);
        let h = to_field(u128::from_be_bytes(zero));
        ct::zeroize(&mut zero);
        Ok(Self { aes, h })
    }

    fn check(nonce: &[u8], aad: &[u8], data: &[u8], tag_len: usize) -> Result<(), Error> {
        if nonce.len() != NONCE_LEN {
            return Err(Error::Invalid("GCM nonce must be 12 bytes"));
        }
        if tag_len != TAG_LEN {
            return Err(Error::Invalid("GCM tag must be 16 bytes"));
        }
        if len_u64(data.len()) > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("GCM plaintext"));
        }
        if len_u64(aad.len()) > MAX_AAD_LEN {
            return Err(Error::TooLong("GCM additional data"));
        }
        Ok(())
    }

    /// `GCTR` from the counter block after J0, i.e. starting at inc32(J0); four blocks per AES pass.
    fn ctr_xor(&self, nonce: &[u8], data: &mut [u8]) {
        let mut ctr = 2u32;
        for group in data.chunks_mut(64) {
            let mut blocks = [[0u8; 16]; 4];
            let n = group.len().div_ceil(16);
            for block in &mut blocks[..n] {
                block[..12].copy_from_slice(nonce);
                block[12..].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            self.aes.encrypt_blocks(&mut blocks[..n]);
            for (d, k) in group.iter_mut().zip(blocks.iter().flatten()) {
                *d ^= k;
            }
            for block in &mut blocks {
                ct::zeroize(block);
            }
        }
    }

    fn tag(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut gh = Ghash::new(self.h);
        gh.update_padded(aad);
        gh.update_padded(ct);
        let s = gh.finish(len_u64(aad.len()), len_u64(ct.len()));
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        self.aes.encrypt_block(&mut j0);
        (s ^ u128::from_be_bytes(j0)).to_be_bytes()
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]) -> Result<(), Error> {
        Self::check(nonce, aad, data, tag.len())?;
        self.ctr_xor(nonce, data);
        tag.copy_from_slice(&self.tag(nonce, aad, data));
        Ok(())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> Result<(), Error> {
        Self::check(nonce, aad, data, tag.len())?;
        let expected = ct::Secret::new(self.tag(nonce, aad, data));
        if !ct::eq(&*expected, tag) {
            return Err(Error::Invalid("authentication failed"));
        }
        drop(expected);
        self.ctr_xor(nonce, data);
        Ok(())
    }
}

impl Drop for Gcm {
    fn drop(&mut self) {
        self.h = 0;
        core::hint::black_box(&self.h);
    }
}

macro_rules! gcm_type {
    ($(#[$doc:meta])* $name:ident, $key_len:expr) => {
        $(#[$doc])*
        pub struct $name(Gcm);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "{ key: <redacted> }"))
            }
        }

        impl $name {
            /// The key length in bytes.
            pub const KEY_LEN: usize = $key_len;

            /// Builds the cipher from `key`.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] unless `key` has exactly [`Self::KEY_LEN`] bytes.
            pub fn new(key: &[u8]) -> Result<Self, Error> {
                if key.len() != Self::KEY_LEN {
                    return Err(Error::Invalid("AEAD key length"));
                }
                Gcm::new(key).map(Self)
            }
        }

        impl Aead for $name {
            fn key_len(&self) -> usize {
                Self::KEY_LEN
            }
            fn nonce_len(&self) -> usize {
                NONCE_LEN
            }
            fn tag_len(&self) -> usize {
                TAG_LEN
            }
            fn seal_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                self.0.seal(nonce, aad, data, tag)
            }
            fn open_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &[u8],
            ) -> Result<(), Error> {
                self.0.open(nonce, aad, data, tag)
            }
        }
    };
}

gcm_type!(
    /// AES-128-GCM (`AEAD_AES_128_GCM`).
    Aes128Gcm,
    16
);
gcm_type!(
    /// AES-256-GCM (`AEAD_AES_256_GCM`).
    Aes256Gcm,
    32
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The recomputed tag (valid for the supplied data) is wiped after the comparison, on both outcomes.
    #[test]
    fn open_wipes_the_expected_tag() {
        let g = Aes128Gcm::new(&[3u8; 16]).unwrap();
        let (nonce, mut data, mut tag) = ([1u8; 12], *b"some plaintext!!", [0u8; 16]);
        g.seal_detached(&nonce, b"aad", &mut data, &mut tag)
            .unwrap();
        let mut bad = tag;
        bad[0] ^= 1;
        let before = ct::observe::nonzero_drops();
        assert!(
            g.open_detached(&nonce, b"aad", &mut data.clone(), &bad)
                .is_err()
        );
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
        g.open_detached(&nonce, b"aad", &mut data, &tag).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 2);
        assert_eq!(&data, b"some plaintext!!");
    }

    #[test]
    fn gf_mul_identity_and_zero() {
        // The multiplicative identity (the polynomial 1) is the lowest bit of the reflected representation.
        let one = 1u128;
        let x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        assert_eq!(gf_mul(x, one), x);
        assert_eq!(gf_mul(one, x), x);
        assert_eq!(gf_mul(x, 0), 0);
    }

    #[test]
    fn clmul_matches_shift_and_xor() {
        let vals = [
            0u64,
            1,
            u64::MAX,
            0x8000_0000_0000_0001,
            0x0123_4567_89ab_cdef,
            0xdead_beef_f00d_cafe,
        ];
        for &x in &vals {
            for &y in &vals {
                let mut want = 0u128;
                for i in 0..64 {
                    if (y >> i) & 1 == 1 {
                        want ^= u128::from(x) << i;
                    }
                }
                assert_eq!(clmul(x, y), want, "{x:#x} * {y:#x}");
            }
        }
    }
}
