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
//! The AES layer is the computed-S-box implementation of [`crate::aes`]. GHASH is the bit-serial multiplication of
//! SP 800-38D section 6.3 evaluated with masks: no table indexed by the hash subkey `H`, no branch on key,
//! data or tag bits. It is slow (128 iterations per block). The tag comparison is constant time.
//! The nonce must never repeat under one key; this type cannot enforce it (SP 800-38D section 8).

use crate::{aead::Aead, aes::Aes, ctutil, error::Error};

/// The GCM tag length used here.
pub const TAG_LEN: usize = 16;
/// The GCM nonce (IV) length used here.
pub const NONCE_LEN: usize = 12;
/// Maximum plaintext length in bytes: `2^36 - 32` (SP 800-38D section 5.2.1.1).
pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;
/// Maximum AAD length in bytes (`2^64 - 1` bits, rounded down to whole bytes, never reachable by a slice).
pub const MAX_AAD_LEN: u64 = (1 << 61) - 1;

const R: u128 = 0xe1 << 120;

/// Multiplication in GF(2^128) with the GCM bit order (SP 800-38D section 6.3), branch free.
fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (R & 0u128.wrapping_sub(lsb));
    }
    z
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
            self.y = gf_mul(self.y ^ u128::from_be_bytes(block), self.h);
        }
    }

    fn finish(mut self, aad_len: u64, ct_len: u64) -> u128 {
        let lens = (u128::from(aad_len) * 8) << 64 | (u128::from(ct_len) * 8);
        self.y = gf_mul(self.y ^ lens, self.h);
        self.y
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
        let h = u128::from_be_bytes(zero);
        ctutil::wipe(&mut zero);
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

    /// `GCTR` from the counter block after J0, i.e. starting at inc32(J0).
    fn ctr_xor(&self, nonce: &[u8], data: &mut [u8]) {
        let mut ctr = 2u32;
        for chunk in data.chunks_mut(16) {
            let mut block = [0u8; 16];
            block[..12].copy_from_slice(nonce);
            block[12..].copy_from_slice(&ctr.to_be_bytes());
            self.aes.encrypt_block(&mut block);
            for (d, k) in chunk.iter_mut().zip(&block) {
                *d ^= k;
            }
            ctutil::wipe(&mut block);
            ctr = ctr.wrapping_add(1);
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
        let expected = self.tag(nonce, aad, data);
        if !ctutil::ct_eq(&expected, tag) {
            return Err(Error::Invalid("authentication failed"));
        }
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

    #[test]
    fn gf_mul_identity_and_zero() {
        // The multiplicative identity of the GCM bit order is the block 0x80 00..00.
        let one = 1u128 << 127;
        let x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        assert_eq!(gf_mul(x, one), x);
        assert_eq!(gf_mul(one, x), x);
        assert_eq!(gf_mul(x, 0), 0);
    }
}
