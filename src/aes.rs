//! AES-128, AES-192 and AES-256 block encryption and decryption (FIPS 197).
//!
//! # How the S-box is obtained
//!
//! There is no table in this file. `SubBytes` is evaluated from its definition in FIPS 197 section 5.1.1:
//! the multiplicative inverse in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (computed as `x^254`, with
//! `0` mapping to `0`), followed by the affine transformation with constant `0x63`. The inverse S-box
//! applies the inverse affine transformation and then the same inversion. `MixColumns` and its inverse are
//! built from the `xtime` doubling with masks rather than branches.
//!
//! # Side channels
//!
//! [`BACKEND`] names the stance: [`Backend::ComputedConstantTime`]. No memory address and no branch depends on
//! a key byte or a state byte, so the classic cache-timing attacks on table-driven AES (Bernstein, Osvik et al.)
//! do not apply to this code. The price is speed (roughly a thousand operations per byte). Whether the *compiler*
//! preserves the constant-time shape of the integer operations cannot be guaranteed from safe Rust; that
//! residual risk is not measured here.

use crate::{ct, error::Error};

/// The AES block length in bytes.
pub const BLOCK_LEN: usize = 16;

/// How the cipher is implemented, for callers that must state a side-channel position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    /// The S-box is computed arithmetically in GF(2^8); there is no secret-indexed table lookup and no
    /// secret-dependent branch. Slower than a table implementation.
    ComputedConstantTime,
}

/// The backend this crate uses for AES.
pub const BACKEND: Backend = Backend::ComputedConstantTime;

/// Doubling in GF(2^8), branch free.
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}

/// Multiplication in GF(2^8), branch free.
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

/// Multiplicative inverse as `x^254`; maps `0` to `0`.
const fn ginv(x: u8) -> u8 {
    let x2 = gmul(x, x);
    let mut r = x2;
    let mut s = x2;
    let mut i = 0;
    while i < 6 {
        s = gmul(s, s);
        r = gmul(r, s);
        i += 1;
    }
    r
}

/// The AES S-box of one byte, computed.
const fn sub_byte(x: u8) -> u8 {
    let i = ginv(x);
    i ^ i.rotate_left(1) ^ i.rotate_left(2) ^ i.rotate_left(3) ^ i.rotate_left(4) ^ 0x63
}

/// The inverse S-box of one byte, computed.
const fn inv_sub_byte(s: u8) -> u8 {
    ginv(s.rotate_left(1) ^ s.rotate_left(3) ^ s.rotate_left(6) ^ 0x05)
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = sub_byte(*b);
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = inv_sub_byte(*b);
    }
}

// State layout: byte `r + 4*c` is row `r`, column `c`, which is the input byte order of FIPS 197 section 3.4.
fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[r + 4 * ((c + r) % 4)] = t[r + 4 * c];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for col in s.chunks_exact_mut(4) {
        let (a0, a1, a2, a3) = (col[0], col[1], col[2], col[3]);
        col[0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        col[1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        col[2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        col[3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

/// Multiples of `a` by 9, 11, 13 and 14 (the `InvMixColumns` coefficients).
fn inv_coeffs(a: u8) -> (u8, u8, u8, u8) {
    let x2 = xtime(a);
    let x4 = xtime(x2);
    let x8 = xtime(x4);
    (x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for col in s.chunks_exact_mut(4) {
        let (n0, n1, n2, n3) = (
            inv_coeffs(col[0]),
            inv_coeffs(col[1]),
            inv_coeffs(col[2]),
            inv_coeffs(col[3]),
        );
        col[0] = n0.3 ^ n1.1 ^ n2.2 ^ n3.0;
        col[1] = n0.0 ^ n1.3 ^ n2.1 ^ n3.2;
        col[2] = n0.2 ^ n1.0 ^ n2.3 ^ n3.1;
        col[3] = n0.1 ^ n1.2 ^ n2.0 ^ n3.3;
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for (a, b) in s.iter_mut().zip(rk) {
        *a ^= b;
    }
}

/// An expanded AES key. The key schedule is wiped on drop (best effort, see `ct::zeroize`).
pub struct Aes {
    round_keys: [[u8; 16]; 15],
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
            ct::zeroize(rk);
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
                for b in &mut t {
                    *b = sub_byte(*b);
                }
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                for b in &mut t {
                    *b = sub_byte(*b);
                }
            }
            let prev = w[i - nk];
            for j in 0..4 {
                w[i][j] = prev[j] ^ t[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 15];
        for (r, rk) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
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

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0]);
        for rk in &self.round_keys[1..self.rounds] {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, rk);
        }
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[self.rounds]);
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[self.rounds]);
        for r in (1..self.rounds).rev() {
            inv_shift_rows(block);
            inv_sub_bytes(block);
            add_round_key(block, &self.round_keys[r]);
            inv_mix_columns(block);
        }
        inv_shift_rows(block);
        inv_sub_bytes(block);
        add_round_key(block, &self.round_keys[0]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
