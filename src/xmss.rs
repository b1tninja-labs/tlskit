//! XMSS and XMSS^MT hash-based signatures (RFC 8391: WOTS+, XMSS, XMSS^MT) with the parameter sets of NIST SP 800-208,
//! in the shape CNSA 2.0 allows them: signing firmware and software.
//!
//! This part of the module is **verification**: `WOTS_pkFromSig` (RFC 8391 Algorithm 6), `ltree` (Algorithm 8),
//! `XMSS_rootFromSig` (Algorithm 13), `XMSS_verify` (Algorithm 14) and `XMSSMT_verify` (Algorithm 17), for every
//! parameter set of RFC 8391 section 5 (SHA2-256, SHA2-512, SHAKE128 with 256 output bits, SHAKE256 with 512) and of
//! SP 800-208 section 5 (SHA-256/192, SHAKE256/256, SHAKE256/192). **SP 800-208 approves only the SHA2-256, SHA-256/192,
//! SHAKE256/256 and SHAKE256/192 sets** (its footnote 5); the SHA2-512 and SHAKE128 and SHAKE256-512 sets of RFC 8391 are
//! verified here for completeness and are not CNSA 2.0 material: check [`XmssParams::sp800_208_approved`] when policy
//! matters. The identifiers are the numbers of RFC 8391 section 8 and SP 800-208 Tables 12 to 17
//! (`docs/notes/lms-xmss.md`).
//!
//! # API for firmware verification
//!
//! * [`verify`] and [`verify_mt`]: `verify(public_key, message, signature)`. The public key is `OID || root || SEED`
//!   (RFC 8391 sections 4.1.7 and 4.2.2; RFC 9802 carries it as is in a `SubjectPublicKeyInfo`); the OID names the
//!   parameter set. XMSS and XMSS^MT identifiers overlap numerically, so the caller says which scheme the key is
//!   (the X.509 algorithm identifier does).
//! * [`Verifier`]: the streaming form, as in [`crate::lms`]: the message is hashed last (`H_msg`), so it can be fed in
//!   pieces and need not be in memory.
//! * [`xmss_params`] and [`xmssmt_params`]: the parameter tables.
//!
//! Nothing here panics on any input; a modified signature is never accepted.
//!
//! # Constant time
//!
//! Verification handles public data only (key, message, signature), so variable time is acceptable; the final
//! comparison uses [`ct::eq`] anyway. Signing is in the second part of this module.

#![allow(
    clippy::cast_possible_truncation,
    reason = "every cast is of a counter or index bounded by a parameter set (at most 2^60 leaves, 131 chains, 64 octets)"
)]

use crate::ct;
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::sha2::{Sha256, Sha512};
use crate::sha3::{Shake128, Shake256};
use core::fmt;

/// The largest `n` of any parameter set.
pub const MAX_N: usize = 64;
/// The number of WOTS+ chains for `n = 64`: `len = 2 n + 3`.
const MAX_LEN: usize = 131;
/// The Winternitz parameter of every defined parameter set (`w = 16`, four bits per digit).
const W: u32 = 16;

/// A node value or hash output: the first `n` octets are the value, the rest is zero.
type Node = [u8; MAX_N];

/// The hash family of a parameter set, which fixes `n`, the padding length of the keyed functions and the primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// SHA2-256, `n = 32`, padding `toByte(x, 32)` (RFC 8391 section 5.1).
    Sha256,
    /// SHA2-512, `n = 64`, padding `toByte(x, 64)`.
    Sha512,
    /// SHAKE128 with 256 output bits, `n = 32`, padding `toByte(x, 32)`.
    Shake128,
    /// SHAKE256 with 512 output bits, `n = 64`, padding `toByte(x, 64)`.
    Shake256N64,
    /// SHA-256 truncated to 192 bits, `n = 24`, padding `toByte(x, 4)` (SP 800-208 section 5.2).
    Sha256Trunc192,
    /// SHAKE256 with 256 output bits, `n = 32`, padding `toByte(x, 32)` (SP 800-208 section 5.3).
    Shake256N32,
    /// SHAKE256 with 192 output bits, `n = 24`, padding `toByte(x, 4)` (SP 800-208 section 5.4).
    Shake256N24,
}

impl Family {
    /// The hash output length `n` in octets.
    #[must_use]
    pub const fn n(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake128 | Self::Shake256N32 => 32,
            Self::Sha512 | Self::Shake256N64 => 64,
            Self::Sha256Trunc192 | Self::Shake256N24 => 24,
        }
    }

    /// The length of the padding `toByte(x, pad)` in front of the key of every keyed function.
    const fn pad(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake128 | Self::Shake256N32 => 32,
            Self::Sha512 | Self::Shake256N64 => 64,
            Self::Sha256Trunc192 | Self::Shake256N24 => 4,
        }
    }

    /// True for the families SP 800-208 approves (footnote 5 of section 5 excludes SHA2-512, SHAKE128 and SHAKE256-512).
    #[must_use]
    pub const fn sp800_208_approved(self) -> bool {
        matches!(
            self,
            Self::Sha256 | Self::Sha256Trunc192 | Self::Shake256N32 | Self::Shake256N24
        )
    }
}

/// One XMSS or XMSS^MT parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmssParams {
    /// The numeric identifier (the `OID` of a public key).
    pub oid: u32,
    /// The name, such as `XMSS-SHA2_10_256` or `XMSSMT-SHA2_20/2_256`.
    pub name: &'static str,
    /// The hash family.
    pub family: Family,
    /// `n`, the hash output length in octets.
    pub n: usize,
    /// The total tree height `h`.
    pub h: u32,
    /// The number of tree layers `d` (1 for XMSS).
    pub d: u32,
    /// `len`, the number of WOTS+ chains: `len_1 + len_2 = 2 n + 3` for `w = 16`.
    pub len: usize,
}

impl XmssParams {
    /// The length of the public key `OID || root || SEED`.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        4 + 2 * self.n
    }

    /// The number of octets of the leaf index in a signature: 4 for XMSS and `ceil(h / 8)` for XMSS^MT.
    #[must_use]
    pub const fn index_len(&self) -> usize {
        if self.d == 1 {
            4
        } else {
            (self.h as usize).div_ceil(8)
        }
    }

    /// The signature length: `4 + n + (len + h) n` for XMSS, `ceil(h / 8) + n + (h + d len) n` for XMSS^MT.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        self.index_len() + self.n + (self.h as usize + self.d as usize * self.len) * self.n
    }

    /// True when SP 800-208 approves the parameter set (see [`Family::sp800_208_approved`]).
    #[must_use]
    pub const fn sp800_208_approved(&self) -> bool {
        self.family.sp800_208_approved()
    }

    /// The height of one tree, `h / d`.
    #[must_use]
    pub const fn tree_height(&self) -> u32 {
        self.h / self.d
    }
}

const fn params(oid: u32, name: &'static str, family: Family, h: u32, d: u32) -> XmssParams {
    let n = family.n();
    // len_1 = ceil(8 n / lg w) = 2 n; len_2 = floor(lg(len_1 (w - 1)) / lg w) + 1 (RFC 8391 section 3.1.1)
    let len1 = (2 * n) as u32;
    let top = len1 * (W - 1);
    let len2 = top.ilog2() / 4 + 1;
    XmssParams {
        oid,
        name,
        family,
        n,
        h,
        d,
        len: (len1 + len2) as usize,
    }
}

/// The XMSS parameter sets: RFC 8391 Table 7 (identifiers 1 to 12) and SP 800-208 Tables 12, 14 and 16 (13 to 21).
pub const XMSS_PARAMS: [XmssParams; 21] = [
    params(0x01, "XMSS-SHA2_10_256", Family::Sha256, 10, 1),
    params(0x02, "XMSS-SHA2_16_256", Family::Sha256, 16, 1),
    params(0x03, "XMSS-SHA2_20_256", Family::Sha256, 20, 1),
    params(0x04, "XMSS-SHA2_10_512", Family::Sha512, 10, 1),
    params(0x05, "XMSS-SHA2_16_512", Family::Sha512, 16, 1),
    params(0x06, "XMSS-SHA2_20_512", Family::Sha512, 20, 1),
    params(0x07, "XMSS-SHAKE_10_256", Family::Shake128, 10, 1),
    params(0x08, "XMSS-SHAKE_16_256", Family::Shake128, 16, 1),
    params(0x09, "XMSS-SHAKE_20_256", Family::Shake128, 20, 1),
    params(0x0A, "XMSS-SHAKE_10_512", Family::Shake256N64, 10, 1),
    params(0x0B, "XMSS-SHAKE_16_512", Family::Shake256N64, 16, 1),
    params(0x0C, "XMSS-SHAKE_20_512", Family::Shake256N64, 20, 1),
    params(0x0D, "XMSS-SHA2_10_192", Family::Sha256Trunc192, 10, 1),
    params(0x0E, "XMSS-SHA2_16_192", Family::Sha256Trunc192, 16, 1),
    params(0x0F, "XMSS-SHA2_20_192", Family::Sha256Trunc192, 20, 1),
    params(0x10, "XMSS-SHAKE256_10_256", Family::Shake256N32, 10, 1),
    params(0x11, "XMSS-SHAKE256_16_256", Family::Shake256N32, 16, 1),
    params(0x12, "XMSS-SHAKE256_20_256", Family::Shake256N32, 20, 1),
    params(0x13, "XMSS-SHAKE256_10_192", Family::Shake256N24, 10, 1),
    params(0x14, "XMSS-SHAKE256_16_192", Family::Shake256N24, 16, 1),
    params(0x15, "XMSS-SHAKE256_20_192", Family::Shake256N24, 20, 1),
];

/// The XMSS^MT parameter sets: RFC 8391 Table 8 (identifiers 1 to 32) and SP 800-208 Tables 13, 15 and 17 (33 to 56).
pub const XMSSMT_PARAMS: [XmssParams; 56] = [
    params(0x01, "XMSSMT-SHA2_20/2_256", Family::Sha256, 20, 2),
    params(0x02, "XMSSMT-SHA2_20/4_256", Family::Sha256, 20, 4),
    params(0x03, "XMSSMT-SHA2_40/2_256", Family::Sha256, 40, 2),
    params(0x04, "XMSSMT-SHA2_40/4_256", Family::Sha256, 40, 4),
    params(0x05, "XMSSMT-SHA2_40/8_256", Family::Sha256, 40, 8),
    params(0x06, "XMSSMT-SHA2_60/3_256", Family::Sha256, 60, 3),
    params(0x07, "XMSSMT-SHA2_60/6_256", Family::Sha256, 60, 6),
    params(0x08, "XMSSMT-SHA2_60/12_256", Family::Sha256, 60, 12),
    params(0x09, "XMSSMT-SHA2_20/2_512", Family::Sha512, 20, 2),
    params(0x0A, "XMSSMT-SHA2_20/4_512", Family::Sha512, 20, 4),
    params(0x0B, "XMSSMT-SHA2_40/2_512", Family::Sha512, 40, 2),
    params(0x0C, "XMSSMT-SHA2_40/4_512", Family::Sha512, 40, 4),
    params(0x0D, "XMSSMT-SHA2_40/8_512", Family::Sha512, 40, 8),
    params(0x0E, "XMSSMT-SHA2_60/3_512", Family::Sha512, 60, 3),
    params(0x0F, "XMSSMT-SHA2_60/6_512", Family::Sha512, 60, 6),
    params(0x10, "XMSSMT-SHA2_60/12_512", Family::Sha512, 60, 12),
    params(0x11, "XMSSMT-SHAKE_20/2_256", Family::Shake128, 20, 2),
    params(0x12, "XMSSMT-SHAKE_20/4_256", Family::Shake128, 20, 4),
    params(0x13, "XMSSMT-SHAKE_40/2_256", Family::Shake128, 40, 2),
    params(0x14, "XMSSMT-SHAKE_40/4_256", Family::Shake128, 40, 4),
    params(0x15, "XMSSMT-SHAKE_40/8_256", Family::Shake128, 40, 8),
    params(0x16, "XMSSMT-SHAKE_60/3_256", Family::Shake128, 60, 3),
    params(0x17, "XMSSMT-SHAKE_60/6_256", Family::Shake128, 60, 6),
    params(0x18, "XMSSMT-SHAKE_60/12_256", Family::Shake128, 60, 12),
    params(0x19, "XMSSMT-SHAKE_20/2_512", Family::Shake256N64, 20, 2),
    params(0x1A, "XMSSMT-SHAKE_20/4_512", Family::Shake256N64, 20, 4),
    params(0x1B, "XMSSMT-SHAKE_40/2_512", Family::Shake256N64, 40, 2),
    params(0x1C, "XMSSMT-SHAKE_40/4_512", Family::Shake256N64, 40, 4),
    params(0x1D, "XMSSMT-SHAKE_40/8_512", Family::Shake256N64, 40, 8),
    params(0x1E, "XMSSMT-SHAKE_60/3_512", Family::Shake256N64, 60, 3),
    params(0x1F, "XMSSMT-SHAKE_60/6_512", Family::Shake256N64, 60, 6),
    params(0x20, "XMSSMT-SHAKE_60/12_512", Family::Shake256N64, 60, 12),
    params(0x21, "XMSSMT-SHA2_20/2_192", Family::Sha256Trunc192, 20, 2),
    params(0x22, "XMSSMT-SHA2_20/4_192", Family::Sha256Trunc192, 20, 4),
    params(0x23, "XMSSMT-SHA2_40/2_192", Family::Sha256Trunc192, 40, 2),
    params(0x24, "XMSSMT-SHA2_40/4_192", Family::Sha256Trunc192, 40, 4),
    params(0x25, "XMSSMT-SHA2_40/8_192", Family::Sha256Trunc192, 40, 8),
    params(0x26, "XMSSMT-SHA2_60/3_192", Family::Sha256Trunc192, 60, 3),
    params(0x27, "XMSSMT-SHA2_60/6_192", Family::Sha256Trunc192, 60, 6),
    params(
        0x28,
        "XMSSMT-SHA2_60/12_192",
        Family::Sha256Trunc192,
        60,
        12,
    ),
    params(0x29, "XMSSMT-SHAKE256_20/2_256", Family::Shake256N32, 20, 2),
    params(0x2A, "XMSSMT-SHAKE256_20/4_256", Family::Shake256N32, 20, 4),
    params(0x2B, "XMSSMT-SHAKE256_40/2_256", Family::Shake256N32, 40, 2),
    params(0x2C, "XMSSMT-SHAKE256_40/4_256", Family::Shake256N32, 40, 4),
    params(0x2D, "XMSSMT-SHAKE256_40/8_256", Family::Shake256N32, 40, 8),
    params(0x2E, "XMSSMT-SHAKE256_60/3_256", Family::Shake256N32, 60, 3),
    params(0x2F, "XMSSMT-SHAKE256_60/6_256", Family::Shake256N32, 60, 6),
    params(
        0x30,
        "XMSSMT-SHAKE256_60/12_256",
        Family::Shake256N32,
        60,
        12,
    ),
    params(0x31, "XMSSMT-SHAKE256_20/2_192", Family::Shake256N24, 20, 2),
    params(0x32, "XMSSMT-SHAKE256_20/4_192", Family::Shake256N24, 20, 4),
    params(0x33, "XMSSMT-SHAKE256_40/2_192", Family::Shake256N24, 40, 2),
    params(0x34, "XMSSMT-SHAKE256_40/4_192", Family::Shake256N24, 40, 4),
    params(0x35, "XMSSMT-SHAKE256_40/8_192", Family::Shake256N24, 40, 8),
    params(0x36, "XMSSMT-SHAKE256_60/3_192", Family::Shake256N24, 60, 3),
    params(0x37, "XMSSMT-SHAKE256_60/6_192", Family::Shake256N24, 60, 6),
    params(
        0x38,
        "XMSSMT-SHAKE256_60/12_192",
        Family::Shake256N24,
        60,
        12,
    ),
];

/// The XMSS parameter set with this identifier, if one is assigned.
#[must_use]
pub fn xmss_params(oid: u32) -> Option<&'static XmssParams> {
    XMSS_PARAMS.iter().find(|p| p.oid == oid)
}

/// The XMSS^MT parameter set with this identifier, if one is assigned.
#[must_use]
pub fn xmssmt_params(oid: u32) -> Option<&'static XmssParams> {
    XMSSMT_PARAMS.iter().find(|p| p.oid == oid)
}

// ---------------------------------------------------------------------------------------------------------------------
// the keyed hash functions F, H, H_msg, PRF (RFC 8391 section 5.1, SP 800-208 section 5)

const TWEAK_F: u8 = 0;
const TWEAK_H: u8 = 1;
const TWEAK_HMSG: u8 = 2;
const TWEAK_PRF: u8 = 3;
const TWEAK_PRFKEYGEN: u8 = 4;

/// The keyed functions of a parameter set: `Hash(toByte(x, pad) || KEY || M)` with `x` the number of the function
/// (RFC 8391 section 5.1, SP 800-208 section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyedFunction {
    /// `F`, the WOTS+ chaining function, `x = 0`: `n`-octet key, `n`-octet message.
    F,
    /// `H`, the tree hash, `x = 1`: `n`-octet key, `2 n`-octet message.
    H,
    /// `H_msg`, the randomized message hash, `x = 2`: `3 n`-octet key, any message.
    HMsg,
    /// `PRF`, the address and bitmask generator, `x = 3`: `n`-octet key, 32-octet message.
    Prf,
    /// `PRFkeygen` of SP 800-208, the WOTS+ secret generator, `x = 4`: `n`-octet key.
    PrfKeygen,
}

impl KeyedFunction {
    /// The number `x` that goes into the padding.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::F => TWEAK_F,
            Self::H => TWEAK_H,
            Self::HMsg => TWEAK_HMSG,
            Self::Prf => TWEAK_PRF,
            Self::PrfKeygen => TWEAK_PRFKEYGEN,
        }
    }
}

/// One of the keyed functions of `family`, in one call: `Hash(toByte(x, pad) || key || message)` truncated to the `n` octets
/// of the family. A building block for tests and for callers that implement the schemes' own pseudocode.
#[must_use]
pub fn keyed_hash(
    family: Family,
    function: KeyedFunction,
    key: &[u8],
    message: &[u8],
) -> alloc::vec::Vec<u8> {
    let mut h = KeyedHash::new(family, function.number(), key);
    h.update(message);
    h.finish()[..family.n()].to_vec()
}

enum Engine {
    Sha256(Sha256),
    Sha512(Sha512),
    Shake128(Shake128),
    Shake256(Shake256),
}

/// An incremental `Hash(toByte(tweak, pad) || KEY || M)` of the family, finishing to `n` octets.
struct KeyedHash {
    engine: Engine,
    n: usize,
}

impl KeyedHash {
    /// Start `Hash(toByte(tweak, pad) || key ...)`.
    fn new(family: Family, tweak: u8, key: &[u8]) -> Self {
        let engine = match family {
            Family::Sha256 | Family::Sha256Trunc192 => Engine::Sha256(Sha256::new()),
            Family::Sha512 => Engine::Sha512(Sha512::new()),
            Family::Shake128 => Engine::Shake128(Shake128::new()),
            Family::Shake256N64 | Family::Shake256N32 | Family::Shake256N24 => {
                Engine::Shake256(Shake256::new())
            }
        };
        let mut h = Self {
            engine,
            n: family.n(),
        };
        let mut pad = [0u8; MAX_N];
        let pad_len = family.pad();
        pad[pad_len - 1] = tweak;
        h.update(&pad[..pad_len]);
        h.update(key);
        h
    }

    fn update(&mut self, data: &[u8]) -> &mut Self {
        match &mut self.engine {
            Engine::Sha256(h) => h.update(data),
            Engine::Sha512(h) => h.update(data),
            Engine::Shake128(h) => h.absorb(data),
            Engine::Shake256(h) => h.absorb(data),
        }
        self
    }

    fn finish(self) -> Node {
        let mut out = [0u8; MAX_N];
        match self.engine {
            Engine::Sha256(h) => out[..self.n].copy_from_slice(&h.finalize().as_bytes()[..self.n]),
            Engine::Sha512(h) => out[..self.n].copy_from_slice(&h.finalize().as_bytes()[..self.n]),
            Engine::Shake128(h) => h.finalize_xof().squeeze(&mut out[..self.n]),
            Engine::Shake256(h) => h.finalize_xof().squeeze(&mut out[..self.n]),
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// addresses (RFC 8391 section 2.5)

/// A 32-octet hash function address: eight big-endian words, layer, tree (two words), type, then four type-specific
/// words, the last being `keyAndMask`.
#[derive(Clone, Copy)]
struct Adrs([u32; 8]);

const TYPE_OTS: u32 = 0;
const TYPE_LTREE: u32 = 1;
const TYPE_HASH_TREE: u32 = 2;

impl Adrs {
    const fn new() -> Self {
        Self([0; 8])
    }
    fn set_layer(&mut self, layer: u32) {
        self.0[0] = layer;
    }
    fn set_tree(&mut self, tree: u64) {
        self.0[1] = (tree >> 32) as u32;
        self.0[2] = tree as u32;
    }
    /// `setType` sets the four words after the type word to zero.
    fn set_type(&mut self, kind: u32) {
        self.0[3] = kind;
        self.0[4] = 0;
        self.0[5] = 0;
        self.0[6] = 0;
        self.0[7] = 0;
    }
    fn set_word4(&mut self, v: u32) {
        self.0[4] = v;
    }
    fn set_word5(&mut self, v: u32) {
        self.0[5] = v;
    }
    fn set_word6(&mut self, v: u32) {
        self.0[6] = v;
    }
    fn set_key_and_mask(&mut self, v: u32) {
        self.0[7] = v;
    }
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// `PRF(SEED, ADRS)` with the given `keyAndMask` word.
fn prf_adrs(family: Family, seed: &[u8], adrs: &mut Adrs, key_and_mask: u32) -> Node {
    adrs.set_key_and_mask(key_and_mask);
    let mut h = KeyedHash::new(family, TWEAK_PRF, &seed[..family.n()]);
    h.update(&adrs.to_bytes());
    h.finish()
}

/// The chaining function (Algorithm 2) from step `start` for `steps` steps on the OTS address `adrs` (chain address set).
fn chain(family: Family, x: &[u8], start: u32, steps: u32, seed: &[u8], adrs: &mut Adrs) -> Node {
    let n = family.n();
    let mut tmp = [0u8; MAX_N];
    tmp[..n].copy_from_slice(&x[..n]);
    for step in start..start + steps {
        adrs.set_word6(step); // hash address
        let key = prf_adrs(family, seed, adrs, 0);
        let bm = prf_adrs(family, seed, adrs, 1);
        let mut masked = [0u8; MAX_N];
        for i in 0..n {
            masked[i] = tmp[i] ^ bm[i];
        }
        let mut f = KeyedHash::new(family, TWEAK_F, &key[..n]);
        f.update(&masked[..n]);
        tmp = f.finish();
    }
    tmp
}

/// `RAND_HASH(LEFT, RIGHT, SEED, ADRS)` (Algorithm 7).
fn rand_hash(family: Family, left: &Node, right: &Node, seed: &[u8], adrs: &mut Adrs) -> Node {
    let n = family.n();
    let key = prf_adrs(family, seed, adrs, 0);
    let bm0 = prf_adrs(family, seed, adrs, 1);
    let bm1 = prf_adrs(family, seed, adrs, 2);
    let mut buf = [0u8; 2 * MAX_N];
    for i in 0..n {
        buf[i] = left[i] ^ bm0[i];
        buf[n + i] = right[i] ^ bm1[i];
    }
    let mut h = KeyedHash::new(family, TWEAK_H, &key[..n]);
    h.update(&buf[..2 * n]);
    h.finish()
}

/// `base_w` of the message digest and its checksum (Algorithms 1 and 6): the `len` four-bit digits of `M || checksum`.
fn wots_digits(params: &XmssParams, m: &[u8]) -> [u8; MAX_LEN] {
    let len1 = 2 * params.n;
    let mut digits = [0u8; MAX_LEN];
    let mut csum = 0u32;
    for i in 0..len1 {
        let byte = m[i / 2];
        let d = if i % 2 == 0 { byte >> 4 } else { byte & 0x0F };
        digits[i] = d;
        csum += (W - 1) - u32::from(d);
    }
    // csum << (8 - ((len2 lg w) mod 8)) = csum << 4 for len2 = 3, as two octets, read as three four-bit digits
    let shifted = csum << 4;
    digits[len1] = ((shifted >> 12) & 0x0F) as u8;
    digits[len1 + 1] = ((shifted >> 8) & 0x0F) as u8;
    digits[len1 + 2] = ((shifted >> 4) & 0x0F) as u8;
    digits
}

/// `ltree` (Algorithm 8): compress a WOTS+ public key `pk` (`len` values of `n` octets, overwritten) of the one-time key
/// `ots_index` of the tree `(layer, tree)` to one `n`-octet leaf.
fn ltree(
    params: &XmssParams,
    pk: &mut [Node; MAX_LEN],
    seed: &[u8],
    layer: u32,
    tree: u64,
    ots_index: u32,
) -> Node {
    let family = params.family;
    let mut adrs = Adrs::new();
    adrs.set_layer(layer);
    adrs.set_tree(tree);
    adrs.set_type(TYPE_LTREE);
    adrs.set_word4(ots_index);
    let mut len = params.len;
    let mut height = 0u32;
    adrs.set_word5(0);
    while len > 1 {
        for i in 0..len / 2 {
            adrs.set_word6(i as u32); // tree index
            let (left, right) = (pk[2 * i], pk[2 * i + 1]);
            pk[i] = rand_hash(family, &left, &right, seed, &mut adrs);
        }
        if len % 2 == 1 {
            pk[len / 2] = pk[len - 1];
        }
        len = len.div_ceil(2);
        height += 1;
        adrs.set_word5(height);
    }
    pk[0]
}

/// `WOTS_pkFromSig` (Algorithm 6) followed by `ltree` (Algorithm 8): the leaf of the tree that this one-time
/// signature `sig` (`len n` octets) on the `n`-octet `m` commits to. `adrs` carries the layer and tree.
fn leaf_from_signature(
    params: &XmssParams,
    sig: &[u8],
    m: &[u8],
    seed: &[u8],
    adrs: &Adrs,
    ots_index: u32,
) -> Node {
    let family = params.family;
    let n = params.n;
    let mut ots = *adrs;
    ots.set_type(TYPE_OTS);
    ots.set_word4(ots_index);
    let digits = wots_digits(params, m);
    let mut pk = [[0u8; MAX_N]; MAX_LEN];
    for (i, slot) in pk.iter_mut().enumerate().take(params.len) {
        ots.set_word5(i as u32); // chain address
        let d = u32::from(digits[i]);
        *slot = chain(
            family,
            &sig[i * n..(i + 1) * n],
            d,
            W - 1 - d,
            seed,
            &mut ots,
        );
    }
    ltree(
        params,
        &mut pk,
        seed,
        adrs.0[0],
        (u64::from(adrs.0[1]) << 32) | u64::from(adrs.0[2]),
        ots_index,
    )
}

/// `XMSS_rootFromSig` (Algorithm 13): the root of the tree of height `h / d` that the one-time signature `sig_ots`, the
/// authentication path `auth` and the leaf `idx_leaf` define, for the `n`-octet message `m`.
fn root_from_signature(
    params: &XmssParams,
    idx_leaf: u32,
    sig_ots: &[u8],
    auth: &[u8],
    m: &[u8],
    seed: &[u8],
    adrs: &mut Adrs,
) -> Node {
    let family = params.family;
    let n = params.n;
    let mut node = leaf_from_signature(params, sig_ots, m, seed, adrs, idx_leaf);
    adrs.set_type(TYPE_HASH_TREE);
    adrs.set_word6(idx_leaf); // tree index
    for k in 0..params.tree_height() {
        adrs.set_word5(k); // tree height
        let sibling_start = k as usize * n;
        let mut sibling = [0u8; MAX_N];
        sibling[..n].copy_from_slice(&auth[sibling_start..sibling_start + n]);
        let index = adrs.0[6];
        if (idx_leaf >> k) % 2 == 0 {
            adrs.set_word6(index / 2);
            node = rand_hash(family, &node, &sibling, seed, adrs);
        } else {
            adrs.set_word6((index - 1) / 2);
            node = rand_hash(family, &sibling, &node, seed, adrs);
        }
    }
    node
}

/// A streaming verifier of one XMSS or XMSS^MT signature: see the module documentation.
pub struct Verifier<'a> {
    params: XmssParams,
    root: &'a [u8],
    seed: &'a [u8],
    idx: u64,
    sig_rest: &'a [u8],
    hasher: KeyedHash,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("params", &self.params.name)
            .finish_non_exhaustive()
    }
}

impl<'a> Verifier<'a> {
    /// Start verifying an XMSS signature (`idx_sig || r || sig_ots || auth`, RFC 8391 section 4.1.8) under an XMSS
    /// public key (`OID || root || SEED`, section 4.1.7).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an unassigned identifier, [`Error::Invalid`] for a wrong key or signature length or
    /// a leaf index outside the tree.
    pub fn xmss(public_key: &'a [u8], signature: &'a [u8]) -> Result<Self> {
        Self::new(public_key, signature, false)
    }

    /// Start verifying an XMSS^MT signature (`idx_sig || r || d` reduced signatures, section 4.2.3) under an XMSS^MT
    /// public key (section 4.2.2).
    ///
    /// # Errors
    ///
    /// As [`xmss`](Self::xmss).
    pub fn xmss_mt(public_key: &'a [u8], signature: &'a [u8]) -> Result<Self> {
        Self::new(public_key, signature, true)
    }

    fn new(public_key: &'a [u8], signature: &'a [u8], multi_tree: bool) -> Result<Self> {
        if public_key.len() < 4 {
            return Err(Error::Invalid(
                "xmss: public key shorter than its identifier",
            ));
        }
        let oid = u32::from_be_bytes([public_key[0], public_key[1], public_key[2], public_key[3]]);
        let params = if multi_tree {
            xmssmt_params(oid)
        } else {
            xmss_params(oid)
        }
        .ok_or(Error::Unsupported(
            "xmss: unassigned parameter set identifier",
        ))?;
        Self::with_params(*params, public_key, signature)
    }

    /// The verifier for an explicit parameter set (the public key still starts with its identifier).
    pub(crate) fn with_params(
        params: XmssParams,
        public_key: &'a [u8],
        signature: &'a [u8],
    ) -> Result<Self> {
        if public_key.len() >= 4 && public_key[..4] != params.oid.to_be_bytes() {
            return Err(Error::Invalid(
                "xmss: public key identifier differs from the parameter set",
            ));
        }
        if public_key.len() != params.public_key_len() {
            return Err(Error::Invalid("xmss: public key length"));
        }
        if signature.len() != params.signature_len() {
            return Err(Error::Invalid("xmss: signature length"));
        }
        let n = params.n;
        let index_len = params.index_len();
        let mut idx = 0u64;
        for &b in &signature[..index_len] {
            idx = (idx << 8) | u64::from(b);
        }
        if idx >> params.h != 0 {
            return Err(Error::Invalid("xmss: leaf index outside the tree"));
        }
        let root = &public_key[4..4 + n];
        let seed = &public_key[4 + n..];
        let r = &signature[index_len..index_len + n];
        // M' = H_msg(r || root || toByte(idx_sig, n), M), the message hashed last
        let mut key = [0u8; 3 * MAX_N];
        key[..n].copy_from_slice(r);
        key[n..2 * n].copy_from_slice(root);
        let idx_bytes = idx.to_be_bytes();
        key[3 * n - 8..3 * n].copy_from_slice(&idx_bytes);
        let hasher = KeyedHash::new(params.family, TWEAK_HMSG, &key[..3 * n]);
        Ok(Self {
            params,
            root,
            seed,
            idx,
            sig_rest: &signature[index_len + n..],
            hasher,
        })
    }

    /// Add the next piece of the message.
    pub fn update(&mut self, message: &[u8]) {
        self.hasher.update(message);
    }

    /// The verdict over the message added so far.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the signature does not verify.
    pub fn finish(self) -> Result<()> {
        let params = self.params;
        let n = params.n;
        let mut m = self.hasher.finish();
        let hd = params.tree_height();
        let tree_sig_len = (params.len + hd as usize) * n;
        let mut idx_tree = self.idx >> hd;
        let mut idx_leaf = (self.idx & ((1u64 << hd) - 1)) as u32;
        let mut node = m;
        for layer in 0..params.d {
            let part =
                &self.sig_rest[layer as usize * tree_sig_len..(layer as usize + 1) * tree_sig_len];
            let (sig_ots, auth) = part.split_at(params.len * n);
            let mut adrs = Adrs::new();
            adrs.set_layer(layer);
            adrs.set_tree(idx_tree);
            node = root_from_signature(
                &params,
                idx_leaf,
                sig_ots,
                auth,
                &m[..n],
                self.seed,
                &mut adrs,
            );
            // the next layer signs this root (no message compression on the upper layers)
            m = node;
            idx_leaf = (idx_tree & ((1u64 << hd) - 1)) as u32;
            idx_tree >>= hd;
        }
        if ct::eq(&node[..n], self.root) {
            Ok(())
        } else {
            Err(Error::Invalid("xmss: signature does not verify"))
        }
    }
}

/// Verify an XMSS signature on `message` (RFC 8391 Algorithm 14): the public key is `OID || root || SEED`.
///
/// # Errors
///
/// [`Error::Invalid`] for a malformed key or signature or a signature that does not verify, [`Error::Unsupported`] for
/// an unassigned identifier.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::xmss(public_key, signature)?;
    v.update(message);
    v.finish()
}

/// Verify an XMSS^MT signature on `message` (RFC 8391 Algorithm 17).
///
/// # Errors
///
/// As [`verify`].
pub fn verify_mt(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::xmss_mt(public_key, signature)?;
    v.update(message);
    v.finish()
}
