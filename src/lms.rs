//! Leighton-Micali hash-based signatures (RFC 8554: LM-OTS, LMS and HSS) with the additional parameter sets of RFC 9858
//! and NIST SP 800-208, in the shape CNSA 2.0 allows them: signing firmware and software.
//!
//! This part of the module is **verification**: the public key candidate of a one-time signature (RFC 8554 Algorithms
//! 4a and 4b), LMS verification (Algorithms 6 and 6a) and HSS verification (section 6.3), for every parameter set of
//! RFC 8554 Tables 1 and 2 and RFC 9858 Tables 1 and 2: the hash functions SHA-256, SHA-256/192 (SHA-256 truncated to
//! 24 octets), SHAKE256/256 and SHAKE256/192. The typecodes are the ones in those tables (`docs/notes/lms-xmss.md`);
//! the derived parameters `p` and `ls` are computed from `n` and `w` by the formulas of RFC 8554 Appendix B and a test
//! compares them with the tables of the RFCs.
//!
//! # API for firmware verification
//!
//! * [`verify`]: `verify(public_key, message, signature)` with an **HSS** public key, `u32str(L) || lms_public_key`
//!   (RFC 8554 section 3.3, `hss_public_key`; this is the `subjectPublicKey` of an RFC 9802 `SubjectPublicKeyInfo`)
//!   and an HSS signature. An LMS key on its own is the HSS key with one level.
//! * [`verify_lms`]: the same for a bare LMS public key and a bare LMS signature (the form NIST ACVP uses).
//! * [`Verifier`]: the streaming form. The structure and every level above the message are checked in
//!   [`Verifier::hss`]; the message is then fed in pieces with [`Verifier::update`] and [`Verifier::finish`] gives the
//!   verdict. A firmware image never has to be in memory at once.
//! * [`HssPublicKey`] and [`LmsPublicKey`]: parsing and re-encoding of the public keys.
//! * [`lmots_public_key_candidate`] and [`verify_lmots`]: the one-time signature on its own (`q` is then 0).
//!
//! Every function returns an [`Error`] for a malformed, unsupported or wrong signature, whatever the input: no length
//! is trusted before it is checked against the parameter set, nothing indexes past a checked length and nothing
//! panics. A modified signature is never accepted.
//!
//! # Strictness beyond the RFC pseudocode
//!
//! RFC 8554 Algorithm 6 does not compare the hash function of the LMS tree with that of the one-time signatures, nor
//! the hash function of the levels of an HSS key with each other. NIST SP 800-208 section 4 requires one hash function
//! for the LM-OTS and the LMS parameter set of a key and for every level of an HSS key. This verifier refuses a key or
//! a signature chain that mixes hash functions (a signer that follows SP 800-208 never makes one). Different tree
//! heights and Winternitz parameters at different levels are accepted, as RFC 8554 section 6 allows.
//!
//! # Constant time
//!
//! Verification handles public data only (the public key, the message and the signature), so its running time may
//! depend on all of them; the only comparison, of the recomputed root with the key, is nevertheless made with
//! [`ct::eq`]. Signing is in the second part of this module and says what is and is not constant time there.

use crate::ct;
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::sha2::Sha256;
use crate::sha3::Shake256;
use alloc::vec::Vec;
use core::fmt;

/// `D_PBLC`, the two octets that mark the last hash of an LM-OTS public key (RFC 8554 section 4.3).
const D_PBLC: [u8; 2] = [0x80, 0x80];
/// `D_MESG`, the two octets in front of the randomizer in the message hash (section 4.5).
const D_MESG: [u8; 2] = [0x81, 0x81];
/// `D_LEAF`, the two octets of a leaf node hash (section 5.3).
const D_LEAF: [u8; 2] = [0x82, 0x82];
/// `D_INTR`, the two octets of an interior node hash (section 5.3).
const D_INTR: [u8; 2] = [0x83, 0x83];

/// The length of the identifier `I` of an LMS key pair.
pub const ID_LEN: usize = 16;
/// The largest `n` or `m` of any parameter set.
pub const MAX_N: usize = 32;
/// The largest number of levels of an HSS key (RFC 8554 section 6).
pub const MAX_LEVELS: u32 = 8;

/// A node value or digest: the first `n` octets are the value, the rest is zero.
type Node = [u8; MAX_N];

/// The hash function of a parameter set: SHA-256, SHA-256 truncated to 192 bits (RFC 9858 section 2.1), SHAKE256 with
/// 256 output bits (section 2.2) or SHAKE256 with 192 output bits (section 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashFunction {
    /// SHA-256, `n = m = 32`.
    Sha256,
    /// SHA-256/192, the first 24 octets of SHA-256, `n = m = 24`.
    Sha256Trunc192,
    /// SHAKE256/256, the first 32 octets of SHAKE256, `n = m = 32`.
    Shake256N32,
    /// SHAKE256/192, the first 24 octets of SHAKE256, `n = m = 24`.
    Shake256N24,
}

impl HashFunction {
    /// The output length in octets (`n` for LM-OTS, `m` for LMS).
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake256N32 => 32,
            Self::Sha256Trunc192 | Self::Shake256N24 => 24,
        }
    }
}

enum Engine {
    Sha(Sha256),
    Shake(Shake256),
}

/// An incremental hash of one of the four kinds, finishing to a [`Node`].
struct LmHash {
    engine: Engine,
    n: usize,
}

impl LmHash {
    fn new(function: HashFunction) -> Self {
        let engine = match function {
            HashFunction::Sha256 | HashFunction::Sha256Trunc192 => Engine::Sha(Sha256::new()),
            HashFunction::Shake256N32 | HashFunction::Shake256N24 => Engine::Shake(Shake256::new()),
        };
        Self {
            engine,
            n: function.output_len(),
        }
    }

    fn update(&mut self, data: &[u8]) -> &mut Self {
        match &mut self.engine {
            Engine::Sha(h) => h.update(data),
            Engine::Shake(h) => h.absorb(data),
        }
        self
    }

    fn finish(self) -> Node {
        let mut out = [0u8; MAX_N];
        match self.engine {
            Engine::Sha(h) => {
                let digest = h.finalize();
                out[..self.n].copy_from_slice(&digest.as_bytes()[..self.n]);
            }
            Engine::Shake(h) => h.finalize_xof().squeeze(&mut out[..self.n]),
        }
        out
    }
}

/// One LM-OTS parameter set (RFC 8554 Table 1, RFC 9858 Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmotsParams {
    /// The IANA typecode that appears in public keys and signatures.
    pub typecode: u32,
    /// The name, such as `LMOTS_SHA256_N32_W8`.
    pub name: &'static str,
    /// The hash function.
    pub hash: HashFunction,
    /// The hash output length in octets.
    pub n: usize,
    /// The Winternitz width in bits: 1, 2, 4 or 8.
    pub w: u32,
    /// The number of `n`-octet elements of a signature (Appendix B: `u + v`).
    pub p: usize,
    /// The checksum left shift (Appendix B: `16 - v w`).
    pub ls: u32,
}

impl LmotsParams {
    /// The length of an LM-OTS signature, `4 + n (p + 1)`.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        4 + self.n * (self.p + 1)
    }
}

/// One LMS parameter set (RFC 8554 Table 2, RFC 9858 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsParams {
    /// The IANA typecode that appears in public keys and signatures.
    pub typecode: u32,
    /// The name, such as `LMS_SHA256_M32_H10`.
    pub name: &'static str,
    /// The hash function.
    pub hash: HashFunction,
    /// The node length in octets.
    pub m: usize,
    /// The height of the tree: it has `2^h` leaves.
    pub h: u32,
}

const fn ceil_div(a: u32, b: u32) -> u32 {
    a.div_ceil(b)
}

/// A table entry whose `p` and `ls` are computed from `n` and `w` as RFC 8554 Appendix B does:
/// `u = ceil(8n/w)`, `v = ceil((floor(lg((2^w - 1) u)) + 1) / w)`, `ls = 16 - v w`, `p = u + v`.
const fn lmots(typecode: u32, name: &'static str, hash: HashFunction, w: u32) -> LmotsParams {
    #[allow(clippy::cast_possible_truncation)] // 24 or 32
    let n = hash.output_len() as u32;
    let u = ceil_div(8 * n, w);
    let top = ((1u32 << w) - 1) * u;
    let floor_lg = top.ilog2();
    let v = ceil_div(floor_lg + 1, w);
    LmotsParams {
        typecode,
        name,
        hash,
        n: n as usize,
        w,
        p: (u + v) as usize,
        ls: 16 - v * w,
    }
}

const fn lms(typecode: u32, name: &'static str, hash: HashFunction, h: u32) -> LmsParams {
    LmsParams {
        typecode,
        name,
        hash,
        m: hash.output_len(),
        h,
    }
}

/// Every LM-OTS parameter set: RFC 8554 Table 1 (typecodes 1 to 4) and RFC 9858 Table 1 (5 to 16).
pub const LMOTS_PARAMS: [LmotsParams; 16] = [
    lmots(0x01, "LMOTS_SHA256_N32_W1", HashFunction::Sha256, 1),
    lmots(0x02, "LMOTS_SHA256_N32_W2", HashFunction::Sha256, 2),
    lmots(0x03, "LMOTS_SHA256_N32_W4", HashFunction::Sha256, 4),
    lmots(0x04, "LMOTS_SHA256_N32_W8", HashFunction::Sha256, 8),
    lmots(0x05, "LMOTS_SHA256_N24_W1", HashFunction::Sha256Trunc192, 1),
    lmots(0x06, "LMOTS_SHA256_N24_W2", HashFunction::Sha256Trunc192, 2),
    lmots(0x07, "LMOTS_SHA256_N24_W4", HashFunction::Sha256Trunc192, 4),
    lmots(0x08, "LMOTS_SHA256_N24_W8", HashFunction::Sha256Trunc192, 8),
    lmots(0x09, "LMOTS_SHAKE_N32_W1", HashFunction::Shake256N32, 1),
    lmots(0x0A, "LMOTS_SHAKE_N32_W2", HashFunction::Shake256N32, 2),
    lmots(0x0B, "LMOTS_SHAKE_N32_W4", HashFunction::Shake256N32, 4),
    lmots(0x0C, "LMOTS_SHAKE_N32_W8", HashFunction::Shake256N32, 8),
    lmots(0x0D, "LMOTS_SHAKE_N24_W1", HashFunction::Shake256N24, 1),
    lmots(0x0E, "LMOTS_SHAKE_N24_W2", HashFunction::Shake256N24, 2),
    lmots(0x0F, "LMOTS_SHAKE_N24_W4", HashFunction::Shake256N24, 4),
    lmots(0x10, "LMOTS_SHAKE_N24_W8", HashFunction::Shake256N24, 8),
];

/// Every LMS parameter set: RFC 8554 Table 2 (typecodes 5 to 9) and RFC 9858 Table 2 (10 to 24).
pub const LMS_PARAMS: [LmsParams; 20] = [
    lms(0x05, "LMS_SHA256_M32_H5", HashFunction::Sha256, 5),
    lms(0x06, "LMS_SHA256_M32_H10", HashFunction::Sha256, 10),
    lms(0x07, "LMS_SHA256_M32_H15", HashFunction::Sha256, 15),
    lms(0x08, "LMS_SHA256_M32_H20", HashFunction::Sha256, 20),
    lms(0x09, "LMS_SHA256_M32_H25", HashFunction::Sha256, 25),
    lms(0x0A, "LMS_SHA256_M24_H5", HashFunction::Sha256Trunc192, 5),
    lms(0x0B, "LMS_SHA256_M24_H10", HashFunction::Sha256Trunc192, 10),
    lms(0x0C, "LMS_SHA256_M24_H15", HashFunction::Sha256Trunc192, 15),
    lms(0x0D, "LMS_SHA256_M24_H20", HashFunction::Sha256Trunc192, 20),
    lms(0x0E, "LMS_SHA256_M24_H25", HashFunction::Sha256Trunc192, 25),
    lms(0x0F, "LMS_SHAKE_M32_H5", HashFunction::Shake256N32, 5),
    lms(0x10, "LMS_SHAKE_M32_H10", HashFunction::Shake256N32, 10),
    lms(0x11, "LMS_SHAKE_M32_H15", HashFunction::Shake256N32, 15),
    lms(0x12, "LMS_SHAKE_M32_H20", HashFunction::Shake256N32, 20),
    lms(0x13, "LMS_SHAKE_M32_H25", HashFunction::Shake256N32, 25),
    lms(0x14, "LMS_SHAKE_M24_H5", HashFunction::Shake256N24, 5),
    lms(0x15, "LMS_SHAKE_M24_H10", HashFunction::Shake256N24, 10),
    lms(0x16, "LMS_SHAKE_M24_H15", HashFunction::Shake256N24, 15),
    lms(0x17, "LMS_SHAKE_M24_H20", HashFunction::Shake256N24, 20),
    lms(0x18, "LMS_SHAKE_M24_H25", HashFunction::Shake256N24, 25),
];

/// The LM-OTS parameter set with this typecode, if one is assigned.
#[must_use]
pub fn lmots_params(typecode: u32) -> Option<&'static LmotsParams> {
    LMOTS_PARAMS.iter().find(|p| p.typecode == typecode)
}

/// The LMS parameter set with this typecode, if one is assigned.
#[must_use]
pub fn lms_params(typecode: u32) -> Option<&'static LmsParams> {
    LMS_PARAMS.iter().find(|p| p.typecode == typecode)
}

fn unsupported_lmots() -> Error {
    Error::Unsupported("lms: unassigned LM-OTS typecode")
}

fn unsupported_lms() -> Error {
    Error::Unsupported("lms: unassigned LMS typecode")
}

/// `coef(S, i, w)` of RFC 8554 section 3.1.3: the `i`-th `w`-bit value of `s`. The caller keeps `i * w / 8` inside `s`.
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let w = w as usize;
    let byte = u32::from(s[i * w / 8]);
    let shift = 8 - (w * (i % (8 / w)) + w);
    (byte >> shift) & ((1u32 << w) - 1)
}

/// `Cksm(S)` of Algorithm 2: the sum of `2^w - 1 - coef(S, i, w)` over the `8n/w` digits, shifted left by `ls`, as
/// the 16-bit value the signature encodes.
fn checksum(ots: &LmotsParams, digest: &[u8]) -> u16 {
    let max = (1u32 << ots.w) - 1;
    let mut sum = 0u32;
    for i in 0..(ots.n * 8 / ots.w as usize) {
        sum += max - coef(digest, i, ots.w);
    }
    // The sum is at most 8160 for the defined sets and the shift keeps it inside 16 bits (Appendix B).
    u16::try_from((sum << ots.ls) & 0xFFFF).unwrap_or(0)
}

/// `Q || Cksm(Q)`: the `n`-octet message hash followed by its checksum, whose `w`-bit digits drive the chains.
fn digits_with_checksum(ots: &LmotsParams, q_hash: &Node) -> [u8; MAX_N + 2] {
    let mut out = [0u8; MAX_N + 2];
    out[..ots.n].copy_from_slice(&q_hash[..ots.n]);
    out[ots.n..ots.n + 2].copy_from_slice(&checksum(ots, &q_hash[..ots.n]).to_be_bytes());
    out
}

/// One step of a Winternitz chain, `H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`.
fn chain_step(
    function: HashFunction,
    id: &[u8; ID_LEN],
    leaf: u32,
    chain: u16,
    step: u8,
    tmp: &Node,
) -> Node {
    let n = function.output_len();
    let mut h = LmHash::new(function);
    h.update(id)
        .update(&leaf.to_be_bytes())
        .update(&chain.to_be_bytes())
        .update(&[step])
        .update(&tmp[..n]);
    h.finish()
}

/// The message hash `Q = H(I || u32str(q) || u16str(D_MESG) || C || message)`, started: the message is added with
/// `update`.
fn message_hash_start(function: HashFunction, id: &[u8; ID_LEN], q: u32, c: &[u8]) -> LmHash {
    let mut h = LmHash::new(function);
    h.update(id)
        .update(&q.to_be_bytes())
        .update(&D_MESG)
        .update(c);
    h
}

/// Algorithm 4b step 3 given `Q`: the public key candidate `Kc` from the signature elements `y`.
fn lmots_candidate_from_hash(
    ots: &LmotsParams,
    id: &[u8; ID_LEN],
    q: u32,
    y: &[u8],
    q_hash: &Node,
) -> Node {
    let digits = digits_with_checksum(ots, q_hash);
    let max = (1u32 << ots.w) - 1;
    let mut acc = LmHash::new(ots.hash);
    acc.update(id).update(&q.to_be_bytes()).update(&D_PBLC);
    for i in 0..ots.p {
        let a = coef(&digits, i, ots.w);
        let mut tmp = [0u8; MAX_N];
        tmp[..ots.n].copy_from_slice(&y[i * ots.n..(i + 1) * ots.n]);
        // p is at most 265 and j at most 254 for every defined set, so both fit their fields.
        let index = u16::try_from(i).unwrap_or(u16::MAX);
        for j in a..max {
            tmp = chain_step(
                ots.hash,
                id,
                q,
                index,
                u8::try_from(j).unwrap_or(u8::MAX),
                &tmp,
            );
        }
        acc.update(&tmp[..ots.n]);
    }
    acc.finish()
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// RFC 8554 Algorithm 4b: the public key candidate `Kc` (`n` octets) from an LM-OTS signature, the message, the
/// typecode of the public key and the identifiers `I` and `q` of the key.
///
/// `signature` is `u32str(type) || C || y[0] || ... || y[p-1]` and must be exactly `4 + n (p + 1)` octets with the
/// typecode of the public key.
///
/// # Errors
///
/// [`Error::Unsupported`] for an unassigned `public_key_type`; [`Error::Invalid`] for a signature type that differs
/// from it or a wrong length.
pub fn lmots_public_key_candidate(
    public_key_type: u32,
    id: &[u8; ID_LEN],
    q: u32,
    message: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    let ots = lmots_params(public_key_type).ok_or_else(unsupported_lmots)?;
    if signature.len() < 4 {
        return Err(Error::Invalid(
            "lm-ots: signature shorter than its typecode",
        ));
    }
    if be32(signature) != public_key_type {
        return Err(Error::Invalid(
            "lm-ots: signature typecode differs from the key",
        ));
    }
    if signature.len() != ots.signature_len() {
        return Err(Error::Invalid("lm-ots: signature length"));
    }
    let c = &signature[4..4 + ots.n];
    let y = &signature[4 + ots.n..];
    let mut h = message_hash_start(ots.hash, id, q, c);
    h.update(message);
    let q_hash = h.finish();
    let kc = lmots_candidate_from_hash(ots, id, q, y, &q_hash);
    Ok(kc[..ots.n].to_vec())
}

/// RFC 8554 Algorithm 4a: verify an LM-OTS signature with an LM-OTS public key
/// `u32str(type) || I || u32str(q) || K` (`24 + n` octets).
///
/// # Errors
///
/// [`Error::Unsupported`] for an unassigned typecode, [`Error::Invalid`] for a wrong length, a mismatched typecode or
/// a signature that does not verify.
pub fn verify_lmots(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    if public_key.len() < 4 {
        return Err(Error::Invalid(
            "lm-ots: public key shorter than its typecode",
        ));
    }
    let ots = lmots_params(be32(public_key)).ok_or_else(unsupported_lmots)?;
    if public_key.len() != 24 + ots.n {
        return Err(Error::Invalid("lm-ots: public key length"));
    }
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&public_key[4..4 + ID_LEN]);
    let q = be32(&public_key[4 + ID_LEN..]);
    let k = &public_key[8 + ID_LEN..];
    let kc = lmots_public_key_candidate(ots.typecode, &id, q, message, signature)?;
    if ct::eq(&kc, k) {
        Ok(())
    } else {
        Err(Error::Invalid("lm-ots: signature does not verify"))
    }
}

/// An LMS public key (RFC 8554 section 5.3): `u32str(type) || u32str(otstype) || I || T[1]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LmsPublicKey {
    lms: &'static LmsParams,
    ots: &'static LmotsParams,
    id: [u8; ID_LEN],
    root: Node,
}

impl fmt::Debug for LmsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LmsPublicKey")
            .field("lms", &self.lms.name)
            .field("ots", &self.ots.name)
            .finish_non_exhaustive()
    }
}

impl LmsPublicKey {
    /// Parse a public key from the start of `bytes` and return it with the octets that follow it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it is too short or when the LMS and LM-OTS parameter sets use different hash
    /// functions; [`Error::Unsupported`] for an unassigned typecode.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, &[u8])> {
        if bytes.len() < 8 {
            return Err(Error::Invalid("lms: public key shorter than its typecodes"));
        }
        let lms = lms_params(be32(bytes)).ok_or_else(unsupported_lms)?;
        let ots = lmots_params(be32(&bytes[4..])).ok_or_else(unsupported_lmots)?;
        if lms.hash != ots.hash {
            return Err(Error::Invalid(
                "lms: LMS and LM-OTS parameter sets use different hash functions",
            ));
        }
        let total = 24 + lms.m;
        if bytes.len() < total {
            return Err(Error::Invalid("lms: public key length"));
        }
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&bytes[8..8 + ID_LEN]);
        let mut root = [0u8; MAX_N];
        root[..lms.m].copy_from_slice(&bytes[8 + ID_LEN..total]);
        Ok((Self { lms, ots, id, root }, &bytes[total..]))
    }

    /// Parse a public key that must be exactly `bytes` (Algorithm 6 step 2: `24 + m` octets).
    ///
    /// # Errors
    ///
    /// As [`parse_prefix`](Self::parse_prefix), and [`Error::Invalid`] for octets after the key.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (key, rest) = Self::parse_prefix(bytes)?;
        if rest.is_empty() {
            Ok(key)
        } else {
            Err(Error::Invalid("lms: public key length"))
        }
    }

    /// The encoding `u32str(type) || u32str(otstype) || I || T[1]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.lms.m);
        out.extend_from_slice(&self.lms.typecode.to_be_bytes());
        out.extend_from_slice(&self.ots.typecode.to_be_bytes());
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.root[..self.lms.m]);
        out
    }

    /// The LMS parameter set.
    #[must_use]
    pub fn lms_params(&self) -> &'static LmsParams {
        self.lms
    }

    /// The LM-OTS parameter set.
    #[must_use]
    pub fn lmots_params(&self) -> &'static LmotsParams {
        self.ots
    }

    /// The identifier `I`.
    #[must_use]
    pub fn id(&self) -> &[u8; ID_LEN] {
        &self.id
    }

    /// The root `T[1]`.
    #[must_use]
    pub fn root(&self) -> &[u8] {
        &self.root[..self.lms.m]
    }
}

/// An HSS public key (RFC 8554 section 6.1): `u32str(L) || lms_public_key`, `L` from 1 to 8. This is the octet string
/// RFC 9802 carries in the `subjectPublicKey` of an `id-alg-hss-lms-hashsig` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HssPublicKey {
    levels: u32,
    top: LmsPublicKey,
}

impl HssPublicKey {
    /// Parse an HSS public key that must be exactly `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length, `L` of 0 or above 8, or mismatched hash functions;
    /// [`Error::Unsupported`] for an unassigned typecode.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(Error::Invalid(
                "hss: public key shorter than its level count",
            ));
        }
        let levels = be32(bytes);
        if levels == 0 || levels > MAX_LEVELS {
            return Err(Error::Invalid("hss: level count outside 1 to 8"));
        }
        Ok(Self {
            levels,
            top: LmsPublicKey::parse(&bytes[4..])?,
        })
    }

    /// The encoding `u32str(L) || lms_public_key`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.levels.to_be_bytes().to_vec();
        out.extend_from_slice(&self.top.to_bytes());
        out
    }

    /// The number of levels `L`.
    #[must_use]
    pub fn levels(&self) -> u32 {
        self.levels
    }

    /// The public key of the top LMS tree.
    #[must_use]
    pub fn top(&self) -> &LmsPublicKey {
        &self.top
    }

    /// Verify an HSS signature on `message`: see [`verify`].
    ///
    /// # Errors
    ///
    /// See [`verify`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let mut v = Verifier::hss_with_key(self, signature)?;
        v.update(message);
        v.finish()
    }
}

/// The parsed elements of one LMS signature (Algorithm 6a), borrowed from the input.
struct LmsSignature<'a> {
    q: u32,
    c: &'a [u8],
    y: &'a [u8],
    path: &'a [u8],
}

/// Algorithm 6a steps 1 and 2: split the LMS signature at the start of `bytes` against the parameter sets of `key`
/// and return it with the octets that follow it. The typecodes must be those of the key; `q` must be below `2^h`.
fn parse_lms_signature<'a>(
    bytes: &'a [u8],
    key: &LmsPublicKey,
) -> Result<(LmsSignature<'a>, &'a [u8])> {
    let ots = key.ots;
    let lms = key.lms;
    if bytes.len() < 8 {
        return Err(Error::Invalid("lms: signature shorter than its header"));
    }
    let q = be32(bytes);
    if be32(&bytes[4..]) != ots.typecode {
        return Err(Error::Invalid(
            "lms: LM-OTS typecode of the signature differs from the key",
        ));
    }
    let ots_len = ots.signature_len();
    if bytes.len() < 8 + ots_len {
        return Err(Error::Invalid(
            "lms: signature shorter than its LM-OTS signature",
        ));
    }
    if be32(&bytes[4 + ots_len..]) != lms.typecode {
        return Err(Error::Invalid(
            "lms: LMS typecode of the signature differs from the key",
        ));
    }
    if u64::from(q) >= 1u64 << lms.h {
        return Err(Error::Invalid("lms: leaf number outside the tree"));
    }
    let total = 8 + ots_len + lms.m * lms.h as usize;
    if bytes.len() < total {
        return Err(Error::Invalid(
            "lms: signature shorter than its authentication path",
        ));
    }
    let c = &bytes[8..8 + ots.n];
    let y = &bytes[8 + ots.n..4 + ots_len];
    let path = &bytes[8 + ots_len..total];
    Ok((LmsSignature { q, c, y, path }, &bytes[total..]))
}

/// Algorithm 6a step 4: the root `Tc` from the candidate `Kc`, the leaf number and the authentication path.
fn lms_root_candidate(key: &LmsPublicKey, sig: &LmsSignature<'_>, kc: &Node) -> Node {
    let lms = key.lms;
    let m = lms.m;
    let mut node_num = (1u32 << lms.h) + sig.q;
    let mut leaf = LmHash::new(lms.hash);
    leaf.update(&key.id)
        .update(&node_num.to_be_bytes())
        .update(&D_LEAF)
        .update(&kc[..m]);
    let mut tmp = leaf.finish();
    for sibling in sig.path.chunks_exact(m) {
        let parent = node_num / 2;
        let mut h = LmHash::new(lms.hash);
        h.update(&key.id)
            .update(&parent.to_be_bytes())
            .update(&D_INTR);
        if node_num % 2 == 1 {
            h.update(sibling).update(&tmp[..m]);
        } else {
            h.update(&tmp[..m]).update(sibling);
        }
        tmp = h.finish();
        node_num = parent;
    }
    tmp
}

/// Steps 3 to 4 of Algorithm 6 given the finished message hash: compare the recomputed root with the key.
fn check_root(key: &LmsPublicKey, sig: &LmsSignature<'_>, q_hash: &Node) -> Result<()> {
    let kc = lmots_candidate_from_hash(key.ots, &key.id, sig.q, sig.y, q_hash);
    let tc = lms_root_candidate(key, sig, &kc);
    if ct::eq(&tc[..key.lms.m], &key.root[..key.lms.m]) {
        Ok(())
    } else {
        Err(Error::Invalid("lms: signature does not verify"))
    }
}

/// One whole LMS verification of `message` (used for the signed public keys of an HSS signature).
fn verify_level(key: &LmsPublicKey, sig: &LmsSignature<'_>, message: &[u8]) -> Result<()> {
    let mut h = message_hash_start(key.ots.hash, &key.id, sig.q, sig.c);
    h.update(message);
    check_root(key, sig, &h.finish())
}

/// A streaming verifier of one LMS or HSS signature.
///
/// Build it with [`Verifier::hss`] or [`Verifier::lms`]: that checks the structure of the whole signature and, for an
/// HSS signature, every signed public key above the message. Then feed the message with [`update`](Self::update) in
/// as many pieces as convenient and call [`finish`](Self::finish) for the verdict. The verdict is only meaningful
/// from `finish`.
pub struct Verifier<'a> {
    key: LmsPublicKey,
    sig: LmsSignature<'a>,
    hasher: LmHash,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl<'a> Verifier<'a> {
    /// Start verifying an HSS `signature` (`u32str(Nspk) || signed_pub_key[0] || ... || sig[Nspk]`, RFC 8554 section
    /// 6.2) under an HSS public key: the structure is checked, and each LMS signature of a signed public key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for anything malformed, a level count that is not `L`, trailing octets, mixed hash functions
    /// or a signed public key that does not verify; [`Error::Unsupported`] for an unassigned typecode.
    pub fn hss(public_key: &[u8], signature: &'a [u8]) -> Result<Self> {
        let key = HssPublicKey::parse(public_key)?;
        Self::hss_with_key(&key, signature)
    }

    fn hss_with_key(public_key: &HssPublicKey, signature: &'a [u8]) -> Result<Self> {
        if signature.len() < 4 {
            return Err(Error::Invalid(
                "hss: signature shorter than its level count",
            ));
        }
        let nspk = be32(signature);
        if nspk.checked_add(1) != Some(public_key.levels) {
            return Err(Error::Invalid(
                "hss: signature level count differs from the key",
            ));
        }
        let mut key = public_key.top;
        let mut rest = &signature[4..];
        for _ in 0..nspk {
            let (sig, after_sig) = parse_lms_signature(rest, &key)?;
            let (next, after_key) = LmsPublicKey::parse_prefix(after_sig)?;
            if next.lms.hash != public_key.top.lms.hash {
                return Err(Error::Invalid("hss: levels use different hash functions"));
            }
            let signed = &after_sig[..after_sig.len() - after_key.len()];
            verify_level(&key, &sig, signed)?;
            key = next;
            rest = after_key;
        }
        Self::lms_from_rest(&key, rest)
    }

    /// Start verifying a bare LMS `signature` (`u32str(q) || lmots_signature || u32str(type) || path[0..h]`, RFC 8554
    /// section 5.4) under a bare LMS public key (section 5.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for anything malformed or a length that is not exact; [`Error::Unsupported`] for an
    /// unassigned typecode.
    pub fn lms(public_key: &[u8], signature: &'a [u8]) -> Result<Self> {
        let key = LmsPublicKey::parse(public_key)?;
        Self::lms_from_rest(&key, signature)
    }

    fn lms_from_rest(key: &LmsPublicKey, bytes: &'a [u8]) -> Result<Self> {
        let (sig, rest) = parse_lms_signature(bytes, key)?;
        if !rest.is_empty() {
            return Err(Error::Invalid("lms: octets after the signature"));
        }
        let hasher = message_hash_start(key.ots.hash, &key.id, sig.q, sig.c);
        Ok(Self {
            key: *key,
            sig,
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
        let q_hash = self.hasher.finish();
        check_root(&self.key, &self.sig, &q_hash)
    }
}

/// Verify an **HSS** signature on `message` with an HSS public key (RFC 8554 sections 6.3, 5.4.2, 4.6): the key is
/// `u32str(L) || lms_public_key`, the signature `u32str(L - 1) || signed_pub_key[0] || ... || lms_signature`. A key
/// with `L = 1` verifies what [`verify_lms`] does, behind a four-octet count.
///
/// # Errors
///
/// [`Error::Invalid`] for a malformed key or signature or a signature that does not verify, [`Error::Unsupported`] for
/// an unassigned parameter set typecode.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::hss(public_key, signature)?;
    v.update(message);
    v.finish()
}

/// Verify a bare LMS signature on `message` with a bare LMS public key (RFC 8554 Algorithm 6, the form NIST ACVP
/// uses).
///
/// # Errors
///
/// As [`verify`].
pub fn verify_lms(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::lms(public_key, signature)?;
    v.update(message);
    v.finish()
}
