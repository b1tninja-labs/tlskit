//! Signature verification for an [`Authenticator`](crate::auth::Authenticator), without parsing X.509.
//!
//! The caller extracts the signer's public key from the certificate (RSA modulus and exponent octets, or an
//! uncompressed SEC1 point) and hands it, with the [`SignatureScheme`], the signed content and the signature, to
//! [`verify`]. The helper hashes the content with the scheme's hash, checks that the scheme is allowed for the
//! protocol version and matches the key, and verifies with this crate's [`rsa`](crate::rsa) and
//! [`ecdsa`] modules.
//!
//! # Rules applied
//!
//! * TLS 1.3 (RFC 9846 section 4.3.3 and 4.5.2): only `rsa_pss_rsae_*`, `rsa_pss_pss_*` and the ECDSA schemes are
//!   valid in a `CertificateVerify`; `rsa_pkcs1_*` and the SHA-1 schemes are not, whatever the flag. RSASSA-PSS uses
//!   the scheme's hash for the message and for MGF1 and a salt as long as the digest. An ECDSA scheme names its
//!   curve and the key must be on it. The ECDSA signature is a DER `ECDSA-Sig-Value`.
//! * TLS 1.2 (and DTLS 1.2, which has the same rules): `rsa_pkcs1_sha256/384/512` and the same ECDSA schemes; RSASSA-PSS
//!   must also be accepted (RFC 9846 section 4.3.3, last bullets); an ECDSA signature may use any curve (the old
//!   semantics did not constrain it), so the key's curve is not compared with the scheme's. SHA-1 schemes are refused
//!   unless [`Policy::allow_legacy`] is set. So is an ECDSA pair where the hash is weaker than the key's curve
//!   (SHA-256 on P-384); this is a policy choice of this helper, not a rule of the RFC.
//!   MD5 and SHA-224 pairs are not implemented and not recognised (RFC 9846 section 4.3.3: MUST NOT be used).
//! * `mldsa44`, `mldsa65` and `mldsa87` (`0x0904` to `0x0906`, Internet-Draft `draft-ietf-tls-mldsa-06`, work in
//!   progress) are valid in a TLS 1.3 `CertificateVerify` only, verified with pure `ML-DSA.Verify` (FIPS 204 Algorithm
//!   3) over the signed content with the **empty** context string, as the draft requires; the key is the raw FIPS 204
//!   public key ([`PublicKeyMaterial::MlDsa`]) and its length must be that of the scheme's parameter set
//!   (1312, 1952 or 2592 octets). The pre-hash variant `HashML-DSA` is not used (RFC 9881 section 8.3). A certificate
//!   signature uses the same empty context (RFC 9881 section 3). ML-DSA under TLS 1.2 is `illegal_parameter`: the draft
//!   covers TLS 1.3 only.
//! * `ecdsa_secp521r1_sha512` is verified over P-521 (a 133-octet point) with SHA-512; with SHA-256 or SHA-384 on a P-521
//!   key, TLS 1.2 refuses the pair unless [`Policy::allow_legacy`] is set, as for P-384.
//! * `ed25519` and `ed448` (RFC 8032 `PureEdDSA`; RFC 9846 section 4.3.3, RFC 8422 sections 5.1.3 and 5.10) are valid
//!   in TLS 1.3 and TLS 1.2: the signed content is verified as it is, not pre-hashed, Ed448 with the **empty**
//!   context. The key is the raw 32 or 57 octets of the `subjectPublicKey` ([`PublicKeyMaterial::Ed25519`],
//!   [`PublicKeyMaterial::Ed448`]; RFC 8410 section 4).
//!
//! # Errors
//!
//! A signature that does not verify, including one of the wrong length or malformed DER, is
//! `Error::Alert(Alert::DecryptError)` (RFC 9846 section 6.2: a handshake cryptographic operation failed; RFC 5246
//! section 7.2.2 says the same for a signature that cannot be verified). A scheme that is not permitted for the
//! version, is unknown, or does not fit the key type, curve or policy is `Error::Alert(Alert::IllegalParameter)`
//! (a field in the handshake was incorrect). A key the caller handed over that cannot be parsed is
//! `Error::Alert(Alert::BadCertificate)`; that alert choice is unverified (see `docs/notes/sigverify.md`).

//!
//! # Example
//!
//! Sign with a P-256 key (the way a test peer would) and verify through the helper, as an Authenticator does with the
//! `signed_content` and `signature` it is handed. The fixed nonce is for the example only.
//!
//! ```
//! use tlskit::auth::SignatureScheme;
//! use tlskit::hash::Hash;
//! use tlskit::sha2::Sha256;
//! use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
//! use tlskit::{Alert, Error, ecdsa, p256};
//!
//! let key = p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap();
//! let point = key.public_key().to_sec1_uncompressed();
//! let content = b"64 spaces, a context string, a zero octet and a transcript hash";
//!
//! let digest = Sha256::digest(content);
//! let raw = ecdsa::p256::sign_with_nonce(&key, digest.as_bytes(), &[0x33; 32]).unwrap();
//! let der = ecdsa::p256::encode_der(&raw).unwrap();
//!
//! let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
//! let public = PublicKeyMaterial::Ec(&point);
//! sigverify::verify(scheme, &public, content, &der, ProtocolVersion::Tls13).unwrap();
//!
//! // A bad signature is `decrypt_error`.
//! let mut bad = der.clone();
//! let last = bad.len() - 1;
//! bad[last] ^= 1;
//! assert_eq!(
//!     sigverify::verify(scheme, &public, content, &bad, ProtocolVersion::Tls13),
//!     Err(Error::Alert(Alert::DecryptError))
//! );
//!
//! // A SHA-1 scheme is never valid in a TLS 1.3 CertificateVerify: `illegal_parameter`, before any key is looked at.
//! assert_eq!(
//!     sigverify::verify(sigverify::ECDSA_SHA1, &public, content, &der, ProtocolVersion::Tls13),
//!     Err(Error::Alert(Alert::IllegalParameter))
//! );
//! // In TLS 1.2 it is refused too, unless the caller's policy allows legacy schemes (this signature is SHA-256, so it
//! // then fails as a bad signature instead).
//! let legacy = sigverify::Policy::default().with_allow_legacy(true);
//! assert_eq!(
//!     sigverify::verify(sigverify::ECDSA_SHA1, &public, content, &der, ProtocolVersion::Tls12),
//!     Err(Error::Alert(Alert::IllegalParameter))
//! );
//! assert_eq!(
//!     sigverify::verify_with_policy(sigverify::ECDSA_SHA1, &public, content, &der, ProtocolVersion::Tls12, legacy),
//!     Err(Error::Alert(Alert::DecryptError))
//! );
//! ```

use alloc::vec::Vec;

use crate::auth::SignatureScheme;
use crate::ecdsa;
use crate::error::{Alert, Error};
use crate::hash::Hash;
use crate::md5::Md5;
use crate::mldsa::{self, ParameterSet};
use crate::rsa::{
    HashAlg, MAX_EXPONENT_BITS, MIN_MODULUS_BITS, RsaHasher, RsaPublicKey, RsaVerifyPolicy,
};
use crate::sha1::Sha1;
use crate::sha2::{Sha256, Sha384, Sha512};
use crate::{ed448, ed25519};
use crate::{p256, p384, p521};

/// `rsa_pss_pss_sha256` (RFC 9846 section 4.3.3).
pub const RSA_PSS_PSS_SHA256: SignatureScheme = SignatureScheme(0x0809);
/// `rsa_pss_pss_sha384`.
pub const RSA_PSS_PSS_SHA384: SignatureScheme = SignatureScheme(0x080a);
/// `rsa_pss_pss_sha512`.
pub const RSA_PSS_PSS_SHA512: SignatureScheme = SignatureScheme(0x080b);
/// `ecdsa_secp521r1_sha512`.
pub const ECDSA_SECP521R1_SHA512: SignatureScheme = SignatureScheme(0x0603);
/// `mldsa44` (`draft-ietf-tls-mldsa-06`): ML-DSA-44, FIPS 204.
pub const MLDSA44: SignatureScheme = SignatureScheme::MLDSA44;
/// `mldsa65` (`draft-ietf-tls-mldsa-06`): ML-DSA-65, FIPS 204.
pub const MLDSA65: SignatureScheme = SignatureScheme::MLDSA65;
/// `mldsa87` (`draft-ietf-tls-mldsa-06`): ML-DSA-87, FIPS 204, the CNSA 2.0 signature algorithm.
pub const MLDSA87: SignatureScheme = SignatureScheme::MLDSA87;
/// `ed25519` (RFC 8032 section 5.1, `PureEdDSA`).
pub const ED25519: SignatureScheme = SignatureScheme(0x0807);
/// `ed448` (RFC 8032 section 5.2, `PureEdDSA`, empty context).
pub const ED448: SignatureScheme = SignatureScheme(0x0808);
/// `rsa_pkcs1_sha1` (legacy; never valid in TLS 1.3, TLS 1.2 only under [`Policy::allow_legacy`]).
pub const RSA_PKCS1_SHA1: SignatureScheme = SignatureScheme(0x0201);
/// `ecdsa_sha1` (legacy, as above).
pub const ECDSA_SHA1: SignatureScheme = SignatureScheme(0x0203);

/// The signature of an RSA `ServerKeyExchange` in TLS 1.0 and 1.1: PKCS #1 block type 1 over the 36 octets
/// `MD5(m) || SHA-1(m)` with no `DigestInfo` (RFC 2246 sections 4.7 and 7.4.3). The value is a private-use code point
/// of this crate (`0xFE01`), **never sent on the wire**: those versions have no `signature_algorithms`. It is valid
/// only under [`ProtocolVersion::Tls10`] and [`ProtocolVersion::Tls11`]; under TLS 1.2 and 1.3 it is
/// `illegal_parameter`.
pub const LEGACY_RSA_MD5_SHA1: SignatureScheme = SignatureScheme(0xFE01);

pub use crate::auth::ProtocolVersion;

/// Proof that the handshake signature of a peer was verified: what [`Verdict::Accept`](crate::auth::Verdict::Accept)
/// carries, so that an [`Authenticator`](crate::auth::Authenticator) cannot accept a peer whose signature it did not
/// check (`ROADMAP.md` D34). Only [`verify`] and [`verify_with_policy`] make one (and, for a caller that verifies with
/// other code, [`Proof::dangerously_assume_signature_verified`]).
///
/// A proof records what it proves: the SHA-256 of the protocol version, the scheme, the signed content and the
/// signature that were verified, and the public key they verified under. The engine that receives the verdict compares
/// the first with its own handshake and looks for the key in the peer's leaf certificate (or, for a raw public key, in
/// its `SubjectPublicKeyInfo`). A proof from another handshake, or made with a key the peer did not present, ends the
/// handshake with `internal_error`.
///
/// The key check is a search, not an X.509 parse (the engines parse no certificate): for RSA the DER of the two
/// `INTEGER`s of an `RSAPublicKey`, for every other type the key's octets must appear in the leaf. It cannot tell the
/// certificate's `subjectPublicKey` from the same octets elsewhere in it, so the caller still takes the key from the
/// field its certificate code names. A signature made with a key that is not in the leaf (a delegated credential, RFC
/// 9345) needs the explicit opt-out.
///
/// It cannot be made otherwise:
///
/// ```compile_fail
/// let verdict = tlskit::auth::Verdict::Accept;
/// let _: tlskit::auth::Verdict = verdict;
/// ```
///
/// ```compile_fail
/// let proof = tlskit::auth::Proof(None);
/// ```
///
/// ```compile_fail
/// let proof = tlskit::auth::Proof::default();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Proof(Option<Verified>);

#[derive(Clone, PartialEq, Eq)]
struct Verified {
    /// [`handshake_digest`] of what was verified.
    handshake: [u8; 32],
    /// The octets of the key as a certificate that carries it holds them.
    key: Vec<u8>,
}

impl Proof {
    /// The opt-out: asserts that the signature over `signed_content` was verified, under the key of the peer's leaf, by
    /// code this crate cannot see (a platform library, a delegated credential's key, a test that trusts everyone).
    ///
    /// **Nothing is checked, now or by the engine.** An `Authenticator` that returns this without having verified the
    /// signature accepts anyone who replays the peer's public certificate. Prefer [`verify`].
    #[must_use]
    pub const fn dangerously_assume_signature_verified() -> Self {
        Self(None)
    }

    /// Whether the proof is for the handshake with this digest and a key that `leaf` holds.
    pub(crate) fn covers(&self, handshake: &[u8; 32], leaf: &[u8]) -> bool {
        match &self.0 {
            None => true,
            Some(v) => {
                v.handshake == *handshake
                    && !v.key.is_empty()
                    && leaf.windows(v.key.len()).any(|w| w == v.key.as_slice())
            }
        }
    }
}

impl core::fmt::Debug for Proof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self.0 {
            Some(_) => "Proof(verified)",
            None => "Proof(assumed)",
        })
    }
}

/// What a [`Proof`] is bound to: the version, the scheme, the signed content and the signature, each length framed.
/// All of it has crossed the network or is derived from what did, so it is compared as ordinary data.
pub(crate) fn handshake_digest(
    version: ProtocolVersion,
    scheme: SignatureScheme,
    content: &[u8],
    sig: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[version as u8]);
    h.update(&scheme.0.to_be_bytes());
    for part in [content, sig] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part);
    }
    let mut out = [0; 32];
    out.copy_from_slice(h.finalize().as_bytes());
    out
}

/// The DER `INTEGER` of an unsigned big-endian number.
fn der_integer(value: &[u8], out: &mut Vec<u8>) {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let digits = &value[start..];
    let pad = digits.first().is_none_or(|b| b & 0x80 != 0);
    let len = digits.len() + usize::from(pad);
    out.push(0x02);
    if len < 0x80 {
        out.push(len.to_le_bytes()[0]);
    } else {
        let octets = len.to_be_bytes();
        let skip = octets.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (octets.len() - skip).to_le_bytes()[0]);
        out.extend_from_slice(&octets[skip..]);
    }
    if pad {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

/// The octets of `key` that a certificate carrying it holds: see [`Proof`].
fn key_octets(key: &PublicKeyMaterial<'_>) -> Vec<u8> {
    match key {
        PublicKeyMaterial::Rsa { modulus, exponent } => {
            let mut out = Vec::new();
            der_integer(modulus, &mut out);
            der_integer(exponent, &mut out);
            out
        }
        PublicKeyMaterial::Ec(k)
        | PublicKeyMaterial::MlDsa(k)
        | PublicKeyMaterial::Ed25519(k)
        | PublicKeyMaterial::Ed448(k) => k.to_vec(),
    }
}

/// The signer's public key, extracted by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKeyMaterial<'a> {
    /// RSA: big-endian modulus and public exponent octets (leading zeros allowed).
    Rsa {
        /// The modulus `n`.
        modulus: &'a [u8],
        /// The public exponent `e`.
        exponent: &'a [u8],
    },
    /// An uncompressed SEC1 point (`04 || X || Y`), 65 octets for P-256 and 97 for P-384.
    Ec(&'a [u8]),
    /// An ML-DSA public key as FIPS 204 Algorithm 22 encodes it (the `subjectPublicKey` octets of RFC 9881 section 4):
    /// 1312, 1952 or 2592 octets for ML-DSA-44, ML-DSA-65 and ML-DSA-87.
    MlDsa(&'a [u8]),
    /// An Ed25519 public key, 32 octets (RFC 8032 section 5.1.5).
    Ed25519(&'a [u8]),
    /// An Ed448 public key, 57 octets (RFC 8032 section 5.2.5).
    Ed448(&'a [u8]),
}

/// What the helper tolerates beyond the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// Accept SHA-1 schemes and ECDSA pairs whose hash is weaker than the curve, in TLS 1.2 only.
    pub allow_legacy: bool,
    /// How an RSASSA-PKCS1-v1_5 `DigestInfo` is read in TLS 1.2: [`RsaVerifyPolicy::Strict`] (the default, a
    /// documented deviation from RFC 5246 section 4.7) or [`RsaVerifyPolicy::AcceptMissingNullParameters`], which
    /// also accepts the block with absent hash parameters, as that section requires. No effect on TLS 1.3 (which
    /// refuses PKCS#1 v1.5 here) or on the legacy versions (no `DigestInfo`).
    pub rsa: RsaVerifyPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy {
    /// The default settings, usable in a constant.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allow_legacy: false,
            rsa: RsaVerifyPolicy::Strict,
        }
    }

    crate::setters! {
        const;
        with_allow_legacy => allow_legacy: bool,
        with_rsa => rsa: RsaVerifyPolicy,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pkcs1,
    Pss,
    Ecdsa(Curve),
    MlDsa(ParameterSet),
    Ed25519,
    Ed448,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

const ILLEGAL: Error = Error::Alert(Alert::IllegalParameter);
const DECRYPT: Error = Error::Alert(Alert::DecryptError);
const BAD_KEY: Error = Error::Alert(Alert::BadCertificate);

struct Spec {
    kind: Kind,
    hash: HashAlg,
    /// Valid in a TLS 1.3 `CertificateVerify`.
    tls13: bool,
}

fn classify(scheme: SignatureScheme) -> Result<Spec, Error> {
    let (kind, hash, tls13) = match scheme.0 {
        0x0401 => (Kind::Pkcs1, HashAlg::Sha256, false),
        0x0501 => (Kind::Pkcs1, HashAlg::Sha384, false),
        0x0601 => (Kind::Pkcs1, HashAlg::Sha512, false),
        0x0201 => (Kind::Pkcs1, HashAlg::Sha1, false),
        0x0403 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha256, true),
        0x0503 => (Kind::Ecdsa(Curve::P384), HashAlg::Sha384, true),
        0x0603 => (Kind::Ecdsa(Curve::P521), HashAlg::Sha512, true),
        0x0203 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha1, false),
        0x0804 | 0x0809 => (Kind::Pss, HashAlg::Sha256, true),
        0x0805 | 0x080a => (Kind::Pss, HashAlg::Sha384, true),
        0x0806 | 0x080b => (Kind::Pss, HashAlg::Sha512, true),
        0x0904 => (Kind::MlDsa(ParameterSet::MlDsa44), HashAlg::Sha256, true),
        0x0905 => (Kind::MlDsa(ParameterSet::MlDsa65), HashAlg::Sha256, true),
        0x0906 => (Kind::MlDsa(ParameterSet::MlDsa87), HashAlg::Sha256, true),
        // `EdDSA` hashes the message itself: the `hash` of the spec is unused.
        0x0807 => (Kind::Ed25519, HashAlg::Sha512, true),
        0x0808 => (Kind::Ed448, HashAlg::Sha512, true),
        _ => return Err(ILLEGAL),
    };
    Ok(Spec { kind, hash, tls13 })
}

/// An [`RsaHasher`] over the crate's own SHA-1 and SHA-2.
pub(crate) struct Hasher;

impl RsaHasher for Hasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        fn run<H: Hash>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = H::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().as_bytes().to_vec()
        }
        match alg {
            HashAlg::Sha1 => run::<Sha1>(parts),
            HashAlg::Sha256 => run::<Sha256>(parts),
            HashAlg::Sha384 => run::<Sha384>(parts),
            HashAlg::Sha512 => run::<Sha512>(parts),
            // `HashAlg` is non-exhaustive and no scheme here names another hash: an empty digest fails any check.
            _ => Vec::new(),
        }
    }
}

fn strength(h: HashAlg) -> u32 {
    match h {
        HashAlg::Sha256 => 256,
        HashAlg::Sha384 => 384,
        HashAlg::Sha512 => 512,
        _ => 0,
    }
}

/// The signatures of TLS 1.0 and 1.1: [`LEGACY_RSA_MD5_SHA1`] with an RSA key and [`ECDSA_SHA1`] (RFC 4492 section
/// 5.4, SHA-1 over the signed content, any curve) with an EC key. Nothing else is valid there. The version is the
/// caller's opt-in, so [`Policy::allow_legacy`] is not consulted.
fn verify_legacy(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    match (scheme, key) {
        (LEGACY_RSA_MD5_SHA1, PublicKeyMaterial::Rsa { modulus, exponent }) => {
            let k = rsa_public_key(modulus, exponent)?;
            let mut block = [0u8; 36];
            block[..16].copy_from_slice(Md5::digest(content).as_bytes());
            block[16..].copy_from_slice(Sha1::digest(content).as_bytes());
            k.verify_pkcs1_v15_raw(&block, sig).map_err(|_| DECRYPT)
        }
        (ECDSA_SHA1, PublicKeyMaterial::Ec(point)) => {
            let digest = Sha1::digest(content);
            let r = match point.len() {
                65 => {
                    let q = p256::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p256::verify_der(&q, digest.as_bytes(), sig)
                }
                97 => {
                    let q = p384::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p384::verify_der(&q, digest.as_bytes(), sig)
                }
                _ => return Err(BAD_KEY),
            };
            r.map_err(|_| DECRYPT)
        }
        _ => Err(ILLEGAL),
    }
}

/// `ML-DSA.Verify` of `content` with the empty context (`draft-ietf-tls-mldsa-06` section 3.2, RFC 9881 section 3).
fn verify_mldsa(
    set: ParameterSet,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let PublicKeyMaterial::MlDsa(pk) = key else {
        return Err(ILLEGAL);
    };
    // A key that is no ML-DSA key at all is a bad certificate; one of another parameter set than the scheme names is
    // a scheme that does not fit the key, as for a curve.
    let have = ParameterSet::from_public_key_len(pk.len()).ok_or(BAD_KEY)?;
    if have != set {
        return Err(ILLEGAL);
    }
    mldsa::verify(pk, content, &[], sig).map_err(|_| DECRYPT)
}

/// A peer's RSA key, held to the library's limits: at least [`MIN_MODULUS_BITS`](crate::rsa::MIN_MODULUS_BITS) of
/// modulus and at most [`MAX_EXPONENT_BITS`](crate::rsa::MAX_EXPONENT_BITS) of exponent. `cryptokit` 0.2 leaves both
/// to its caller.
fn rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<RsaPublicKey, Error> {
    let key = RsaPublicKey::from_be_bytes(modulus, exponent).map_err(|_| BAD_KEY)?;
    if key.modulus_bits() < MIN_MODULUS_BITS || key.exponent_bits() > MAX_EXPONENT_BITS {
        return Err(BAD_KEY);
    }
    Ok(key)
}

/// `PureEdDSA` verification of `content` itself (RFC 8032 sections 5.1.7 and 5.2.7; Ed448 with the empty context,
/// RFC 8422 section 5.10).
fn verify_eddsa(
    kind: Kind,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    match (kind, key) {
        (Kind::Ed25519, PublicKeyMaterial::Ed25519(pk)) => {
            let pk = (*pk).try_into().map_err(|_| BAD_KEY)?;
            let sig = sig.try_into().map_err(|_| DECRYPT)?;
            ed25519::verify(pk, content, sig).map_err(|_| DECRYPT)
        }
        (Kind::Ed448, PublicKeyMaterial::Ed448(pk)) => {
            let pk = (*pk).try_into().map_err(|_| BAD_KEY)?;
            let sig = sig.try_into().map_err(|_| DECRYPT)?;
            ed448::verify(pk, content, sig).map_err(|_| DECRYPT)
        }
        _ => Err(ILLEGAL),
    }
}

/// Verifies `sig` over `content` with the strict [`Policy`]. The [`Proof`] it returns is what an `Authenticator`
/// accepts a peer with.
///
/// # Errors
///
/// See the module documentation.
pub fn verify(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
    version: ProtocolVersion,
) -> Result<Proof, Error> {
    verify_with_policy(scheme, key, content, sig, version, Policy::default())
}

/// Verifies `sig` over `content` under `policy`.
///
/// # Errors
///
/// See the module documentation.
pub fn verify_with_policy(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
    version: ProtocolVersion,
    policy: Policy,
) -> Result<Proof, Error> {
    check(scheme, key, content, sig, version, policy)?;
    Ok(Proof(Some(Verified {
        handshake: handshake_digest(version, scheme, content, sig),
        key: key_octets(key),
    })))
}

/// The verification itself.
fn check(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
    version: ProtocolVersion,
    policy: Policy,
) -> Result<(), Error> {
    if version < ProtocolVersion::Tls12 {
        return verify_legacy(scheme, key, content, sig);
    }
    let spec = classify(scheme)?;
    let legacy_hash = spec.hash == HashAlg::Sha1;
    match version {
        ProtocolVersion::Tls13 if !spec.tls13 => return Err(ILLEGAL),
        ProtocolVersion::Tls12 if legacy_hash && !policy.allow_legacy => return Err(ILLEGAL),
        _ => {}
    }
    if let Kind::MlDsa(set) = spec.kind {
        // ML-DSA hashes the message itself (the `hash` of the spec is unused); the draft covers TLS 1.3 only.
        if version != ProtocolVersion::Tls13 {
            return Err(ILLEGAL);
        }
        return verify_mldsa(set, key, content, sig);
    }
    if matches!(spec.kind, Kind::Ed25519 | Kind::Ed448) {
        return verify_eddsa(spec.kind, key, content, sig);
    }
    let hasher = Hasher;
    let digest = hasher.digest(spec.hash, &[content]);
    match (spec.kind, key) {
        (Kind::Pkcs1 | Kind::Pss, PublicKeyMaterial::Rsa { modulus, exponent }) => {
            let k = rsa_public_key(modulus, exponent)?;
            let r = if spec.kind == Kind::Pkcs1 {
                k.verify_pkcs1_v15_with_policy(spec.hash, &digest, sig, policy.rsa)
            } else {
                let salt = spec.hash.digest_len();
                k.verify_pss(&hasher, spec.hash, spec.hash, salt, &digest, sig)
            };
            r.map_err(|_| DECRYPT)
        }
        (Kind::Ecdsa(want), PublicKeyMaterial::Ec(point)) => {
            let have = match point.len() {
                65 => Curve::P256,
                97 => Curve::P384,
                133 => Curve::P521,
                _ => return Err(BAD_KEY),
            };
            if version == ProtocolVersion::Tls13 && have != want {
                return Err(ILLEGAL);
            }
            let weak = match have {
                Curve::P256 => false,
                Curve::P384 => strength(spec.hash) < 384,
                Curve::P521 => strength(spec.hash) < 512,
            };
            if version == ProtocolVersion::Tls12 && weak && !policy.allow_legacy {
                return Err(ILLEGAL);
            }
            let r = match have {
                Curve::P256 => {
                    let q = p256::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p256::verify_der(&q, &digest, sig)
                }
                Curve::P384 => {
                    let q = p384::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p384::verify_der(&q, &digest, sig)
                }
                Curve::P521 => {
                    let q = p521::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p521::verify_der(&q, &digest, sig)
                }
            };
            r.map_err(|_| DECRYPT)
        }
        _ => Err(ILLEGAL),
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn a_proof_is_bound_to_every_part_of_what_was_verified() {
        let base = handshake_digest(ProtocolVersion::Tls13, ED25519, b"content", b"sig");
        for other in [
            handshake_digest(ProtocolVersion::Tls12, ED25519, b"content", b"sig"),
            handshake_digest(ProtocolVersion::Tls13, ED448, b"content", b"sig"),
            handshake_digest(ProtocolVersion::Tls13, ED25519, b"contenu", b"sig"),
            handshake_digest(ProtocolVersion::Tls13, ED25519, b"content", b"gis"),
            handshake_digest(ProtocolVersion::Tls13, ED25519, b"contents", b"ig"),
        ] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn an_rsa_key_is_found_only_as_its_two_integers() {
        let modulus = [0, 0xc1, 0x22, 0x33];
        let exponent = [0x01, 0x00, 0x01];
        let needle = key_octets(&PublicKeyMaterial::Rsa {
            modulus: &modulus,
            exponent: &exponent,
        });
        assert_eq!(
            needle,
            [
                0x02, 0x04, 0x00, 0xc1, 0x22, 0x33, 0x02, 0x03, 0x01, 0x00, 0x01
            ]
        );
        let proof = Proof(Some(Verified {
            handshake: [7; 32],
            key: needle.clone(),
        }));
        let leaf = [&[0x30, 0x0b][..], &needle].concat();
        assert!(proof.covers(&[7; 32], &leaf));
        assert!(!proof.covers(&[8; 32], &leaf));
        // The modulus alone, with another exponent, is another key.
        let other = [&needle[..6], &[0x02, 0x01, 0x03]].concat();
        assert!(!proof.covers(&[7; 32], &other));
        assert!(!proof.covers(&[7; 32], &[]));
        let mut long = Vec::new();
        der_integer(&[0x80; 256], &mut long);
        assert_eq!(long[..5], [0x02, 0x82, 0x01, 0x01, 0x00]);
    }
}
