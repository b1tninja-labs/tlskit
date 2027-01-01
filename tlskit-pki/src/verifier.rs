//! [`TlskitVerifier`] and [`TlskitDigests`]: what `certpath` asks its caller to compute, over tlskit's primitives. The
//! one implementation of both in this crate: [`crate::chain::ChainAuthenticator`] uses them, and a caller that runs
//! `certpath` itself may too (`ROADMAP.md` D43; until 2026-12-31 they were the extra `certpath-tlskit` of the `certpath`
//! repository).
//!
//! # Signature algorithms
//!
//! | Identifier | Scheme | Key |
//! |---|---|---|
//! | `sha256/384/512WithRSAEncryption` | `rsa_pkcs1_sha256/384/512` | `rsaEncryption` |
//! | RSASSA-PSS with SHA-256, SHA-384 or SHA-512, MGF1 of the same hash, a salt of the digest length | `rsa_pss_rsae_*`, `rsa_pss_pss_*` | `rsaEncryption`, `id-RSASSA-PSS` (with its hash, if it names one) |
//! | `ecdsa-with-SHA256/384/512` | the ECDSA schemes | P-256, P-384, P-521, with a hash at least as strong as the curve |
//! | `id-Ed25519`, `id-Ed448` | `ed25519`, `ed448` | the same |
//! | `id-ml-dsa-44/65/87` (RFC 9881: pure ML-DSA, empty context) | `mldsa44/65/87` | the same parameter set |
//! | `sha1WithRSAEncryption`, **only with [`TlskitVerifier::allow_legacy`]** | `rsa_pkcs1_sha1` | `rsaEncryption` |
//!
//! Both switches are off by default and are the caller's policy. An ECDSA hash weaker than the key's curve (SHA-256
//! under a P-384 or P-521 key) is refused unless [`TlskitVerifier::allow_weak_ecdsa_hash`] or
//! [`TlskitVerifier::allow_legacy`] is set; the first admits nothing else, SHA-1 included. Nothing admits MD2, MD5, SHA-224, ECDSA with SHA-1, DSA, HashML-DSA, SLH-DSA, HSS or XMSS.
//!
//! The parameters of the identifier and of the key are read strictly (x509kit, [`tlskit::spki`]). An algorithm, or a
//! key, that cannot be used is [`Verdict::Unsupported`]; a signature that does not verify, or that a key of another
//! type would have to verify, is [`Verdict::Rejected`]. Both fail the path.
//!
//! A certificate signature is not a handshake: the [`tlskit::auth::Proof`] that `sigverify` returns is dropped here, and
//! cannot accept a peer, since it is bound to what was verified and this is not the transcript (`ROADMAP.md` D34).
//!
//! # Example
//!
//! ```
//! use tlskit_pki::verifier::{TlskitVerifier, scheme_of};
//!
//! let strict = TlskitVerifier::default();
//! assert!(!strict.allow_legacy);
//! let legacy = TlskitVerifier::new().with_allow_legacy(true);
//! let sha1 = x509kit::AlgorithmIdentifier::decode(&[
//!     0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
//! ])
//! .unwrap();
//! assert_eq!(scheme_of(&sha1.oid, strict.allow_legacy), None);
//! assert!(scheme_of(&sha1.oid, legacy.allow_legacy).is_some());
//! ```

use certpath::ocsp::DigestProvider;
use certpath::{SignatureRequest, SignatureVerifier, Verdict};
use tlskit::Alert;
use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::sigverify;
use tlskit::spki::{self, PublicKey};
use x509kit::algorithms_more::{ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87};
use x509kit::{
    HashAlgorithm, MaskGen, ObjectIdentifier, PssParams, SignatureScheme as Algorithm, oids,
};

/// `certpath`'s [`SignatureVerifier`] over [`tlskit::sigverify`]. The default is strict. See the
/// [module documentation](self).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlskitVerifier {
    /// Accept `sha1WithRSAEncryption`, and an ECDSA hash weaker than the key's curve. Off by default.
    pub allow_legacy: bool,
    /// Accept an ECDSA hash weaker than the key's curve (SHA-256 under a P-384 key), and nothing else that is refused
    /// by default. Off by default.
    pub allow_weak_ecdsa_hash: bool,
}

impl TlskitVerifier {
    /// The strict verifier, as [`Default`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allow_legacy: false,
            allow_weak_ecdsa_hash: false,
        }
    }

    /// Sets [`TlskitVerifier::allow_legacy`].
    #[must_use]
    pub const fn with_allow_legacy(mut self, allow_legacy: bool) -> Self {
        self.allow_legacy = allow_legacy;
        self
    }

    /// Sets [`TlskitVerifier::allow_weak_ecdsa_hash`].
    #[must_use]
    pub const fn with_allow_weak_ecdsa_hash(mut self, allow: bool) -> Self {
        self.allow_weak_ecdsa_hash = allow;
        self
    }
}

/// The `SignatureScheme` that an X.509 signature algorithm identifier names by its object identifier alone.
///
/// `None` for an algorithm that is not verified, for SHA-1 unless `allow_legacy`, and for RSASSA-PSS, whose scheme
/// depends on the identifier's parameters and the key's type: [`TlskitVerifier`] reads those.
#[must_use]
pub fn scheme_of(oid: &ObjectIdentifier<'_>, allow_legacy: bool) -> Option<SignatureScheme> {
    let is = |arcs: &[u64]| oids::is(oid, arcs);
    Some(if is(oids::SHA256_WITH_RSA_ENCRYPTION) {
        SignatureScheme::RSA_PKCS1_SHA256
    } else if is(oids::SHA384_WITH_RSA_ENCRYPTION) {
        SignatureScheme::RSA_PKCS1_SHA384
    } else if is(oids::SHA512_WITH_RSA_ENCRYPTION) {
        SignatureScheme::RSA_PKCS1_SHA512
    } else if is(oids::ECDSA_WITH_SHA256) {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    } else if is(oids::ECDSA_WITH_SHA384) {
        SignatureScheme::ECDSA_SECP384R1_SHA384
    } else if is(oids::ECDSA_WITH_SHA512) {
        SignatureScheme::ECDSA_SECP521R1_SHA512
    } else if is(oids::ID_ED25519) {
        sigverify::ED25519
    } else if is(oids::ID_ED448) {
        sigverify::ED448
    } else if is(ID_ML_DSA_44) {
        sigverify::MLDSA44
    } else if is(ID_ML_DSA_65) {
        sigverify::MLDSA65
    } else if is(ID_ML_DSA_87) {
        sigverify::MLDSA87
    } else if allow_legacy && is(oids::SHA1_WITH_RSA_ENCRYPTION) {
        sigverify::RSA_PKCS1_SHA1
    } else {
        return None;
    })
}

/// The scheme of RSASSA-PSS parameters that TLS has a code point for.
fn pss_scheme(p: &PssParams<'_>, key_is_pss: bool) -> Option<SignatureScheme> {
    let (digest_len, rsae, pss) = match p.hash {
        HashAlgorithm::Sha256 => (
            32,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            sigverify::RSA_PSS_PSS_SHA256,
        ),
        HashAlgorithm::Sha384 => (
            48,
            SignatureScheme::RSA_PSS_RSAE_SHA384,
            sigverify::RSA_PSS_PSS_SHA384,
        ),
        HashAlgorithm::Sha512 => (
            64,
            SignatureScheme::RSA_PSS_RSAE_SHA512,
            sigverify::RSA_PSS_PSS_SHA512,
        ),
        _ => return None,
    };
    if p.check().is_err() || p.mask_gen != MaskGen::Mgf1(p.hash) || p.salt_length != digest_len {
        return None;
    }
    Some(if key_is_pss { pss } else { rsae })
}

impl SignatureVerifier for TlskitVerifier {
    fn verify(&self, request: &SignatureRequest<'_>) -> Verdict {
        let Ok(public) = spki::public_key(&request.key.spki) else {
            return Verdict::Unsupported;
        };
        let Ok(algorithm) = request.signature_algorithm.signature_algorithm() else {
            return Verdict::Unsupported;
        };
        let scheme = match algorithm.scheme {
            Algorithm::RsaPss(p) => pss_scheme(&p, matches!(public, PublicKey::RsaPss { .. })),
            _ => scheme_of(&request.signature_algorithm.oid, self.allow_legacy),
        };
        let Some(scheme) = scheme else {
            return Verdict::Unsupported;
        };
        if !public.admits_scheme(scheme) {
            return Verdict::Rejected;
        }
        // A certificate signature is not bound to a TLS version. The TLS 1.2 rules are the ones under which PKCS#1 v1.5
        // is a signature and an ECDSA key may sign with another hash than its curve's (the two switches decide whether a
        // weaker one counts). ML-DSA exists only under the TLS 1.3 rules.
        let version = if matches!(algorithm.scheme, Algorithm::MlDsa(_)) {
            ProtocolVersion::Tls13
        } else {
            ProtocolVersion::Tls12
        };
        // `sigverify` has one switch for SHA-1 and for a weak ECDSA hash. For an ECDSA scheme here it can only mean
        // the latter, since no ECDSA with SHA-1 is mapped to a scheme.
        let weak_ecdsa =
            self.allow_weak_ecdsa_hash && matches!(algorithm.scheme, Algorithm::Ecdsa { .. });
        let policy =
            sigverify::Policy::default().with_allow_legacy(self.allow_legacy || weak_ecdsa);
        match sigverify::verify_with_policy(
            scheme,
            &public.material(),
            request.signed,
            request.signature,
            version,
            policy,
        ) {
            Ok(_) => Verdict::Accepted,
            Err(tlskit::Error::Alert(Alert::DecryptError | Alert::BadCertificate)) => {
                Verdict::Rejected
            }
            Err(_) => Verdict::Unsupported,
        }
    }
}

/// `certpath`'s [`DigestProvider`]: SHA-1 and SHA-2 for the `CertID` and `KeyHash` of an OCSP response (RFC 6960
/// section 4.1.1). SHA-1 here names a certificate and a key; it signs nothing. Any other algorithm answers `None`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TlskitDigests;

impl DigestProvider for TlskitDigests {
    fn digest(
        &self,
        algorithm: &HashAlgorithm<'_>,
        data: &[u8],
        out: &mut [u8; 64],
    ) -> Option<usize> {
        let mut put = |d: &[u8]| {
            out[..d.len()].copy_from_slice(d);
            Some(d.len())
        };
        match algorithm {
            HashAlgorithm::Sha1 => put(&tlskit::sha1::sha1(data)),
            HashAlgorithm::Sha224 => put(&tlskit::sha2::sha224(data)),
            HashAlgorithm::Sha256 => put(&tlskit::sha2::sha256(data)),
            HashAlgorithm::Sha384 => put(&tlskit::sha2::sha384(data)),
            HashAlgorithm::Sha512 => put(&tlskit::sha2::sha512(data)),
            _ => None,
        }
    }
}
