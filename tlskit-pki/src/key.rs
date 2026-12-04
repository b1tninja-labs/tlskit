//! Private keys for a test peer: pemkit's neutral structs (`RsaPrivate`, `EcPrivate`) turned into tlskit's key
//! types, with the arithmetic that pemkit leaves to its caller.
//!
//! pemkit reads PKCS#8 `PrivateKeyInfo` (RFC 5958 §2), `RSAPrivateKey` (RFC 8017 A.1.2) and `ECPrivateKey`
//! (RFC 5915 §3) structure only. This module adds, for `rsaEncryption`, `p * q = n` and tlskit's `check_pair`
//! on `(n, e, d)`; for `id-ecPublicKey` on `secp256r1` or `secp384r1`, the exact scalar length of RFC 5915 §3¶4,
//! the range check of tlskit's `SecretKey`, and equality of an embedded `publicKey` with the point derived from
//! the scalar. Any other curve or algorithm is [`Error::Unsupported`].
//!
//! Encrypted keys are refused with [`Error::EncryptedKey`]. The containers are read as strict DER, where RFC 5958
//! §2 says a receiver MUST support BER (a recorded deviation, `docs/notes/tlskit-pki.md`). Secret octets are
//! wiped by pemkit's own types on drop, and the tlskit key types redact `Debug` and zeroize on drop.

use crate::error::{Error, Result};
use pemkit::oids::NamedCurve;
use pemkit::{EcPrivate, Encoding, RsaPrivate};
use tlskit::bignum::Uint;
use tlskit::rsa::RsaPrivateKey;
use tlskit::{p256, p384};

/// The two curves tlskit can verify and sign on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// `secp256r1` (NIST P-256).
    P256,
    /// `secp384r1` (NIST P-384).
    P384,
}

impl Curve {
    const fn named(self) -> NamedCurve {
        match self {
            Self::P256 => NamedCurve::Secp256r1,
            Self::P384 => NamedCurve::Secp384r1,
        }
    }
}

/// A loaded private key. `Debug` prints the kind only.
pub enum PrivateKey {
    /// An RSA key (`n`, `e`, `d`).
    Rsa(RsaPrivateKey),
    /// A P-256 key.
    P256(p256::SecretKey),
    /// A P-384 key.
    P384(p384::SecretKey),
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Rsa(_) => "PrivateKey::Rsa(..)",
            Self::P256(_) => "PrivateKey::P256(..)",
            Self::P384(_) => "PrivateKey::P384(..)",
        })
    }
}

/// Load the first private key of a PEM text.
///
/// Accepts the labels `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1) and `EC PRIVATE KEY` (SEC1); other
/// blocks (a certificate, `EC PARAMETERS`) are skipped, so a combined file works.
///
/// # Errors
///
/// [`Error::EncryptedKey`] for `ENCRYPTED PRIVATE KEY` or a legacy `Proc-Type: 4,ENCRYPTED` block,
/// [`Error::Invalid`] if no private key is present, and whatever the conversions return.
pub fn from_pem(text: &str) -> Result<PrivateKey> {
    convert(pemkit::key::parse_pem(
        text,
        pemkit::key::Options::default(),
    )?)
}

/// Load a `PrivateKeyInfo` (RFC 5958 §2). Versions 0 and 1 are accepted; attributes and an embedded public key
/// are skipped by pemkit.
///
/// # Errors
///
/// [`Error::EncryptedKey`] if the structure is an `EncryptedPrivateKeyInfo`, [`Error::Unsupported`] for another
/// algorithm or curve, [`Error::Invalid`] and [`Error::Der`] for malformed input, [`Error::KeyRejected`] if
/// tlskit refuses the key.
pub fn from_pkcs8_der(data: &[u8]) -> Result<PrivateKey> {
    convert(pemkit::key::parse_pkcs8(data, Encoding::Der)?)
}

/// Load an `RSAPrivateKey` (RFC 8017 A.1.2): version 0 only, `p * q = n`, and `(n, e, d)` consistent under
/// tlskit's own check.
///
/// # Errors
///
/// [`Error::Unsupported`] for multi-prime keys (version 1), [`Error::Invalid`] / [`Error::Der`] for malformed
/// input, [`Error::KeyRejected`] if tlskit refuses the key or the values are inconsistent.
pub fn from_rsa_pkcs1_der(data: &[u8]) -> Result<PrivateKey> {
    let k = pemkit::key::parse_rsa_pkcs1(data, Encoding::Der)?;
    rsa(&k)
}

/// Load an `ECPrivateKey` (RFC 5915 §3).
///
/// `curve_hint` is the curve named by an enclosing PKCS#8 `AlgorithmIdentifier`; if both it and the key's own
/// parameters are present they must agree, and if neither is, the key has no curve and is refused.
///
/// # Errors
///
/// [`Error::Unsupported`] for another curve, [`Error::Invalid`] / [`Error::Der`] for malformed input, a wrong
/// scalar length or a mismatched public key, [`Error::KeyRejected`] if the scalar is out of range.
pub fn from_ec_sec1_der(data: &[u8], curve_hint: Option<Curve>) -> Result<PrivateKey> {
    let hint = curve_hint.map(|c| c.named().oid());
    let k = pemkit::key::parse_ec_sec1(data, Encoding::Der, hint)?;
    ec(&k)
}

fn convert(k: pemkit::PrivateKey) -> Result<PrivateKey> {
    match k {
        pemkit::PrivateKey::Rsa(k) => rsa(&k),
        pemkit::PrivateKey::Ec(k) => ec(&k),
        pemkit::PrivateKey::Other(_) => Err(Error::Unsupported(
            "private key algorithm other than RSA and EC",
        )),
        _ => Err(Error::Unsupported(
            "private key kind this adapter does not know",
        )),
    }
}

fn rsa(k: &RsaPrivate) -> Result<PrivateKey> {
    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).map_err(|_| Error::KeyRejected)?;
    let pq = Uint::from_be_bytes(&k.p)
        .and_then(|p| Uint::from_be_bytes(&k.q).and_then(|q| p.mul(&q)))
        .map_err(|_| Error::KeyRejected)?;
    let n = Uint::from_be_bytes(&k.n).map_err(|_| Error::KeyRejected)?;
    if pq != n {
        return Err(Error::KeyRejected);
    }
    if !key.check_pair().map_err(|_| Error::KeyRejected)? {
        return Err(Error::KeyRejected);
    }
    Ok(PrivateKey::Rsa(key))
}

fn ec(k: &EcPrivate) -> Result<PrivateKey> {
    let (key, derived) = match NamedCurve::from_oid(&k.curve_oid) {
        Some(NamedCurve::Secp256r1) => {
            let s = p256::SecretKey::from_bytes(exact(&k.scalar, p256::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = s.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P256(s), point)
        }
        Some(NamedCurve::Secp384r1) => {
            let s = p384::SecretKey::from_bytes(exact(&k.scalar, p384::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = s.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P384(s), point)
        }
        _ => {
            return Err(Error::Unsupported(
                "elliptic curve other than secp256r1 and secp384r1",
            ));
        }
    };
    if k.public.as_deref().is_some_and(|p| p != derived.as_slice()) {
        return Err(Error::Invalid(
            "ECPrivateKey publicKey does not match the private key",
        ));
    }
    Ok(key)
}

fn exact(secret: &[u8], len: usize) -> Result<&[u8]> {
    if secret.len() == len {
        Ok(secret)
    } else {
        Err(Error::Invalid("EC private key has the wrong length"))
    }
}
