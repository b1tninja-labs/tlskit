//! The public key of a certificate in the shape [`tlskit::sigverify::PublicKeyMaterial`] takes, plus SHA-256
//! fingerprints for display and pinning.
//!
//! x509kit reads the certificate and splits the `SubjectPublicKeyInfo` (RFC 5280 §4.1, A.1); this module checks
//! what the key must be for tlskit to use it and nothing more. Nothing here decides trust: the signature on the
//! certificate is never looked at.

use crate::error::{Error, Result};
pub use crate::key::Curve;
use berkit::Mode;
use berkit::integer;
use berkit::tag::{Class, Tag};
use berkit::tlv::Tlv;
use core::fmt::Write;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit::{p256, p384, sha2};
use x509kit::{KeyKind, Policy, SubjectPublicKeyInfo, oids};

/// A public key in the shape the verification helper takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKey<'a> {
    /// RSA: big-endian modulus and exponent without leading zero octets.
    Rsa {
        /// The modulus `n`.
        modulus: &'a [u8],
        /// The public exponent `e`.
        exponent: &'a [u8],
    },
    /// An uncompressed SEC1 point on `curve`, checked to lie on the curve.
    Ec {
        /// The named curve.
        curve: Curve,
        /// `04 || X || Y`.
        point: &'a [u8],
    },
}

impl<'a> PublicKey<'a> {
    /// The value [`tlskit::sigverify::verify`] takes.
    #[must_use]
    pub const fn material(&self) -> PublicKeyMaterial<'a> {
        match *self {
            Self::Rsa { modulus, exponent } => PublicKeyMaterial::Rsa { modulus, exponent },
            Self::Ec { point, .. } => PublicKeyMaterial::Ec(point),
        }
    }

    /// A short description for display: `RSA 2048 bits` or `EC P-256`.
    #[must_use]
    pub fn describe(&self) -> String {
        match *self {
            Self::Rsa { modulus, .. } => {
                let lead = modulus
                    .first()
                    .map_or(0, |b| 8 - b.leading_zeros() as usize);
                format!("RSA {} bits", (modulus.len().saturating_sub(1)) * 8 + lead)
            }
            Self::Ec {
                curve: Curve::P256, ..
            } => "EC P-256".to_owned(),
            Self::Ec {
                curve: Curve::P384, ..
            } => "EC P-384".to_owned(),
        }
    }
}

/// The `subjectPublicKeyInfo` encoding of a DER certificate, a subslice of `cert_der`.
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the certificate.
pub fn spki_of_certificate(cert_der: &[u8]) -> Result<&[u8]> {
    Ok(x509kit::read(cert_der)?.tbs.spki.encoding)
}

/// A positive INTEGER's magnitude (no pad octet).
fn magnitude<'a>(t: core::result::Result<Tlv<'a>, berkit::Error>) -> Result<&'a [u8]> {
    const BAD: &str = "RSAPublicKey needs two positive INTEGERs";
    let t = t?;
    if t.tag() != Tag::new(Class::Universal, false, 2) {
        return Err(Error::Invalid(BAD));
    }
    let m = integer::decode(t.content(), Mode::Der)?
        .unsigned_bytes()
        .ok_or(Error::Invalid(BAD))?;
    if m == [0] {
        return Err(Error::Invalid("RSA modulus or exponent is zero"));
    }
    Ok(m)
}

/// Read `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 8017 A.1.1): the two
/// magnitudes. x509kit leaves the contents of the key BIT STRING undecoded, so this is the one DER walk the
/// adapter keeps (berkit does the framing).
fn rsa_public_key(der_bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let top = Tlv::parse_exact(der_bytes, Mode::Der, &Policy::STRICT.limits)?;
    if top.tag() != Tag::new(Class::Universal, true, 16) {
        return Err(Error::Invalid("RSAPublicKey is not a SEQUENCE"));
    }
    let mut it = top.children();
    let (Some(n), Some(e), None) = (it.next(), it.next(), it.next()) else {
        return Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"));
    };
    Ok((magnitude(n)?, magnitude(e)?))
}

/// Interpret a certificate's `SubjectPublicKeyInfo` as a key tlskit can verify with.
///
/// RSA needs `rsaEncryption` with NULL parameters (RFC 8017 A.1). An EC key needs `id-ecPublicKey` with a
/// `namedCurve` of `secp256r1` or `secp384r1` (RFC 5480 §2.1.1) and an uncompressed point (RFC 5480 §2.2);
/// compressed points are refused as unsupported because [`PublicKeyMaterial::Ec`] takes the uncompressed form,
/// and the point must lie on the curve. The key BIT STRING must have no unused bits.
///
/// # Errors
///
/// [`Error::Unsupported`] for another algorithm, curve or a compressed point; [`Error::Invalid`] for a
/// malformed key; [`Error::Der`] for an encoding berkit refuses.
pub fn public_key<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Result<PublicKey<'a>> {
    if spki.public_key.unused_bits() != 0 || spki.public_key.is_empty() {
        return Err(Error::Invalid(
            "subjectPublicKey is not a whole-octet BIT STRING",
        ));
    }
    let key = spki.public_key.data();
    match spki.kind() {
        KeyKind::Rsa => {
            if spki.algorithm.parameters != Some(&[0x05, 0x00]) {
                return Err(Error::Invalid("rsaEncryption parameters must be NULL"));
            }
            let (modulus, exponent) = rsa_public_key(key)?;
            Ok(PublicKey::Rsa { modulus, exponent })
        }
        KeyKind::Ec { curve } => {
            let oid = curve.ok_or(Error::Invalid("id-ecPublicKey needs a namedCurve"))?;
            let (curve, len) = if oids::is(&oid, oids::SECP256R1) {
                (Curve::P256, p256::POINT_LEN)
            } else if oids::is(&oid, oids::SECP384R1) {
                (Curve::P384, p384::POINT_LEN)
            } else {
                return Err(Error::Unsupported(
                    "elliptic curve other than secp256r1 and secp384r1",
                ));
            };
            match key.first() {
                Some(0x04) => {}
                Some(0x02 | 0x03) => return Err(Error::Unsupported("compressed EC point")),
                _ => return Err(Error::Invalid("EC point must start with 04")),
            }
            if key.len() != len {
                return Err(Error::Invalid("EC point has the wrong length"));
            }
            let on_curve = match curve {
                Curve::P256 => p256::PublicKey::from_sec1_uncompressed(key).is_ok(),
                Curve::P384 => p384::PublicKey::from_sec1_uncompressed(key).is_ok(),
            };
            if !on_curve {
                return Err(Error::Invalid("EC point is not on the curve"));
            }
            Ok(PublicKey::Ec { curve, point: key })
        }
        _ => Err(Error::Unsupported(
            "public key algorithm other than RSA and EC",
        )),
    }
}

/// [`public_key`] of the certificate in `cert_der`.
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the certificate, then as [`public_key`].
pub fn public_key_of_certificate(cert_der: &[u8]) -> Result<PublicKey<'_>> {
    public_key(&x509kit::read(cert_der)?.tbs.spki)
}

/// SHA-256 of `data` (a certificate encoding, or an SPKI encoding).
#[must_use]
pub fn fingerprint_sha256(data: &[u8]) -> [u8; 32] {
    sha2::sha256(data)
}

/// SHA-256 over the `subjectPublicKeyInfo` of a DER certificate (the usual public key pin).
///
/// # Errors
///
/// As [`spki_of_certificate`].
pub fn spki_fingerprint_of_certificate(cert_der: &[u8]) -> Result<[u8; 32]> {
    Ok(sha2::sha256(spki_of_certificate(cert_der)?))
}

/// `AB:CD:...` upper-case hex, the text `openssl x509 -fingerprint` prints.
#[must_use]
pub fn colon_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Base64 of a SHA-256 digest, the text a public key pin is written in.
#[must_use]
pub fn pin_text(digest: &[u8; 32]) -> String {
    pemkit::base64::encode(digest)
}

/// Upper-case hex with no separator.
#[must_use]
pub fn hex_upper(bytes: &[u8]) -> String {
    x509kit::display::Hex(bytes).to_string()
}
