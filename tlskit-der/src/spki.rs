//! `SubjectPublicKeyInfo` (RFC 5280 §4.1, ¶9) and the public keys this crate understands, in the shape
//! [`tlskit::sigverify::PublicKeyMaterial`] takes, plus SHA-256 fingerprints for display and pinning.
//!
//! Nothing here decides trust. [`spki_of_certificate`] borrows the field from the certificate by way of
//! `x509read`; the signature on the certificate is never looked at.

use crate::der::{self, LIMITS};
use crate::error::{Error, Result};
use crate::oids;
use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use berkit::tlv::Tlv;
use core::fmt::Write;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit::{p256, p384, sha2};

/// The fields of one `SubjectPublicKeyInfo`, all borrowed.
#[derive(Clone, Copy, Debug)]
pub struct Spki<'a> {
    /// The whole encoding (what a SPKI fingerprint is taken over).
    pub raw: &'a [u8],
    /// `algorithm.algorithm`.
    pub algorithm: ObjectIdentifier<'a>,
    /// The complete encoding of `algorithm.parameters` (identifier, length and contents), if present.
    pub parameters: Option<&'a [u8]>,
    /// The octets of `subjectPublicKey` (a BIT STRING with no unused bits).
    pub key: &'a [u8],
}

/// The two curves tlskit can verify and sign on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// `secp256r1` (NIST P-256).
    P256,
    /// `secp384r1` (NIST P-384).
    P384,
}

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

/// Split one `SubjectPublicKeyInfo`.
///
/// # Errors
///
/// [`Error::Der`] for an encoding berkit refuses, [`Error::Invalid`] for a different structure.
pub fn parse(spki_der: &[u8]) -> Result<Spki<'_>> {
    let top = der::parse_exact(spki_der)?;
    let kids = der::sequence(&top, "SubjectPublicKeyInfo is not a SEQUENCE")?;
    let [alg, bits] = kids.as_slice() else {
        return Err(Error::Invalid("SubjectPublicKeyInfo needs two fields"));
    };
    let alg_kids = der::sequence(alg, "AlgorithmIdentifier is not a SEQUENCE")?;
    let (algorithm, parameters) = match alg_kids.as_slice() {
        [o] => (der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?, None),
        [o, p] => (
            der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?,
            Some(p.encoding()),
        ),
        _ => {
            return Err(Error::Invalid(
                "AlgorithmIdentifier needs one or two fields",
            ));
        }
    };
    let key =
        der::whole_octets_bit_string(bits, "subjectPublicKey is not a whole-octet BIT STRING")?;
    Ok(Spki {
        raw: top.encoding(),
        algorithm,
        parameters,
        key,
    })
}

/// `subject_public_key(spki) -> (algorithm OID, key bits)` as the CLI asks for it.
///
/// # Errors
///
/// As [`parse`].
pub fn subject_public_key(spki_der: &[u8]) -> Result<(ObjectIdentifier<'_>, &[u8])> {
    let s = parse(spki_der)?;
    Ok((s.algorithm, s.key))
}

/// The `subjectPublicKeyInfo` encoding of a DER certificate, a subslice of `cert_der`.
///
/// # Errors
///
/// [`Error::Certificate`] if x509read refuses the certificate.
pub fn spki_of_certificate(cert_der: &[u8]) -> Result<&[u8]> {
    Ok(x509read::read(cert_der)?.tbs.subject_public_key_info)
}

/// Read `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 8017 A.1.1) and
/// return the two magnitudes.
///
/// # Errors
///
/// [`Error::Invalid`] for a different structure, a negative, or a zero modulus or exponent.
pub fn rsa_public_key(der_bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let top = der::parse_exact(der_bytes)?;
    let kids = der::sequence(&top, "RSAPublicKey is not a SEQUENCE")?;
    let [n, e] = kids.as_slice() else {
        return Err(Error::Invalid("RSAPublicKey needs two INTEGERs"));
    };
    let n = der::unsigned(n, "RSA modulus is not a positive INTEGER")?;
    let e = der::unsigned(e, "RSA exponent is not a positive INTEGER")?;
    if n == [0] || e == [0] {
        return Err(Error::Invalid("RSA modulus or exponent is zero"));
    }
    Ok((n, e))
}

/// Interpret a `SubjectPublicKeyInfo` as a key tlskit can verify with.
///
/// RSA needs `rsaEncryption` with NULL parameters (RFC 8017 A.1). An EC key needs `id-ecPublicKey` with a
/// `namedCurve` of `secp256r1` or `secp384r1` (RFC 5480 §2.1.1) and an uncompressed point (RFC 5480
/// §2.2); compressed points are refused as unsupported because [`PublicKeyMaterial::Ec`] takes the
/// uncompressed form, and the point must lie on the curve.
///
/// # Errors
///
/// [`Error::Unsupported`] for another algorithm, curve or a compressed point; [`Error::Invalid`] for a
/// malformed key; [`Error::Der`] for an encoding berkit refuses.
pub fn public_key(spki_der: &[u8]) -> Result<PublicKey<'_>> {
    let s = parse(spki_der)?;
    if oids::is(&s.algorithm, oids::RSA_ENCRYPTION) {
        let null = s
            .parameters
            .map(|p| Tlv::parse_exact(p, Mode::Der, &LIMITS));
        match null {
            Some(Ok(t)) if t.tag() == der::NULL && t.content().is_empty() => {}
            _ => return Err(Error::Invalid("rsaEncryption parameters must be NULL")),
        }
        let (modulus, exponent) = rsa_public_key(s.key)?;
        return Ok(PublicKey::Rsa { modulus, exponent });
    }
    if oids::is(&s.algorithm, oids::EC_PUBLIC_KEY) {
        let params = s
            .parameters
            .ok_or(Error::Invalid("id-ecPublicKey needs parameters"))?;
        let t = der::parse_exact(params)?;
        let curve_oid = der::oid(&t, "EC parameters must be a namedCurve")?;
        let (curve, len) = if oids::is(&curve_oid, oids::SECP256R1) {
            (Curve::P256, p256::POINT_LEN)
        } else if oids::is(&curve_oid, oids::SECP384R1) {
            (Curve::P384, p384::POINT_LEN)
        } else {
            return Err(Error::Unsupported(
                "elliptic curve other than secp256r1 and secp384r1",
            ));
        };
        match s.key.first() {
            Some(0x04) => {}
            Some(0x02 | 0x03) => return Err(Error::Unsupported("compressed EC point")),
            _ => return Err(Error::Invalid("EC point must start with 04")),
        }
        if s.key.len() != len {
            return Err(Error::Invalid("EC point has the wrong length"));
        }
        let ok = match curve {
            Curve::P256 => p256::PublicKey::from_sec1_uncompressed(s.key).is_ok(),
            Curve::P384 => p384::PublicKey::from_sec1_uncompressed(s.key).is_ok(),
        };
        if !ok {
            return Err(Error::Invalid("EC point is not on the curve"));
        }
        return Ok(PublicKey::Ec {
            curve,
            point: s.key,
        });
    }
    Err(Error::Unsupported(
        "public key algorithm other than RSA and EC",
    ))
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
    crate::base64::encode(digest)
}

/// Upper-case hex with no separator.
#[must_use]
pub fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02X}");
    }
    s
}
