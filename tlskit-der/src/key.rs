//! Private key loading for a test peer: PKCS#8 `PrivateKeyInfo` (RFC 5958 §2, which obsoletes RFC 5208),
//! `RSAPrivateKey` (RFC 8017 A.1.2) and `ECPrivateKey` (RFC 5915 §3), for `rsaEncryption` and
//! `id-ecPublicKey` on `secp256r1` or `secp384r1`.
//!
//! Encrypted keys are refused with [`Error::EncryptedKey`]. The parser is strict DER, where RFC 5958 §2
//! says a receiver MUST support BER: `openssl` writes DER, and a BER key is a deliberate non-goal, see
//! `docs/notes/tlskit-der.md`. Secret octets stay inside the borrowed input and the tlskit key types, which
//! redact `Debug` and zeroize on drop; the PEM layer zeroizes its decoded buffer.

use crate::der;
use crate::error::{Error, Result};
use crate::oids;
use crate::pem;
use crate::spki::Curve;
use berkit::tag::Tag;
use berkit::tlv::Tlv;
use tlskit::bignum::Uint;
use tlskit::rsa::RsaPrivateKey;
use tlskit::{p256, p384};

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
/// blocks (a certificate, `EC PARAMETERS`) are skipped, so a combined file works. The labels `RSA PRIVATE
/// KEY` and `EC PRIVATE KEY` are the traditional ones: RFC 5915 §4 names the second; the first is the
/// OpenSSL convention and is unverified against any RFC read here.
///
/// # Errors
///
/// [`Error::EncryptedKey`] for `ENCRYPTED PRIVATE KEY` or a legacy `Proc-Type: 4,ENCRYPTED` block,
/// [`Error::Invalid`] if no private key is present, and whatever the DER loaders return.
pub fn from_pem(text: &str) -> Result<PrivateKey> {
    let blocks = match pem::decode_all(text) {
        Ok(b) => b,
        Err(crate::PemError::EncapsulatedHeader) if text.contains("ENCRYPTED") => {
            return Err(Error::EncryptedKey);
        }
        Err(e) => return Err(e.into()),
    };
    for b in &blocks {
        match b.label.as_str() {
            "ENCRYPTED PRIVATE KEY" => return Err(Error::EncryptedKey),
            "PRIVATE KEY" => return from_pkcs8_der(&b.der),
            "RSA PRIVATE KEY" => return from_rsa_pkcs1_der(&b.der),
            "EC PRIVATE KEY" => return from_ec_sec1_der(&b.der, None),
            _ => {}
        }
    }
    Err(Error::Invalid("no private key block in the PEM text"))
}

/// Load a `PrivateKeyInfo` (RFC 5958 §2). Versions 0 and 1 are accepted; attributes and an embedded
/// public key are skipped, not checked.
///
/// # Errors
///
/// [`Error::EncryptedKey`] if the structure is an `EncryptedPrivateKeyInfo`, [`Error::Unsupported`] for
/// another algorithm or curve, [`Error::Invalid`] and [`Error::Der`] for malformed input,
/// [`Error::KeyRejected`] if tlskit refuses the key.
pub fn from_pkcs8_der(data: &[u8]) -> Result<PrivateKey> {
    let top = der::parse_exact(data)?;
    let kids = der::sequence(&top, "PrivateKeyInfo is not a SEQUENCE")?;
    // EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }
    if let [alg, body] = kids.as_slice() {
        if alg.tag() == der::SEQUENCE && body.tag() == der::OCTET_STRING {
            return Err(Error::EncryptedKey);
        }
    }
    let [version, alg, key, rest @ ..] = kids.as_slice() else {
        return Err(Error::Invalid(
            "PrivateKeyInfo needs version, algorithm and key",
        ));
    };
    let version = der::small_unsigned(version, "PrivateKeyInfo version")?;
    if version > 1 {
        return Err(Error::Unsupported("PrivateKeyInfo version"));
    }
    let attributes: Tag = der::ctx_constructed(0);
    let public: Tag = der::ctx_primitive(1);
    let mut seen_attr = false;
    let mut seen_public = false;
    for t in rest {
        if t.tag() == attributes && !seen_attr && !seen_public {
            seen_attr = true;
        } else if t.tag() == public && !seen_public {
            if version == 0 {
                return Err(Error::Invalid("PrivateKeyInfo v1 carries a publicKey"));
            }
            seen_public = true;
        } else {
            return Err(Error::Invalid(
                "unexpected field after the PrivateKeyInfo key",
            ));
        }
    }
    let alg_kids = der::sequence(alg, "privateKeyAlgorithm is not a SEQUENCE")?;
    let (alg_oid, params) = match alg_kids.as_slice() {
        [o] => (der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?, None),
        [o, p] => (
            der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?,
            Some(*p),
        ),
        _ => {
            return Err(Error::Invalid(
                "AlgorithmIdentifier needs one or two fields",
            ));
        }
    };
    let inner = der::primitive(key, der::OCTET_STRING, "privateKey is not an OCTET STRING")?;
    if oids::is(&alg_oid, oids::RSA_ENCRYPTION) {
        match params {
            Some(p) if p.tag() == der::NULL && p.content().is_empty() => {}
            _ => return Err(Error::Invalid("rsaEncryption parameters must be NULL")),
        }
        return from_rsa_pkcs1_der(inner);
    }
    if oids::is(&alg_oid, oids::EC_PUBLIC_KEY) {
        let p = params.ok_or(Error::Invalid("id-ecPublicKey needs parameters"))?;
        let curve = curve_of(&der::oid(&p, "EC parameters must be a namedCurve")?)?;
        return from_ec_sec1_der(inner, Some(curve));
    }
    Err(Error::Unsupported(
        "private key algorithm other than RSA and EC",
    ))
}

fn curve_of(oid: &berkit::oid::ObjectIdentifier<'_>) -> Result<Curve> {
    if oids::is(oid, oids::SECP256R1) {
        Ok(Curve::P256)
    } else if oids::is(oid, oids::SECP384R1) {
        Ok(Curve::P384)
    } else {
        Err(Error::Unsupported(
            "elliptic curve other than secp256r1 and secp384r1",
        ))
    }
}

/// Load an `RSAPrivateKey` (RFC 8017 A.1.2): version 0 only, the nine integers positive, `p * q = n`, and
/// `(n, e, d)` consistent under tlskit's own check.
///
/// # Errors
///
/// [`Error::Unsupported`] for multi-prime keys (version 1), [`Error::Invalid`] / [`Error::Der`] for malformed
/// input, [`Error::KeyRejected`] if tlskit refuses the key or the three values are inconsistent.
pub fn from_rsa_pkcs1_der(data: &[u8]) -> Result<PrivateKey> {
    let top = der::parse_exact(data)?;
    let kids = der::sequence(&top, "RSAPrivateKey is not a SEQUENCE")?;
    let [version, fields @ ..] = kids.as_slice() else {
        return Err(Error::Invalid("RSAPrivateKey is empty"));
    };
    match der::small_unsigned(version, "RSAPrivateKey version")? {
        0 => {}
        1 => return Err(Error::Unsupported("multi-prime RSA")),
        _ => return Err(Error::Invalid("RSAPrivateKey version")),
    }
    if fields.len() != 8 {
        return Err(Error::Invalid(
            "RSAPrivateKey needs nine fields after version",
        ));
    }
    let mut vals: Vec<&[u8]> = Vec::with_capacity(8);
    for f in fields {
        let m = der::unsigned(f, "RSAPrivateKey field is not a positive INTEGER")?;
        if m == [0] {
            return Err(Error::Invalid("RSAPrivateKey field is zero"));
        }
        vals.push(m);
    }
    let [modulus, exponent, private, prime1, prime2, ..] = vals.as_slice() else {
        return Err(Error::Invalid(
            "RSAPrivateKey needs nine fields after version",
        ));
    };
    let key =
        RsaPrivateKey::from_be_bytes(modulus, exponent, private).map_err(|_| Error::KeyRejected)?;
    let pq = Uint::from_be_bytes(prime1)
        .and_then(|p| Uint::from_be_bytes(prime2).and_then(|q| p.mul(&q)))
        .map_err(|_| Error::KeyRejected)?;
    let n_big = Uint::from_be_bytes(modulus).map_err(|_| Error::KeyRejected)?;
    if pq != n_big {
        return Err(Error::KeyRejected);
    }
    if !key.check_pair().map_err(|_| Error::KeyRejected)? {
        return Err(Error::KeyRejected);
    }
    Ok(PrivateKey::Rsa(key))
}

/// Load an `ECPrivateKey` (RFC 5915 §3).
///
/// `curve_hint` is the curve named by an enclosing PKCS#8 `AlgorithmIdentifier`; inside PKCS#8 the
/// `parameters` field is usually absent. If both are present they must agree; if neither is, the key has no
/// curve and is refused. The private octet string must have exactly the length of the curve's order
/// (RFC 5915 §3¶4), and an embedded `publicKey` must equal the point derived from the scalar.
///
/// # Errors
///
/// [`Error::Unsupported`] for another curve, [`Error::Invalid`] / [`Error::Der`] for malformed input or a
/// mismatched public key, [`Error::KeyRejected`] if the scalar is out of range.
pub fn from_ec_sec1_der(data: &[u8], curve_hint: Option<Curve>) -> Result<PrivateKey> {
    let top = der::parse_exact(data)?;
    let kids = der::sequence(&top, "ECPrivateKey is not a SEQUENCE")?;
    let [version, secret, rest @ ..] = kids.as_slice() else {
        return Err(Error::Invalid("ECPrivateKey needs version and privateKey"));
    };
    if der::small_unsigned(version, "ECPrivateKey version")? != 1 {
        return Err(Error::Invalid("ECPrivateKey version must be 1"));
    }
    let secret = der::primitive(secret, der::OCTET_STRING, "ECPrivateKey privateKey")?;
    let mut curve = curve_hint;
    let mut public: Option<&[u8]> = None;
    let mut seen_params = false;
    for t in rest {
        if t.tag() == der::ctx_constructed(0) && !seen_params && public.is_none() {
            seen_params = true;
            let inner = single_child(t)?;
            let named = curve_of(&der::oid(
                &inner,
                "ECPrivateKey parameters must be a namedCurve",
            )?)?;
            if curve.is_some_and(|c| c != named) {
                return Err(Error::Invalid(
                    "EC curve differs between the key and its algorithm",
                ));
            }
            curve = Some(named);
        } else if t.tag() == der::ctx_constructed(1) && public.is_none() {
            let inner = single_child(t)?;
            public = Some(der::whole_octets_bit_string(
                &inner,
                "ECPrivateKey publicKey",
            )?);
        } else {
            return Err(Error::Invalid("unexpected field in ECPrivateKey"));
        }
    }
    let curve = curve.ok_or(Error::Invalid("EC private key without a curve"))?;
    let (key, derived) = match curve {
        Curve::P256 => {
            let k = p256::SecretKey::from_bytes(exact(secret, p256::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = k.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P256(k), point)
        }
        Curve::P384 => {
            let k = p384::SecretKey::from_bytes(exact(secret, p384::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = k.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P384(k), point)
        }
    };
    if public.is_some_and(|p| p != derived.as_slice()) {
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

/// The one child of an EXPLICIT tag.
fn single_child<'a>(t: &Tlv<'a>) -> Result<Tlv<'a>> {
    let mut it = t.children();
    match (it.next(), it.next()) {
        (Some(Ok(c)), None) => Ok(c),
        (Some(Err(e)), _) | (_, Some(Err(e))) => Err(Error::Der(e)),
        _ => Err(Error::Invalid(
            "an EXPLICIT tag must wrap exactly one element",
        )),
    }
}
