//! Signed Certificate Timestamps checked under the keys of logs **the caller names** (RFC 6962; Experimental and
//! obsoleted by RFC 9162, but it is the format servers and certificates carry).
//!
//! The crate knows no log and fetches none: [`log_keys_from_pem`] reads the keys of a file the caller chose, and
//! [`check`] verifies one version 1 SCT under the key its `LogID` names. A [`Status::Verified`] says that the holder
//! of that key signed this certificate and timestamp. It says nothing about the certificate chain, and no inclusion
//! in the log is proven.
//!
//! What is signed (section 3.2): `sct_version`, `signature_type` = `certificate_timestamp`, `timestamp`,
//! `entry_type`, `signed_entry`, `extensions`. For an `x509_entry` the signed entry is the certificate; for a
//! `precert_entry` (an SCT embedded in the certificate) it is the SHA-256 of the issuer's `SubjectPublicKeyInfo` and
//! the `TBSCertificate` with the SCT list extension removed ([`precertificate_tbs`]).

use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::sigverify;
use tlskit::spki::{self, Curve, PublicKey};

use crate::der;
use crate::error::{Error, Result};

/// The most log keys read from one file.
pub const MAX_LOG_KEYS: usize = 1024;

/// The smallest RSA modulus a log may use (RFC 6962 section 2.1.4), in bits.
const MIN_RSA_BITS: u32 = 2048;

/// `1.3.6.1.4.1.11129.2.4.2`, the contents octets of the SCT list extension's identifier (RFC 6962 section 3.3).
const SCT_LIST_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

/// The length in bits of an unsigned big-endian integer written without leading zero octets.
fn bits(magnitude: &[u8]) -> usize {
    magnitude
        .first()
        .map_or(0, |top| magnitude.len() * 8 - top.leading_zeros() as usize)
}

/// The public key of a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogKey {
    id: [u8; 32],
    spki: Vec<u8>,
}

impl LogKey {
    /// A key from its DER `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless it is an ECDSA P-256 key or an `rsaEncryption` key of at least 2048 bits, the two a
    /// log may sign with (RFC 6962 section 2.1.4).
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self> {
        match spki::public_key_of_spki_der(spki_der) {
            Ok(PublicKey::Ec {
                curve: Curve::P256, ..
            }) => {}
            Ok(PublicKey::Rsa { modulus, .. }) if bits(modulus) >= MIN_RSA_BITS as usize => {}
            _ => {
                return Err(Error::Invalid(
                    "a log key is an ECDSA P-256 key or an RSA key of at least 2048 bits",
                ));
            }
        }
        Ok(Self {
            id: tlskit::sha2::sha256(spki_der),
            spki: spki_der.to_vec(),
        })
    }

    /// The `LogID.key_id`: the SHA-256 of the DER `SubjectPublicKeyInfo` (section 3.2).
    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.id
    }
}

/// The log keys of a PEM text: one `PUBLIC KEY` block per log. Text outside the blocks is ignored (the names of the
/// logs may be written there).
///
/// # Errors
///
/// A malformed text, no block, more than [`MAX_LOG_KEYS`], a block with another label, or a key
/// [`LogKey::from_spki_der`] refuses.
pub fn log_keys_from_pem(text: &str) -> Result<Vec<LogKey>> {
    let blocks = pemkit::pem::parse_all_with(text, pemkit::pem::Mode::Lenient)?;
    if blocks.is_empty() || blocks.len() > MAX_LOG_KEYS {
        return Err(Error::Invalid(
            "a log key file holds between 1 and 1024 PUBLIC KEY blocks",
        ));
    }
    blocks
        .iter()
        .map(|b| {
            if b.label == "PUBLIC KEY" {
                LogKey::from_spki_der(&b.data)
            } else {
                Err(Error::Invalid(
                    "a log key file holds PUBLIC KEY blocks only",
                ))
            }
        })
        .collect()
}

/// A version 1 SCT as its fields (section 3.2).
#[derive(Clone, Copy, Debug)]
pub struct Sct<'a> {
    /// `LogID.key_id`.
    pub log_id: &'a [u8; 32],
    /// Milliseconds since 1970-01-01T00:00:00Z.
    pub timestamp_ms: u64,
    /// The contents of `CtExtensions`.
    pub extensions: &'a [u8],
    /// The `HashAlgorithm` octet of the `digitally-signed` element.
    pub hash: u8,
    /// The `SignatureAlgorithm` octet.
    pub signature_algorithm: u8,
    /// The signature.
    pub signature: &'a [u8],
}

/// What was logged, and so what the SCT signs.
#[derive(Clone, Copy, Debug)]
pub enum Entry<'a> {
    /// `x509_entry`: an SCT that came with the certificate, not inside it.
    X509 {
        /// The certificate, DER.
        certificate: &'a [u8],
    },
    /// `precert_entry`: an SCT embedded in the certificate.
    Precert {
        /// The certificate that carries the SCT, DER.
        certificate: &'a [u8],
        /// The certificate of its issuer, DER, when the caller has one.
        issuer: Option<&'a [u8]>,
    },
}

impl Entry<'_> {
    /// `x509_entry` or `precert_entry`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::X509 { .. } => "x509_entry",
            Self::Precert { .. } => "precert_entry",
        }
    }
}

/// The result of checking one SCT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The signature verifies under the named log's key and the timestamp is not in the future.
    Verified,
    /// A named log's key was applied, or would have to be, and the SCT is not acceptable.
    Failed(&'static str),
    /// Nothing could be checked.
    NotVerified(&'static str),
}

/// The `TBSCertificate` a log signed for an SCT embedded in `certificate_der` (section 3.2): the certificate's own,
/// without the SCT list extension. An `extensions` field left empty is removed with it (`Extensions` holds at least
/// one, RFC 5280 section 4.1).
///
/// # Errors
///
/// [`Error::Invalid`] when the certificate is not DER of that shape or does not carry the extension exactly once.
pub fn precertificate_tbs(certificate_der: &[u8]) -> Result<Vec<u8>> {
    strip(certificate_der).ok_or(Error::Invalid(
        "the certificate does not carry exactly one SCT list extension in well-formed DER",
    ))
}

fn strip(certificate_der: &[u8]) -> Option<Vec<u8>> {
    let mut certificate = der::only(certificate_der, 0x30)?;
    let mut tbs = der::expect(&mut certificate, 0x30)?.content;
    let mut out = Vec::new();
    let mut removed = 0usize;
    while !tbs.is_empty() {
        let field = der::take(&mut tbs)?;
        // `extensions [3] EXPLICIT Extensions`.
        if field.tag != 0xa3 {
            out.extend_from_slice(field.whole);
            continue;
        }
        let mut list = der::only(field.content, 0x30)?;
        let mut kept = Vec::new();
        while !list.is_empty() {
            let extension = der::expect(&mut list, 0x30)?;
            let mut body = extension.content;
            if der::expect(&mut body, 0x06)?.content == SCT_LIST_OID {
                removed += 1;
            } else {
                kept.extend_from_slice(extension.whole);
            }
        }
        if !kept.is_empty() {
            let mut sequence = Vec::new();
            der::put(&mut sequence, 0x30, &kept);
            der::put(&mut out, 0xa3, &sequence);
        }
    }
    if removed != 1 {
        return None;
    }
    let mut result = Vec::new();
    der::put(&mut result, 0x30, &out);
    Some(result)
}

/// `opaque x<..2^24-1>`: a 3 octet length and the octets.
fn push24(out: &mut Vec<u8>, data: &[u8]) -> Option<()> {
    let n = u32::try_from(data.len()).ok().filter(|n| *n < 1 << 24)?;
    out.extend_from_slice(&n.to_be_bytes()[1..]);
    out.extend_from_slice(data);
    Some(())
}

/// The octets the log signed, or why they cannot be built.
fn signed_data(sct: &Sct<'_>, entry: Entry<'_>) -> core::result::Result<Vec<u8>, &'static str> {
    // sct_version v1(0), signature_type certificate_timestamp(0).
    let mut v = vec![0, 0];
    v.extend_from_slice(&sct.timestamp_ms.to_be_bytes());
    match entry {
        Entry::X509 { certificate } => {
            v.extend_from_slice(&[0, 0]);
            push24(&mut v, certificate).ok_or("the certificate is too long")?;
        }
        Entry::Precert {
            certificate,
            issuer,
        } => {
            let issuer = issuer.ok_or("no certificate of the issuer is at hand")?;
            let spki = crate::spki::spki_of_certificate(issuer)
                .map_err(|_| "the issuer's certificate cannot be read")?;
            let tbs = precertificate_tbs(certificate)
                .map_err(|_| "the signed TBSCertificate cannot be rebuilt from this certificate")?;
            v.extend_from_slice(&[0, 1]);
            v.extend_from_slice(&tlskit::sha2::sha256(spki));
            push24(&mut v, &tbs).ok_or("the certificate is too long")?;
        }
    }
    let n = u16::try_from(sct.extensions.len()).map_err(|_| "the extensions are too long")?;
    v.extend_from_slice(&n.to_be_bytes());
    v.extend_from_slice(sct.extensions);
    Ok(v)
}

/// Checks one version 1 SCT for `entry` under the key of `keys` that its `LogID` names, at `now_ms`.
#[must_use]
pub fn check(keys: &[LogKey], sct: &Sct<'_>, entry: Entry<'_>, now_ms: u64) -> Status {
    let Some(key) = keys.iter().find(|k| k.id == *sct.log_id) else {
        return Status::NotVerified("no key of this log was named");
    };
    let signed = match signed_data(sct, entry) {
        Ok(s) => s,
        Err(why) => return Status::NotVerified(why),
    };
    let Ok(public) = spki::public_key_of_spki_der(&key.spki) else {
        return Status::NotVerified("the log key cannot be read");
    };
    // sha256(4) with ecdsa(3) or rsa(1), the pair the key can produce (section 2.1.4; RFC 5246 section 7.4.1.4.1).
    let scheme = match (&public, sct.hash, sct.signature_algorithm) {
        (PublicKey::Ec { .. }, 4, 3) => SignatureScheme::ECDSA_SECP256R1_SHA256,
        (PublicKey::Rsa { .. }, 4, 1) => SignatureScheme::RSA_PKCS1_SHA256,
        _ => return Status::Failed("the signature algorithm is not the one of the log's key"),
    };
    // The TLS 1.2 rules: they are the ones under which RSASSA-PKCS1-v1_5 is a signature.
    let verified = sigverify::verify_with_policy(
        scheme,
        &public.material(),
        &signed,
        sct.signature,
        ProtocolVersion::Tls12,
        sigverify::Policy::default(),
    );
    if verified.is_err() {
        return Status::Failed("the signature does not verify");
    }
    // Section 5.2: "TLS clients MUST reject SCTs whose timestamp is in the future".
    if sct.timestamp_ms > now_ms {
        return Status::Failed("the signature verifies, but the timestamp is in the future");
    }
    Status::Verified
}
