//! Small facts of a certificate that a report shows beside the summary. **DISPLAY ONLY, NEVER A TRUST DECISION.**
//!
//! Nothing here checks a signature. [`names`] gives the subject and the issuer of a certificate as octets, so that a
//! tool can say whether the certificates a server sent are in issuing order *by name*; that says nothing about whether
//! one certificate really signed the next. [`embedded_sct_list`] finds the Signed Certificate Timestamp list a CA put
//! in a certificate (RFC 6962 section 3.3) and returns its octets, which are TLS-encoded and not ASN.1; it verifies
//! none of them. [`distinguished_name_text`] renders a DER `Name` (the `certificate_authorities` of a server's
//! request for a client certificate are such names).
//!
//! The certificate is read by `x509kit`. The one piece of DER read here is the header of the `OCTET STRING` that wraps
//! the timestamp list inside its extension value ([`octet_string_contents`]): x509kit types the extensions of RFC
//! 5280 and this one is not among them. It is read from Rec. ITU-T X.690 (02/2021), clauses 8.1.2, 8.1.3, 10.1 and
//! 10.2, and it accepts exactly one primitive, definite-length, minimally encoded octet string and nothing else.

use crate::error::{Error, Result};
use x509kit::display::Rfc4514;
use x509kit::{Extension, Name, Policy, oids};

/// The arcs of the X.509v3 extension that carries a `SignedCertificateTimestampList` (RFC 6962 section 3.3
/// paragraph 4, read): 1.3.6.1.4.1.11129.2.4.2.
pub const SCT_LIST_EXTENSION: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];

/// The identifier octet of a primitive `OCTET STRING`: universal class (bits 8 and 7 zero, X.690 8.1.2.2 table 1),
/// primitive (bit 6 zero, 8.1.2.5), tag number 4 (Rec. ITU-T X.680 23.2).
const OCTET_STRING: u8 = 0x04;

/// The subject and the issuer of one certificate: the contents octets of each `Name`, as encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Names {
    /// The contents of the subject `Name` (empty for an empty subject).
    pub subject: Vec<u8>,
    /// The contents of the issuer `Name`.
    pub issuer: Vec<u8>,
}

impl Names {
    /// The two names, DER encoded.
    #[must_use]
    pub fn new(subject: Vec<u8>, issuer: Vec<u8>) -> Self {
        Self { subject, issuer }
    }
}

impl Names {
    /// Whether the subject and the issuer are the same octets (and not empty): a self-issued certificate. A root
    /// certificate is self-issued; whether this one also signed itself is not checked here.
    #[must_use]
    pub fn self_issued(&self) -> bool {
        !self.subject.is_empty() && self.subject == self.issuer
    }
}

/// The subject and issuer names of a DER certificate, as octets. Two names are "the same" here only when their
/// encodings are identical, which is stricter than the name comparison of RFC 5280 section 7.1: a tool that reports
/// on this must say "by name, compared as octets".
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the certificate.
pub fn names(cert_der: &[u8]) -> Result<Names> {
    let cert = x509kit::read(cert_der)?;
    Ok(Names {
        subject: cert.tbs.subject.content().to_vec(),
        issuer: cert.tbs.issuer.content().to_vec(),
    })
}

/// A DER `Name` (the complete encoding, with its `SEQUENCE` header) as RFC 4514 text, with x509kit's escaping of
/// control characters. The text is for people and is never a comparison key.
///
/// # Errors
///
/// [`Error::Certificate`] if the octets are not one well-formed `Name`.
pub fn distinguished_name_text(name_der: &[u8]) -> Result<String> {
    let name = Name::decode(name_der, &Policy::LENIENT)?;
    Ok(Rfc4514(name).to_string())
}

/// The contents of exactly one DER `OCTET STRING`: `der` must be its complete encoding, with nothing after it.
///
/// # Errors
///
/// [`Error::Invalid`] for another tag (a constructed string included, X.690 10.2), an indefinite or non-minimal
/// length (10.1), a length of more than four octets, or contents that are not exactly the rest of `der`.
pub fn octet_string_contents(der: &[u8]) -> Result<&[u8]> {
    let (&tag, rest) = der.split_first().ok_or(Error::Invalid("empty encoding"))?;
    if tag != OCTET_STRING {
        return Err(Error::Invalid("not a primitive OCTET STRING"));
    }
    let (&first, rest) = rest
        .split_first()
        .ok_or(Error::Invalid("no length octet"))?;
    let (length, contents) = if first & 0x80 == 0 {
        // The short form (X.690 8.1.3.4): bits 7 to 1 are the length.
        (usize::from(first), rest)
    } else {
        // The long form (8.1.3.5): bits 7 to 1 count the octets that follow. Zero of them is the indefinite form and
        // 0xff is not used; DER takes the definite form in the fewest octets (10.1).
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return Err(Error::Invalid("length form"));
        }
        let (digits, contents) = rest.split_at(count);
        if digits[0] == 0 {
            return Err(Error::Invalid("length is not minimal"));
        }
        let mut length = 0usize;
        for d in digits {
            length = (length << 8) | usize::from(*d);
        }
        if length < 0x80 {
            return Err(Error::Invalid("length is not minimal"));
        }
        (length, contents)
    };
    if contents.len() != length {
        return Err(Error::Invalid("length does not match the contents"));
    }
    Ok(contents)
}

/// The `SignedCertificateTimestampList` embedded in a certificate, as its TLS-encoded octets (RFC 6962 section 3.3:
/// the list "as an ASN.1 OCTET STRING" inside the extension 1.3.6.1.4.1.11129.2.4.2). `None` when the certificate
/// has no such extension. Nothing is verified: no log is known here and no SCT signature is checked.
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the certificate, [`Error::Invalid`] when the extension is there but its
/// value is not one DER `OCTET STRING`, and when the list is not found but some extension of the certificate is not
/// well-formed DER (its identifier cannot be read, so "no list" would be a guess).
pub fn embedded_sct_list(cert_der: &[u8]) -> Result<Option<Vec<u8>>> {
    let cert = x509kit::read(cert_der)?;
    let mut unreadable = false;
    for ext in &cert.tbs.extensions {
        let Extension::Parsed(p) = ext else {
            unreadable = true;
            continue;
        };
        if oids::is(&p.oid, SCT_LIST_EXTENSION) {
            return Ok(Some(octet_string_contents(p.value)?.to_vec()));
        }
    }
    if unreadable {
        return Err(Error::Invalid(
            "an extension of the certificate is not well-formed DER, so an SCT list cannot be ruled out",
        ));
    }
    Ok(None)
}

/// The last millisecond of the year 9999: a time after it is not rendered as a date.
const MAX_UNIX_MS: u64 = 253_402_300_799_999;

/// A time given as milliseconds since 1970-01-01T00:00:00Z (the `timestamp` of an SCT, RFC 6962 section 3.2) as
/// `YYYY-MM-DDTHH:MM:SS.mmmZ`. `None` for a value past the year 9999, which a report shows as the number it is.
#[must_use]
pub fn iso_time_ms(unix_ms: u64) -> Option<String> {
    if unix_ms > MAX_UNIX_MS {
        return None;
    }
    let ms = unix_ms % 1000;
    let secs = unix_ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = x509kit::civil_from_days(i64::try_from(days).ok()?);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}
