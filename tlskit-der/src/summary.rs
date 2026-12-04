//! A certificate summary for display. **DISPLAY ONLY, NEVER A TRUST DECISION.**
//!
//! Nothing here checks a signature, a chain, a name against a host, a date against a clock, a key usage or
//! a revocation status. The text is meant for a person reading a terminal. A certificate for which every
//! line looks right can still be forged; use a path validator (a later `tlskit-x509` crate) for trust.
//!
//! Fields come from `x509read` (RFC 5280 §4.1) and the two extensions the CLI shows are read here:
//! `subjectAltName` (RFC 5280 §4.2.1.6: `dNSName` and `iPAddress`, other name forms are only counted) and
//! `basicConstraints` (§4.2.1.9). A malformed extension is not an error: it is skipped and named in
//! [`Summary::warnings`].

use crate::der;
use crate::error::Result;
use crate::name;
use crate::oids;
use crate::spki;
use crate::time::DateTime;
use berkit::Mode;
use berkit::strings::validate_ia5;
use berkit::tag::{Class, Tag};
use core::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use x509read::Extension;

/// One name from `subjectAltName` that this crate shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SanEntry {
    /// A `dNSName`, already escaped for display.
    Dns(String),
    /// An `iPAddress` (4 or 16 octets).
    Ip(std::net::IpAddr),
}

/// The `basicConstraints` extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// `cA`.
    pub ca: bool,
    /// `pathLenConstraint`, if present.
    pub path_len: Option<u64>,
    /// The extension was marked critical.
    pub critical: bool,
}

/// The display summary of one certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// 1, 2 or 3.
    pub version: u8,
    /// The serial number's contents octets as upper-case hex (as encoded, so a leading `00` pad shows).
    pub serial_hex: String,
    /// The subject as RFC 4514 text (empty for an empty name).
    pub subject: String,
    /// The issuer as RFC 4514 text.
    pub issuer: String,
    /// `notBefore`.
    pub not_before: DateTime,
    /// `notAfter`.
    pub not_after: DateTime,
    /// The dotted OID of the outer `signatureAlgorithm`.
    pub signature_algorithm: String,
    /// `RSA 2048 bits`, `EC P-256`, or `unsupported (<oid>)`.
    pub public_key: String,
    /// SHA-256 of the whole certificate.
    pub fingerprint_sha256: [u8; 32],
    /// SHA-256 of the `subjectPublicKeyInfo`.
    pub spki_sha256: [u8; 32],
    /// `dNSName` and `iPAddress` entries of `subjectAltName`, in order.
    pub san: Vec<SanEntry>,
    /// Entries of other types in `subjectAltName` (counted, not shown).
    pub san_other: usize,
    /// `basicConstraints`, if the extension is present and well formed.
    pub basic_constraints: Option<BasicConstraints>,
    /// What was skipped or looked wrong.
    pub warnings: Vec<&'static str>,
}

const CONTEXT_DNS: Tag = Tag::new(Class::ContextSpecific, false, 2);
const CONTEXT_IP: Tag = Tag::new(Class::ContextSpecific, false, 7);

fn read_san(value: &[u8], out: &mut Summary) -> core::result::Result<(), &'static str> {
    let top = der::parse_exact(value).map_err(|_| "subjectAltName is not DER")?;
    let names = der::sequence(&top, "subjectAltName is not a SEQUENCE")
        .map_err(|_| "subjectAltName is not a SEQUENCE")?;
    if names.is_empty() {
        return Err("subjectAltName is empty");
    }
    let mut entries = Vec::new();
    let mut other = 0;
    for n in &names {
        if n.tag() == CONTEXT_DNS {
            validate_ia5(n.content()).map_err(|_| "dNSName is not IA5String")?;
            let s = core::str::from_utf8(n.content()).map_err(|_| "dNSName is not IA5String")?;
            entries.push(SanEntry::Dns(name::escape_value(s)));
        } else if n.tag() == CONTEXT_IP {
            let ip = match *n.content() {
                [a, b, c, d] => std::net::IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
                ref v if v.len() == 16 => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(v);
                    std::net::IpAddr::V6(Ipv6Addr::from(o))
                }
                _ => return Err("iPAddress is not 4 or 16 octets"),
            };
            entries.push(SanEntry::Ip(ip));
        } else {
            other += 1;
        }
    }
    out.san = entries;
    out.san_other = other;
    Ok(())
}

fn read_basic_constraints(
    value: &[u8],
    critical: bool,
) -> core::result::Result<BasicConstraints, &'static str> {
    const BAD: &str = "basicConstraints is malformed";
    let top = der::parse_exact(value).map_err(|_| BAD)?;
    let kids = der::sequence(&top, BAD).map_err(|_| BAD)?;
    let mut it = kids.iter().peekable();
    let mut ca = false;
    if let Some(b) = it.peek() {
        if b.tag() == Tag::new(Class::Universal, false, 1) {
            ca = berkit::boolean::decode(b.content(), Mode::Der).map_err(|_| BAD)?;
            it.next();
        }
    }
    let path_len = match it.next() {
        Some(i) => Some(der::small_unsigned(i, BAD).map_err(|_| BAD)?),
        None => None,
    };
    if it.next().is_some() {
        return Err(BAD);
    }
    Ok(BasicConstraints {
        ca,
        path_len,
        critical,
    })
}

/// Summarise a DER certificate.
///
/// # Errors
///
/// [`crate::Error::Certificate`] if x509read refuses the certificate, [`crate::Error::Der`] or
/// [`crate::Error::Invalid`] for a date that is not a calendar time. Problems in extensions are warnings.
pub fn summarize(cert_der: &[u8]) -> Result<Summary> {
    let cert = x509read::read(cert_der)?;
    let tbs = &cert.tbs;
    let spki_der = tbs.subject_public_key_info;
    let public_key = match spki::public_key(spki_der) {
        Ok(k) => k.describe(),
        Err(_) => match spki::parse(spki_der) {
            Ok(s) => format!("unsupported ({})", oids::dotted(&s.algorithm)),
            Err(_) => "unreadable".to_owned(),
        },
    };
    let mut s = Summary {
        version: tbs.version.number(),
        serial_hex: spki::hex_upper(tbs.serial_number),
        subject: name::render(&tbs.subject),
        issuer: name::render(&tbs.issuer),
        not_before: DateTime::from_time(&tbs.validity.not_before)?,
        not_after: DateTime::from_time(&tbs.validity.not_after)?,
        signature_algorithm: oids::dotted(&cert.signature_algorithm_oid),
        public_key,
        fingerprint_sha256: spki::fingerprint_sha256(cert_der),
        spki_sha256: spki::fingerprint_sha256(spki_der),
        san: Vec::new(),
        san_other: 0,
        basic_constraints: None,
        warnings: Vec::new(),
    };
    for ext in &tbs.extensions {
        match ext {
            Extension::Unparsed { .. } => s
                .warnings
                .push("an extension is not well formed DER and was skipped"),
            Extension::Parsed(p) if oids::is(&p.oid, oids::SUBJECT_ALT_NAME) => {
                if let Err(w) = read_san(p.value, &mut s) {
                    s.warnings.push(w);
                }
            }
            Extension::Parsed(p) if oids::is(&p.oid, oids::BASIC_CONSTRAINTS) => {
                match read_basic_constraints(p.value, p.critical) {
                    Ok(b) => s.basic_constraints = Some(b),
                    Err(w) => s.warnings.push(w),
                }
            }
            Extension::Parsed(_) => {}
        }
    }
    Ok(s)
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "(display only, not a trust decision)")?;
        writeln!(f, "version:     {}", self.version)?;
        writeln!(f, "serial:      {}", self.serial_hex)?;
        writeln!(f, "subject:     {}", self.subject)?;
        writeln!(f, "issuer:      {}", self.issuer)?;
        writeln!(f, "not before:  {}", self.not_before)?;
        writeln!(f, "not after:   {}", self.not_after)?;
        writeln!(f, "signature:   {}", self.signature_algorithm)?;
        writeln!(f, "public key:  {}", self.public_key)?;
        writeln!(
            f,
            "sha256:      {}",
            spki::colon_hex(&self.fingerprint_sha256)
        )?;
        writeln!(f, "spki sha256: {}", spki::colon_hex(&self.spki_sha256))?;
        for e in &self.san {
            match e {
                SanEntry::Dns(d) => writeln!(f, "san dns:     {d}")?,
                SanEntry::Ip(i) => writeln!(f, "san ip:      {i}")?,
            }
        }
        if self.san_other > 0 {
            writeln!(f, "san other:   {} entries not shown", self.san_other)?;
        }
        match self.basic_constraints {
            Some(b) => writeln!(
                f,
                "basic constraints: CA={}{}{}",
                if b.ca { "TRUE" } else { "FALSE" },
                b.path_len
                    .map_or_else(String::new, |p| format!(", pathlen {p}")),
                if b.critical { " (critical)" } else { "" }
            )?,
            None => writeln!(f, "basic constraints: absent")?,
        }
        for w in &self.warnings {
            writeln!(f, "warning:     {w}")?;
        }
        Ok(())
    }
}
