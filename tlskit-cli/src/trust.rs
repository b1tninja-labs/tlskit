//! The CLI's trust policy as an `Authenticator`: pins, `--insecure`, or refusal. Real trust-store validation (chain
//! building, names, validity, revocation) is NOT implemented: the first-party path validator `certpath` is not a crate
//! this tool may depend on yet (`ROADMAP.md` D26; `crate::roots` loads trust anchors and validates nothing), so the
//! default refuses every server and shows how to pin.
//!
//! Whatever the mode, a server that is accepted must also have signed the handshake with the leaf certificate's key,
//! checked through `tlskit::sigverify` against the key `tlskit-pki` reads from the leaf. Only `--insecure`
//! accepts a leaf whose key cannot be read (an opaque or unsupported certificate), and says so.

use std::cell::RefCell;
use std::rc::Rc;

use tlskit::Alert;
use tlskit::auth::{
    Authenticator, CertificateStatus, ProtocolVersion, ServerAuth, SignatureScheme, Verdict,
};
use tlskit::ct;
use tlskit::rsa::RsaVerifyPolicy;
use tlskit_pki::pin::SpkiPin;
use tlskit_pki::spki;

use crate::certs::{LeafCheck, verify_leaf_with};
use crate::names::{hex, unhex};

/// One pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    /// `sha256:<hex>`: SHA-256 of the whole leaf certificate.
    Certificate([u8; 32]),
    /// `spki-sha256:<hex>`: SHA-256 of the leaf's `subjectPublicKeyInfo`.
    Spki([u8; 32]),
}

/// Parses `sha256:<hex>` or `spki-sha256:<hex>` (64 hex digits, `:` separators allowed).
///
/// # Errors
///
/// A message that says what a pin looks like.
pub fn parse_pin(text: &str) -> Result<Pin, String> {
    let bad = || {
        format!(
            "`{text}` is not a pin: use `sha256:<64 hex digits>` (the certificate) or `spki-sha256:<64 hex digits>` (its public key)"
        )
    };
    let (kind, hex) = text.split_once(':').ok_or_else(bad)?;
    if kind == "spki-sha256" {
        // The library's pin text (`tlskit_pki::pin`).
        let pin: SpkiPin = text.parse().map_err(|_| bad())?;
        return Ok(Pin::Spki(pin.digest()));
    }
    let compact: String = hex.chars().filter(|c| *c != ':').collect();
    let bytes = unhex(&compact).ok_or_else(bad)?;
    let digest: [u8; 32] = bytes.try_into().map_err(|_| bad())?;
    match kind {
        "sha256" => Ok(Pin::Certificate(digest)),
        _ => Err(bad()),
    }
}

/// What the CLI does with a server's certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trust {
    /// No trust store exists yet: refuse and show the pins.
    Refuse,
    /// Accept any chain (still checks the handshake signature when the leaf key can be read).
    Insecure,
    /// Accept a leaf that matches one of these pins.
    Pins(Vec<Pin>),
}

impl Trust {
    /// What a session file records about how the server was authenticated. A stored session is resumed only when this
    /// is the same for the run that stored it and the run that offers it: resumption calls no Authenticator. `None`
    /// under [`Trust::Refuse`], which resumes nothing. `lenient_rsa` is `--allow-missing-digest-null`.
    #[must_use]
    pub fn session_context(&self, lenient_rsa: bool) -> Option<String> {
        let mut s = match self {
            Self::Refuse => return None,
            Self::Insecure => "insecure".to_owned(),
            Self::Pins(pins) => {
                let mut each: Vec<String> = pins
                    .iter()
                    .map(|p| match p {
                        Pin::Certificate(d) => format!("sha256:{}", hex(d)),
                        Pin::Spki(d) => format!("spki-sha256:{}", hex(d)),
                    })
                    .collect();
                // The set of pins, not the order or the number of times they were given.
                each.sort_unstable();
                each.dedup();
                let digest = spki::fingerprint_sha256(each.join(",").as_bytes());
                format!("pinned {}", hex(&digest))
            }
        };
        if lenient_rsa {
            s.push_str(" missing-digest-null");
        }
        Some(s)
    }
}

/// How the handshake signature was treated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signature {
    /// The Authenticator was not reached, or refused before checking.
    NotChecked,
    /// Verified under the leaf's key.
    Verified,
    /// Not checked because the leaf key could not be read (only under `--insecure`); the reason.
    Unchecked(String),
    /// Did not verify; the alert.
    Failed(Alert),
}

/// What the Authenticator saw, shared with the command that owns the connection.
#[derive(Clone, Debug)]
pub struct AuthRecord {
    /// The negotiated version, as the engine told the Authenticator.
    pub version: Option<ProtocolVersion>,
    /// The signature scheme the server used.
    pub scheme: Option<u16>,
    /// The chain as received, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The signature check.
    pub signature: Signature,
    /// Why trust was refused, if it was (exit code 3).
    pub trust_failure: Option<String>,
    /// The OCSP responses the server stapled, as (index of the certificate, octets). Counted and never judged: the
    /// tool parses no OCSP response.
    pub ocsp: Vec<(usize, usize)>,
    /// The same responses as received, as (index of the certificate, DER octets), for the detail report. At most
    /// [`MAX_STAPLES`] are kept. Never judged.
    pub staples: Vec<(usize, Vec<u8>)>,
}

/// How many stapled responses one handshake's record keeps.
pub const MAX_STAPLES: usize = 16;

impl AuthRecord {
    /// Records one stapled response: its size, and its octets while there is room.
    fn staple(&mut self, status: &CertificateStatus<'_>) {
        self.ocsp.push((status.entry, status.response.len()));
        if self.staples.len() < MAX_STAPLES {
            self.staples.push((status.entry, status.response.to_vec()));
        }
    }
}

impl Default for AuthRecord {
    fn default() -> Self {
        Self {
            version: None,
            scheme: None,
            chain: Vec::new(),
            signature: Signature::NotChecked,
            trust_failure: None,
            ocsp: Vec::new(),
            staples: Vec::new(),
        }
    }
}

/// The shared record.
pub type SharedRecord = Rc<RefCell<AuthRecord>>;

/// The Authenticator of `connect` and `dtls connect`.
pub struct CliAuth {
    trust: Trust,
    record: SharedRecord,
    rsa: RsaVerifyPolicy,
}

impl CliAuth {
    /// A policy and the record it fills in.
    #[must_use]
    pub fn new(trust: Trust) -> (Self, SharedRecord) {
        let record: SharedRecord = Rc::default();
        (
            Self {
                trust,
                record: Rc::clone(&record),
                rsa: RsaVerifyPolicy::Strict,
            },
            record,
        )
    }

    /// Sets how a TLS 1.2 RSASSA-PKCS1-v1_5 `DigestInfo` without NULL parameters is judged
    /// ([`RsaVerifyPolicy::AcceptMissingNullParameters`] is what RFC 5246 section 4.7 asks for; the default refuses).
    #[must_use]
    pub const fn with_rsa_policy(mut self, rsa: RsaVerifyPolicy) -> Self {
        self.rsa = rsa;
        self
    }

    pub(crate) fn pinned(pins: &[Pin], leaf: &[u8]) -> bool {
        let cert = spki::fingerprint_sha256(leaf);
        pins.iter().any(|p| match p {
            Pin::Certificate(d) => ct::eq(d, &cert),
            Pin::Spki(d) => SpkiPin::new(*d).matches_certificate(leaf),
        })
    }
}

impl Authenticator for CliAuth {
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Verdict {
        self.record.borrow_mut().staple(status);
        Verdict::Accept
    }

    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let mut rec = self.record.borrow_mut();
        rec.version = Some(auth.version);
        rec.scheme = Some(auth.scheme.0);
        rec.chain = auth.certificates.iter().map(|c| c.to_vec()).collect();
        let Some(leaf) = auth.certificates.first() else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        match &self.trust {
            Trust::Refuse => {
                rec.trust_failure = Some(
                    "no trust store: validating a certificate chain is not implemented yet in this tool (ROADMAP.md D26); pin the server with --pin, or use --insecure for a lab".to_owned(),
                );
                return Verdict::Reject(Alert::UnknownCa);
            }
            Trust::Pins(pins) => {
                if !Self::pinned(pins, leaf) {
                    rec.trust_failure =
                        Some("the leaf certificate matches none of the pins".to_owned());
                    return Verdict::Reject(Alert::BadCertificate);
                }
            }
            Trust::Insecure => {}
        }
        let insecure = self.trust == Trust::Insecure;
        match verify_leaf_with(
            leaf,
            SignatureScheme(auth.scheme.0),
            auth.signed_content,
            auth.signature,
            auth.version,
            self.rsa,
        ) {
            LeafCheck::Verified => {
                rec.signature = Signature::Verified;
                Verdict::Accept
            }
            LeafCheck::KeyUnavailable(why) if insecure => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Accept
            }
            LeafCheck::KeyUnavailable(why) => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Reject(Alert::BadCertificate)
            }
            LeafCheck::Failed(a) => {
                rec.signature = Signature::Failed(a);
                Verdict::Reject(a)
            }
        }
    }
}

/// An Authenticator for `probe` and the tests: accepts every server and records what it saw. It checks nothing.
///
/// # Security
///
/// A connection made with it is not authenticated: anyone on the path can be the other end. It is not for use outside
/// this tool.
pub struct InsecureAcceptAny {
    record: SharedRecord,
}

impl InsecureAcceptAny {
    /// The Authenticator and its record.
    #[must_use]
    pub fn new() -> (Self, SharedRecord) {
        let record: SharedRecord = Rc::default();
        (
            Self {
                record: Rc::clone(&record),
            },
            record,
        )
    }
}

impl Authenticator for InsecureAcceptAny {
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Verdict {
        self.record.borrow_mut().staple(status);
        Verdict::Accept
    }

    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let mut rec = self.record.borrow_mut();
        rec.version = Some(auth.version);
        rec.scheme = Some(auth.scheme.0);
        rec.chain = auth.certificates.iter().map(|c| c.to_vec()).collect();
        Verdict::Accept
    }
}

/// The Authenticator of the commands that look at a server without deciding anything about it (`cert HOST:PORT`,
/// `expiry`). It records what the server presented and never asks whether the chain is to be trusted: nothing it lets
/// through may be treated as an authenticated server, and those commands have no way to send data.
///
/// One thing is still checked, because it says whether the report is about this server at all: the handshake
/// signature under the leaf certificate's key. A signature that does not verify ends the handshake with the alert; a
/// leaf whose key cannot be read is let through and reported as unchecked.
pub struct Observer {
    record: SharedRecord,
    rsa: RsaVerifyPolicy,
}

impl Observer {
    /// The Authenticator and its record.
    #[must_use]
    pub fn new(rsa: RsaVerifyPolicy) -> (Self, SharedRecord) {
        let record: SharedRecord = Rc::default();
        (
            Self {
                record: Rc::clone(&record),
                rsa,
            },
            record,
        )
    }
}

impl Authenticator for Observer {
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Verdict {
        self.record.borrow_mut().staple(status);
        Verdict::Accept
    }

    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let mut rec = self.record.borrow_mut();
        rec.version = Some(auth.version);
        rec.scheme = Some(auth.scheme.0);
        rec.chain = auth.certificates.iter().map(|c| c.to_vec()).collect();
        let Some(leaf) = auth.certificates.first() else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        match verify_leaf_with(
            leaf,
            SignatureScheme(auth.scheme.0),
            auth.signed_content,
            auth.signature,
            auth.version,
            self.rsa,
        ) {
            LeafCheck::Verified => {
                rec.signature = Signature::Verified;
                Verdict::Accept
            }
            LeafCheck::KeyUnavailable(why) => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Accept
            }
            LeafCheck::Failed(a) => {
                rec.signature = Signature::Failed(a);
                Verdict::Reject(a)
            }
        }
    }
}
