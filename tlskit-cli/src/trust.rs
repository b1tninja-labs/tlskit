//! The CLI's trust policy as an `Authenticator`: pins, a chain to the anchors of `--ca-file` or `--roots`,
//! `--insecure`, or refusal (the default, which shows how to pin). The chain is validated by
//! [`tlskit_pki::chain::ChainAuthenticator`] (`ROADMAP.md` D31); the system's anchors are not used (D37). Revocation
//! is checked only through a stapled OCSP response.
//!
//! Whatever the mode, a server that is accepted must also have signed the handshake with the leaf certificate's key,
//! checked through `tlskit::sigverify` against the key `tlskit-pki` reads from the leaf. Only `--insecure`
//! accepts a leaf whose key cannot be read (an opaque or unsupported certificate), and says so.

use std::cell::RefCell;
use std::rc::Rc;

use tlskit::Alert;
use tlskit::auth::{
    Authenticator, CertificateStatus, Proof, ProtocolVersion, ServerAuth, SignatureScheme, Verdict,
};
use tlskit::ct;
use tlskit::rsa::RsaVerifyPolicy;
use tlskit_pki::chain::{ChainAuthenticator, Rejection, TrustAnchors};
use tlskit_pki::pin::SpkiPin;
use tlskit_pki::spki;
use tlskit_pki::verifier::TlskitVerifier;

use crate::certs::{LeafCheck, verify_leaf_with};
use crate::common::now_unix_ms;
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
    /// Accept a chain that validates to one of these anchors for the server's name; with pins, the leaf must match
    /// one of them as well.
    Chain {
        /// The anchors of `--ca-file` or `--roots`.
        anchors: TrustAnchors,
        /// The pins of `--pin`; empty when it was not given.
        pins: Vec<Pin>,
        /// `--allow-weak-ecdsa-hash`.
        weak_ecdsa_hash: bool,
    },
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
            Self::Pins(pins) => format!("pinned {}", pin_set(pins)),
            Self::Chain {
                anchors,
                pins,
                weak_ecdsa_hash,
            } => {
                let mut each: Vec<String> = anchors
                    .certificates()
                    .map(|c| hex(&spki::fingerprint_sha256(c)))
                    .collect();
                each.sort_unstable();
                each.dedup();
                let digest = spki::fingerprint_sha256(each.join(",").as_bytes());
                // A session accepted under the weaker rule is not resumed by a run without it.
                let rule = if *weak_ecdsa_hash {
                    " weak-ecdsa-hash"
                } else {
                    ""
                };
                if pins.is_empty() {
                    format!("chain {}{rule}", hex(&digest))
                } else {
                    format!("chain {} pinned {}{rule}", hex(&digest), pin_set(pins))
                }
            }
        };
        if lenient_rsa {
            s.push_str(" missing-digest-null");
        }
        Some(s)
    }
}

/// One digest of a set of pins: the set, not the order or the number of times they were given.
fn pin_set(pins: &[Pin]) -> String {
    let mut each: Vec<String> = pins
        .iter()
        .map(|p| match p {
            Pin::Certificate(d) => format!("sha256:{}", hex(d)),
            Pin::Spki(d) => format!("spki-sha256:{}", hex(d)),
        })
        .collect();
    each.sort_unstable();
    each.dedup();
    hex(&spki::fingerprint_sha256(each.join(",").as_bytes()))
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
    /// With anchors: the stable word for why the chain was refused, and the certificate it is about (0 is the leaf).
    pub refusal: Option<(&'static str, Option<usize>)>,
    /// With anchors: a stapled OCSP response said `good` for the leaf.
    pub status_stapled: bool,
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
            refusal: None,
            status_stapled: false,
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

/// Why a chain was not accepted.
struct Refused {
    why: String,
    alert: Alert,
    word: &'static str,
    certificate: Option<usize>,
}

/// The chain of `record` against `anchors` at this machine's clock, for `name`, with the responses the server
/// stapled; whether one of them said `good` for the leaf. The handshake signature is checked by the caller.
fn validate(
    anchors: &TrustAnchors,
    record: &AuthRecord,
    name: Option<&str>,
    weak_ecdsa_hash: bool,
) -> Result<bool, Refused> {
    // A response that was not kept cannot be judged, and an unjudged response is not satisfactory.
    if record.ocsp.len() > record.staples.len() {
        return Err(Refused {
            why: "the server stapled more OCSP responses than are judged".to_owned(),
            alert: Alert::BadCertificateStatusResponse,
            word: "bad_stapled_status",
            certificate: None,
        });
    }
    let chain: Vec<&[u8]> = record.chain.iter().map(Vec::as_slice).collect();
    let stapled: Vec<(usize, &[u8])> = record
        .staples
        .iter()
        .map(|(i, r)| (*i, r.as_slice()))
        .collect();
    let now = i64::try_from(now_unix_ms() / 1000).unwrap_or(i64::MAX);
    ChainAuthenticator::new(anchors.clone(), now)
        .with_verifier(TlskitVerifier::new().with_allow_weak_ecdsa_hash(weak_ecdsa_hash))
        .check_server(&chain, name, &stapled)
        .map(|v| v.leaf_status_stapled)
        .map_err(|r| Refused {
            why: r.to_string(),
            alert: r.alert(),
            word: r.code(),
            certificate: match r {
                Rejection::Path { certificate, .. }
                | Rejection::StapledStatus { certificate, .. } => Some(certificate),
                _ => None,
            },
        })
}

impl Authenticator for CliAuth {
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Result<(), Alert> {
        self.record.borrow_mut().staple(status);
        Ok(())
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
                    "no trust store and no pin was given, so no server is trusted: name the anchors with --ca-file, pin the server with --pin, or use --insecure for a lab (the system's anchors are not used, ROADMAP.md D37)".to_owned(),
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
            Trust::Chain {
                anchors,
                pins,
                weak_ecdsa_hash,
            } => {
                let judged = validate(anchors, &rec, auth.server_name, *weak_ecdsa_hash).and_then(|stapled| {
                    if pins.is_empty() || Self::pinned(pins, leaf) {
                        Ok(stapled)
                    } else {
                        Err(Refused {
                            why: "the chain is valid and the leaf certificate matches none of the pins"
                                .to_owned(),
                            alert: Alert::BadCertificate,
                            word: "pin_mismatch",
                            certificate: Some(0),
                        })
                    }
                });
                match judged {
                    Ok(stapled) => rec.status_stapled = stapled,
                    Err(r) => {
                        rec.trust_failure = Some(r.why);
                        rec.refusal = Some((r.word, r.certificate));
                        return Verdict::Reject(r.alert);
                    }
                }
            }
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
            LeafCheck::Verified(proof) => {
                rec.signature = Signature::Verified;
                Verdict::Accept(proof)
            }
            // `--insecure`: nothing is checked, and the proof says so by name.
            LeafCheck::KeyUnavailable(why) if insecure => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Accept(Proof::dangerously_assume_signature_verified())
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
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Result<(), Alert> {
        self.record.borrow_mut().staple(status);
        Ok(())
    }

    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let mut rec = self.record.borrow_mut();
        rec.version = Some(auth.version);
        rec.scheme = Some(auth.scheme.0);
        rec.chain = auth.certificates.iter().map(|c| c.to_vec()).collect();
        Verdict::Accept(Proof::dangerously_assume_signature_verified())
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
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Result<(), Alert> {
        self.record.borrow_mut().staple(status);
        Ok(())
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
            LeafCheck::Verified(proof) => {
                rec.signature = Signature::Verified;
                Verdict::Accept(proof)
            }
            // A report about a key this tool cannot read: let through, and reported as unchecked.
            LeafCheck::KeyUnavailable(why) => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Accept(Proof::dangerously_assume_signature_verified())
            }
            LeafCheck::Failed(a) => {
                rec.signature = Signature::Failed(a);
                Verdict::Reject(a)
            }
        }
    }
}
