//! A stapled OCSP response for a report: what it says ([`decode`]) and whether that can be relied on for one
//! certificate ([`judge`]). RFC 6960.
//!
//! The two are kept apart. [`decode`] reads the responder, the times and the statuses as they are written and **checks
//! nothing**. [`judge`] hands the same octets to `certpath::ocsp::check_response`, which verifies the signature
//! (the issuer's, or that of a responder the issuer delegated to, section 4.2.2.2), the binding to the certificate
//! (the `CertID`: issuer name hash, issuer key hash, serial number) and the window (section 4.2.2.1), and gives a
//! status only when all three hold. The issuer is a certificate the caller names or one the peer sent
//! ([`crate::issuer`]); **neither is validated here**, so a status says what the holder of that issuer's key said,
//! not that the certificate is trusted.

use certpath::OcspStatus;
use certpath::ocsp::{self, Error as Refusal, Expected, Issuer, Signer};

use crate::der;
use crate::issuer::{IssuerSource, issuer_of, read};
use crate::verifier::{TlskitDigests, TlskitVerifier};

/// The most `SingleResponse` elements kept for display; all are counted.
pub const MAX_ENTRIES: usize = 128;

/// `id-pkix-ocsp-basic` (RFC 6960 section 4.2.1), the contents octets.
const BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// The `ResponderID`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Responder {
    /// `byName`: the DER `Name`.
    Name(Vec<u8>),
    /// `byKey`: the SHA-1 of the responder's public key.
    KeyHash(Vec<u8>),
}

/// A `certStatus`, as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// `good`.
    Good,
    /// `revoked`.
    Revoked,
    /// `unknown`.
    Unknown,
}

impl Status {
    /// The word of RFC 6960.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Revoked => "revoked",
            Self::Unknown => "unknown",
        }
    }
}

/// One `SingleResponse`, as written.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Single {
    /// The serial number of the `CertID` (the contents octets of the INTEGER).
    pub serial: Vec<u8>,
    /// The status.
    pub status: Status,
    /// `revocationTime`, for a revoked certificate.
    pub revoked_at: Option<String>,
    /// `thisUpdate`, `YYYY-MM-DDTHH:MM:SSZ`.
    pub this_update: String,
    /// `nextUpdate`.
    pub next_update: Option<String>,
}

/// A decoded response. Nothing in it is verified.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Response {
    /// The `ResponderID`.
    pub responder: Responder,
    /// `producedAt`.
    pub produced_at: String,
    /// The first [`MAX_ENTRIES`] responses.
    pub entries: Vec<Single>,
    /// How many there are.
    pub total: usize,
}

/// A `GeneralizedTime` in the one form RFC 5280 section 4.1.2.5.2 allows, `YYYYMMDDHHMMSSZ`.
fn time(rest: &mut &[u8]) -> Option<String> {
    let t = der::expect(rest, 0x18)?.content;
    if t.len() != 15 || t[14] != b'Z' || !t[..14].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let s = core::str::from_utf8(t).ok()?;
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &s[..4],
        &s[4..6],
        &s[6..8],
        &s[8..10],
        &s[10..12],
        &s[12..14]
    ))
}

fn single(mut s: &[u8]) -> Option<Single> {
    let mut id = der::expect(&mut s, 0x30)?.content;
    der::expect(&mut id, 0x30)?;
    der::expect(&mut id, 0x04)?;
    der::expect(&mut id, 0x04)?;
    let serial = der::expect(&mut id, 0x02)?.content.to_vec();
    let status = der::take(&mut s)?;
    let (status, revoked_at) = match status.tag {
        0x80 if status.content.is_empty() => (Status::Good, None),
        0x82 if status.content.is_empty() => (Status::Unknown, None),
        0xa1 => {
            let mut info = status.content;
            (Status::Revoked, Some(time(&mut info)?))
        }
        _ => return None,
    };
    let this_update = time(&mut s)?;
    let mut next_update = None;
    if s.first() == Some(&0xa0) {
        let mut wrapper = der::take(&mut s)?.content;
        next_update = Some(time(&mut wrapper)?);
    }
    Some(Single {
        serial,
        status,
        revoked_at,
        this_update,
        next_update,
    })
}

/// Reads what an `OCSPResponse` says.
///
/// # Errors
///
/// Why it cannot be read: not that structure, an error status without a response, or another response type.
pub fn decode(response: &[u8]) -> Result<Response, &'static str> {
    const BAD: &str = "not a well-formed OCSPResponse";
    let mut top = der::only(response, 0x30).ok_or(BAD)?;
    match der::expect(&mut top, 0x0a).ok_or(BAD)?.content {
        [0] => {}
        [1] => return Err("the responder answered malformedRequest"),
        [2] => return Err("the responder answered internalError"),
        [3] => return Err("the responder answered tryLater"),
        [5] => return Err("the responder answered sigRequired"),
        [6] => return Err("the responder answered unauthorized"),
        _ => return Err(BAD),
    }
    let mut bytes = der::only(top, 0xa0)
        .and_then(|b| der::only(b, 0x30))
        .ok_or(BAD)?;
    if der::expect(&mut bytes, 0x06).ok_or(BAD)?.content != BASIC {
        return Err("a response type other than id-pkix-ocsp-basic");
    }
    let octets = der::only(bytes, 0x04).ok_or(BAD)?;
    let mut basic = der::only(octets, 0x30).ok_or(BAD)?;
    data(der::expect(&mut basic, 0x30).ok_or(BAD)?.content).ok_or(BAD)
}

/// `ResponseData`.
fn data(mut d: &[u8]) -> Option<Response> {
    let mut next = der::take(&mut d)?;
    // `version [0] EXPLICIT DEFAULT v1`: present, it is not v1.
    if next.tag == 0xa0 {
        return None;
    }
    let responder = match next.tag {
        0xa1 => {
            let mut name = next.content;
            Responder::Name(der::expect(&mut name, 0x30)?.whole.to_vec())
        }
        0xa2 => Responder::KeyHash(der::only(next.content, 0x04)?.to_vec()),
        _ => return None,
    };
    let produced_at = time(&mut d)?;
    next = der::expect(&mut d, 0x30)?;
    let mut list = next.content;
    let mut entries = Vec::new();
    let mut total = 0;
    while !list.is_empty() {
        let s = single(der::expect(&mut list, 0x30)?.content)?;
        total += 1;
        if entries.len() < MAX_ENTRIES {
            entries.push(s);
        }
    }
    Some(Response {
        responder,
        produced_at,
        entries,
        total,
    })
}

/// What could be established about a response for one certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Judgement {
    /// The issuer the response was checked against; `None` when none was at hand.
    pub issuer: Option<IssuerSource>,
    /// The signature verified under the key of the issuer or of a responder the issuer delegated to.
    pub signature_verified: bool,
    /// Set with `signature_verified`: a delegated responder signed.
    pub delegated: Option<bool>,
    /// An entry of the response is about this certificate (`CertID`), and the entries about it agree.
    pub binding_verified: bool,
    /// The status, only when the signature and the binding are verified and the response is current.
    pub status: Option<Status>,
    /// Why there is no status.
    pub reason: Option<&'static str>,
}

impl Judgement {
    fn nothing(issuer: Option<IssuerSource>, reason: &'static str) -> Self {
        Self {
            issuer,
            signature_verified: false,
            delegated: None,
            binding_verified: false,
            status: None,
            reason: Some(reason),
        }
    }
}

const fn reason(e: Refusal) -> &'static str {
    use certpath::ocsp::Freshness;
    match e {
        Refusal::Malformed => "the response is not strict DER of RFC 6960",
        Refusal::Certificate => "a certificate could not be read",
        Refusal::Status(_) => "the responder answered with an error",
        Refusal::UnsupportedResponseType | Refusal::UnsupportedVersion => {
            "an unsupported response type or version"
        }
        Refusal::IssuerMismatch => "the issuer's name is not the certificate's issuer name",
        Refusal::ResponderNotFound => "no key at hand matches the responder",
        Refusal::ResponderNotAuthorized(_) => {
            "the responder is not authorised to answer for the issuer"
        }
        Refusal::SignatureRejected => "the signature does not verify",
        Refusal::SignatureUnsupported
        | Refusal::AlgorithmNotAllowed
        | Refusal::KeyNotAllowed
        | Refusal::DigestUnsupported => "an algorithm or key this tool does not accept",
        Refusal::NoMatchingResponse => "no entry of the response is about this certificate",
        Refusal::ConflictingResponses => "the entries about this certificate contradict each other",
        Refusal::CriticalExtension => "a critical extension that is not understood",
        Refusal::Freshness(Freshness::NotYetValid) => "thisUpdate is in the future",
        Refusal::Freshness(Freshness::Stale) => "nextUpdate has passed",
        Refusal::Freshness(Freshness::NoWindow) => "there is no nextUpdate, so no window to judge",
        _ => "the response was refused",
    }
}

/// Judges `response` for `certificate` at `now` (Unix seconds). `named` and `next` say where the issuer may come from
/// ([`issuer_of`]); it must have signed the certificate.
///
/// A response without `nextUpdate` gives no status.
#[must_use]
pub fn judge(
    response: &[u8],
    certificate: &[u8],
    named: &[Vec<u8>],
    next: Option<&[u8]>,
    now: i64,
) -> Judgement {
    let Some((source, issuer)) = issuer_of(certificate, named, next, true) else {
        return Judgement::nothing(None, "no certificate of the issuer that signed this one");
    };
    let Some(view) = read(issuer) else {
        return Judgement::nothing(None, "the issuer's certificate cannot be read");
    };
    let expected = Expected::new(certificate, Issuer::from_certificate(&view), now);
    match ocsp::check_response(response, &expected, &TlskitVerifier::new(), &TlskitDigests) {
        Ok(v) => Judgement {
            issuer: Some(source),
            signature_verified: true,
            delegated: Some(v.signer == Signer::Delegated),
            binding_verified: true,
            status: Some(match v.record.status {
                OcspStatus::Good => Status::Good,
                OcspStatus::Revoked => Status::Revoked,
                _ => Status::Unknown,
            }),
            reason: None,
        },
        Err(e) => {
            // `check_response` checks in order: signer and signature, extensions, CertID, window. A later refusal
            // means the earlier checks passed (`tlskit-cli/tests/detail.rs` pins the cases claimed
            // here).
            let window = matches!(e, Refusal::Freshness(_));
            let after_signature = window
                || matches!(
                    e,
                    Refusal::NoMatchingResponse | Refusal::ConflictingResponses
                );
            Judgement {
                issuer: Some(source),
                signature_verified: after_signature,
                delegated: None,
                binding_verified: window,
                status: None,
                reason: Some(reason(e)),
            }
        }
    }
}
