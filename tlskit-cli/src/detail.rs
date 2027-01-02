//! What a handshake showed beyond the negotiated parameters: the server's extensions as received, a stapled OCSP
//! response, Signed Certificate Timestamps, a request for a client certificate, the server's `supported_groups`, a
//! `HelloRetryRequest`, session ticket facts, and whether the chain is in issuing order. `connect` and
//! `cert HOST:PORT` print it; `--show` reads single values out of it.
//!
//! **Nothing here is a trust decision, and the report says so line by line.** In particular:
//!
//! * A stapled OCSP response is decoded and judged ([`tlskit_pki::ocsp`]): a status is given only when its signature
//!   and its binding to the certificate verify and it is current. The issuer it is checked against is the next
//!   certificate the server sent, or the one of `--leaf-issuer`; neither is validated.
//! * SCTs are decoded ([`crate::sct`]) and verified only under the log keys of `--sct-log-keys`
//!   ([`tlskit_pki::ct`]): the tool has no list of logs.
//! * The chain order is judged by name only: the issuer of one certificate equals, as octets, the subject of the
//!   next. No certificate signature is checked.
//!
//! Every value that reaches the terminal from the peer goes through [`names::safe_text`], [`names::printable`] or
//! hex; lists are bounded ([`MAX_LISTED`]) and the rest counted.

use std::time::{Duration, Instant};

use tlskit::auth::{Authenticator, CertificateRequestInfo};
use tlskit::resume::TicketInfo;
use tlskit::tls::{self, ProtocolVersion};
use tlskit_io::engine::StreamEngine;
use tlskit_io::tcp::TcpDriver;
use tlskit_pki::issuer::IssuerSource;
use tlskit_pki::{ct, facts, ocsp};

use crate::args::{Args, Flag};
use crate::json::Json;
use crate::names;
use crate::sct::{self, Entry, SctList};

/// The extensions of one message: `(type, extension_data)` in the order received.
pub type Extensions = Vec<(u16, Vec<u8>)>;

/// `signed_certificate_timestamp` (RFC 6962 section 3.3.1; IANA TLS `ExtensionType` Values, value 18).
const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 18;
/// `cookie` and `key_share` (RFC 9846 section 4.3; IANA values 44 and 51), read in a `HelloRetryRequest`.
const COOKIE: u16 = 44;
const KEY_SHARE: u16 = 51;

/// How many items of a list that came from the peer (extensions, schemes, CA names, tickets) a report shows; the
/// rest are counted.
pub const MAX_LISTED: usize = 64;
/// How many octets of one value the JSON carries as hex before it is cut (`truncated` then says so).
pub const MAX_HEX: usize = 16_384;
/// How many certificates of a chain are examined for order and embedded SCTs.
pub const MAX_CHAIN: usize = 32;
/// How long `connect --show` waits for TLS 1.3 tickets when a ticket field was asked for.
pub const SHOW_TICKET_WAIT: Duration = Duration::from_millis(250);
/// Once a ticket has arrived, how much longer the others are waited for (they come in one flight).
pub const TICKET_SETTLE: Duration = Duration::from_millis(40);
/// How long one read of the wait for tickets lasts before the count is looked at again.
const TICKET_SLICE: Duration = Duration::from_millis(10);

/// What the engine recorded of the server's messages.
#[derive(Clone, Debug, Default)]
pub struct Engine {
    /// The extensions of the `ServerHello`.
    pub server_hello: Extensions,
    /// TLS 1.3: the extensions of `EncryptedExtensions`.
    pub encrypted: Extensions,
    /// TLS 1.3: the extensions of the `HelloRetryRequest`, when there was one.
    pub retry: Option<Extensions>,
    /// TLS 1.3: the extensions of each `CertificateEntry`.
    pub entries: Vec<Extensions>,
    /// The request for a client certificate.
    pub request: Option<CertificateRequestInfo>,
    /// The facts of the tickets received so far.
    pub tickets: Vec<TicketInfo>,
    /// How many ticket messages arrived.
    pub ticket_count: usize,
    /// TLS 1.3: the `supported_groups` of `EncryptedExtensions`.
    pub server_groups: Option<Vec<u16>>,
}

impl Engine {
    /// Reads the accessors of a facade client.
    #[must_use]
    pub fn of<A: Authenticator>(c: &tls::Client<A>) -> Self {
        Self {
            server_hello: c.server_hello_extensions().to_vec(),
            encrypted: c.encrypted_extensions().to_vec(),
            retry: c.hello_retry_request_extensions().map(<[_]>::to_vec),
            entries: c.certificate_entry_extensions().to_vec(),
            request: c.certificate_request_info().cloned(),
            tickets: c.ticket_info(),
            ticket_count: c.tickets_received(),
            server_groups: c.server_supported_groups(),
        }
    }
}

/// The flags of `cert` and `connect` that name what the SCTs and the stapled response are checked with.
#[must_use]
pub fn check_flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "sct-log-keys",
            value: Some("FILE"),
            help: "verify SCT signatures under the log public keys of FILE (PEM, one PUBLIC KEY block per log; ECDSA P-256 or RSA of 2048 bits or more); a log not in the file stays NOT verified",
        },
        Flag {
            name: "leaf-issuer",
            value: Some("FILE"),
            help: "take the issuer of certificate [0] from FILE (PEM or DER) instead of from the next certificate of the chain, to check its embedded SCTs and its stapled OCSP response; the file is not validated",
        },
    ]
}

/// The most octets read from a file of [`check_flags`].
const MAX_CHECK_FILE: u64 = 1 << 20;

/// What the caller named to check SCTs and OCSP responses with, and the time they are judged at.
#[derive(Clone, Debug, Default)]
pub struct Checks {
    /// The log keys of `--sct-log-keys`.
    pub log_keys: Vec<ct::LogKey>,
    /// The certificates of `--leaf-issuer`.
    pub leaf_issuer: Vec<Vec<u8>>,
    /// Now, in milliseconds since 1970.
    pub now_ms: u64,
}

impl Checks {
    /// Reads the files the two flags name.
    ///
    /// # Errors
    ///
    /// A file cannot be read, is too large, or does not hold what its flag says. Nothing is skipped.
    pub fn from_args(args: &Args) -> Result<Self, String> {
        let read = |flag: &str, path: &str| {
            let file = std::fs::File::open(path).map_err(|e| format!("--{flag} {path}: {e}"))?;
            crate::connect::read_capped(file, MAX_CHECK_FILE, &format!("--{flag} {path}"))
        };
        let mut checks = Self::now();
        if let Some(path) = args.value("sct-log-keys") {
            let text = String::from_utf8(read("sct-log-keys", path)?)
                .map_err(|_| format!("--sct-log-keys {path}: not PEM text"))?;
            checks.log_keys =
                ct::log_keys_from_pem(&text).map_err(|e| format!("--sct-log-keys {path}: {e}"))?;
        }
        if let Some(path) = args.value("leaf-issuer") {
            checks.leaf_issuer = crate::certs::certificates_from_bytes(&read("leaf-issuer", path)?)
                .map_err(|e| format!("--leaf-issuer {path}: {e}"))?;
            if checks
                .leaf_issuer
                .iter()
                .any(|c| tlskit_pki::issuer::serial_number(c).is_none())
            {
                return Err(format!("--leaf-issuer {path}: not a certificate"));
            }
        }
        Ok(checks)
    }

    /// Nothing named, judged at this moment.
    #[must_use]
    pub fn now() -> Self {
        Self {
            now_ms: crate::common::now_unix_ms(),
            ..Self::default()
        }
    }

    fn named(&self, certificate: usize) -> &[Vec<u8>] {
        if certificate == 0 {
            &self.leaf_issuer
        } else {
            &[]
        }
    }

    /// The result for one SCT of `list`, and the kind of log entry it was checked as.
    fn sct(
        &self,
        chain: &[Vec<u8>],
        list: &Scts,
        x: &sct::Sct,
    ) -> (ct::Status, Option<&'static str>) {
        let Some(certificate) = chain.get(list.certificate) else {
            return (
                ct::Status::NotVerified("the certificate is not at hand"),
                None,
            );
        };
        let entry = match list.source {
            SctSource::TlsExtension => ct::Entry::X509 { certificate },
            SctSource::Certificate => ct::Entry::Precert {
                certificate,
                issuer: tlskit_pki::issuer::issuer_of(
                    certificate,
                    self.named(list.certificate),
                    chain.get(list.certificate + 1).map(Vec::as_slice),
                    false,
                )
                .map(|(_, der)| der),
            },
        };
        let status = ct::check(
            &self.log_keys,
            &ct::Sct {
                log_id: &x.log_id,
                timestamp_ms: x.timestamp_ms,
                extensions: &x.extensions,
                hash: x.hash,
                signature_algorithm: x.signature,
                signature: &x.signature_octets,
            },
            entry,
            self.now_ms,
        );
        (status, Some(entry.name()))
    }

    /// Whether there is at least one SCT and every one of `lists` is verified.
    fn all_verified(&self, chain: &[Vec<u8>], lists: &[Scts]) -> bool {
        let mut any = false;
        for list in lists {
            let Ok(l) = &list.list else { return false };
            if l.total != l.entries.len() {
                return false;
            }
            for e in &l.entries {
                let Entry::V1(x) = e else { return false };
                if self.sct(chain, list, x).0 != ct::Status::Verified {
                    return false;
                }
                any = true;
            }
        }
        any
    }

    fn judge(
        &self,
        chain: &[Vec<u8>],
        certificate: usize,
        response: &[u8],
    ) -> Option<ocsp::Judgement> {
        let der = chain.get(certificate)?;
        Some(ocsp::judge(
            response,
            der,
            self.named(certificate),
            chain.get(certificate + 1).map(Vec::as_slice),
            i64::try_from(self.now_ms / 1000).unwrap_or(i64::MAX),
        ))
    }
}

/// Everything the detail report is made from.
#[derive(Clone, Debug, Default)]
pub struct Detail {
    /// The negotiated version.
    pub version: Option<ProtocolVersion>,
    /// The group of the key exchange.
    pub group: Option<u16>,
    /// What the engine recorded.
    pub engine: Engine,
    /// The hello carried `status_request`.
    pub asked_ocsp: bool,
    /// The hello carried `signed_certificate_timestamp`.
    pub asked_sct: bool,
    /// The stapled OCSP responses, as (certificate, DER octets).
    pub staples: Vec<(usize, Vec<u8>)>,
    /// The chain as presented.
    pub chain: Vec<Vec<u8>>,
    /// How long tickets were waited for after the handshake, when the command waited (milliseconds).
    pub ticket_wait_ms: Option<u64>,
    /// What the SCTs and the stapled responses are checked with.
    pub checks: Checks,
}

// ---- small helpers ---------------------------------------------------------------------------------------------

/// The name of an extension type without the code point: `key_share`, or `unknown_extension` for one without a name.
#[must_use]
pub fn extension_name(t: u16) -> String {
    let full = names::extension(t);
    full.rfind('(')
        .map_or(full.clone(), |at| full[..at].to_owned())
}

fn hex_capped(data: &[u8]) -> (String, bool) {
    if data.len() > MAX_HEX {
        (names::hex(&data[..MAX_HEX]), true)
    } else {
        (names::hex(data), false)
    }
}

fn extensions_text(list: &[(u16, Vec<u8>)]) -> String {
    if list.is_empty() {
        return "none".to_owned();
    }
    let mut parts: Vec<String> = list
        .iter()
        .take(MAX_LISTED)
        .map(|(t, d)| format!("{} [{}]", names::extension(*t), d.len()))
        .collect();
    if list.len() > MAX_LISTED {
        parts.push(format!("and {} more", list.len() - MAX_LISTED));
    }
    parts.join(", ")
}

fn extensions_json(list: &[(u16, Vec<u8>)]) -> Json {
    Json::Arr(
        list.iter()
            .take(MAX_LISTED)
            .map(|(t, d)| {
                let (hex, cut) = hex_capped(d);
                Json::obj(vec![
                    ("type", Json::UInt(u64::from(*t))),
                    ("name", Json::str(extension_name(*t))),
                    ("bytes", Json::UInt(d.len() as u64)),
                    ("data", Json::str(hex)),
                    ("truncated", Json::Bool(cut)),
                ])
            })
            .collect(),
    )
}

/// A group as the report shows it: its name and its code point.
#[must_use]
pub fn group_text(g: u16) -> String {
    format!("{} (0x{g:04x})", names::group(g))
}

/// A signature scheme as the report shows it: its name and its code point.
#[must_use]
pub fn scheme_text(s: u16) -> String {
    format!("{} (0x{s:04x})", names::scheme(s))
}

fn joined<T>(list: &[T], name: impl Fn(&T) -> String) -> String {
    let mut parts: Vec<String> = list.iter().take(MAX_LISTED).map(name).collect();
    if list.len() > MAX_LISTED {
        parts.push(format!("and {} more", list.len() - MAX_LISTED));
    }
    parts.join(", ")
}

/// `ClientCertificateType` (IANA TLS `ClientCertificateType` Identifiers, read; RFC 5246 section 7.4.4).
#[must_use]
pub fn certificate_type(t: u8) -> String {
    let n = match t {
        1 => "rsa_sign",
        2 => "dss_sign",
        3 => "rsa_fixed_dh",
        4 => "dss_fixed_dh",
        5 => "rsa_ephemeral_dh_RESERVED",
        6 => "dss_ephemeral_dh_RESERVED",
        20 => "fortezza_dms_RESERVED",
        64 => "ecdsa_sign",
        65 => "rsa_fixed_ecdh",
        66 => "ecdsa_fixed_ecdh",
        67 => "gost_sign256",
        68 => "gost_sign512",
        _ => return format!("unknown_certificate_type({t})"),
    };
    format!("{n}({t})")
}

/// The name of a `ClientCertificateType` without its code point.
#[must_use]
pub fn certificate_type_name(t: u8) -> String {
    let full = certificate_type(t);
    full.rfind('(')
        .map_or(full.clone(), |at| full[..at].to_owned())
}

/// A DER distinguished name as text for a terminal; a name that does not parse is shown as hex with its length.
#[must_use]
pub fn authority_text(name_der: &[u8]) -> String {
    if let Ok(t) = facts::distinguished_name_text(name_der) {
        return names::safe_text(&t);
    }
    let shown = &name_der[..name_der.len().min(32)];
    format!(
        "(not a readable name, {} octets: {}{})",
        name_der.len(),
        names::hex(shown),
        if shown.len() < name_der.len() {
            "..."
        } else {
            ""
        }
    )
}

// ---- the stapled response --------------------------------------------------------------------------------------

/// How many entries of a stapled response are shown.
const MAX_OCSP_ENTRIES: usize = 4;

fn responder_text(r: &ocsp::Responder) -> String {
    match r {
        ocsp::Responder::Name(der) => authority_text(der),
        ocsp::Responder::KeyHash(h) => format!("key hash {}", names::hex(&h[..h.len().min(32)])),
    }
}

/// The entries to show for `certificate`: those with its serial number (`true`), else the first ones.
fn entries_about<'a>(
    response: &'a ocsp::Response,
    certificate: Option<&Vec<u8>>,
) -> (Vec<&'a ocsp::Single>, bool) {
    let serial = certificate.and_then(|c| tlskit_pki::issuer::serial_number(c));
    let ours: Vec<&ocsp::Single> = response
        .entries
        .iter()
        .filter(|s| Some(&s.serial) == serial.as_ref())
        .take(MAX_OCSP_ENTRIES)
        .collect();
    if ours.is_empty() {
        (
            response.entries.iter().take(MAX_OCSP_ENTRIES).collect(),
            false,
        )
    } else {
        (ours, true)
    }
}

// ---- the HelloRetryRequest -------------------------------------------------------------------------------------

/// What a `HelloRetryRequest` asked for (RFC 9846 section 4.2.4: a `key_share` naming one group, a `cookie`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retry {
    /// The group the server asked a key share for.
    pub group: Option<u16>,
    /// The length of the cookie it sent.
    pub cookie_len: Option<usize>,
}

impl Retry {
    /// Reads the two extensions; the engine has already validated them.
    #[must_use]
    pub fn of(extensions: &[(u16, Vec<u8>)]) -> Self {
        let find = |t: u16| extensions.iter().find(|(x, _)| *x == t).map(|(_, d)| d);
        Self {
            group: find(KEY_SHARE)
                .and_then(|d| <[u8; 2]>::try_from(d.as_slice()).ok())
                .map(u16::from_be_bytes),
            cookie_len: find(COOKIE).map(|d| d.len().saturating_sub(2)),
        }
    }
}

// ---- the chain -------------------------------------------------------------------------------------------------

/// Whether the certificates are in issuing order, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// The issuer of each certificate is the subject of the next.
    Ok,
    /// Not in order, but the same certificates in another order would be: every one is on the issuer path from the
    /// first.
    OutOfOrder,
    /// Some certificate is not on the issuer path from the first.
    Unlinked,
    /// A certificate could not be read, there is none, or there are more than [`MAX_CHAIN`].
    Unknown,
}

impl Order {
    /// The word `--show chain-order` and the JSON use.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::OutOfOrder => "out-of-order",
            Self::Unlinked => "unlinked",
            Self::Unknown => "unknown",
        }
    }
}

/// What the names of a chain say. BY NAME ONLY: no signature is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainFacts {
    /// The order.
    pub order: Order,
    /// The first certificate whose issuer is not the subject of the next one.
    pub first_break: Option<usize>,
    /// How many certificates are not on the issuer path from the first.
    pub off_path: usize,
    /// The first self-issued certificate (subject equals issuer), which is what a root certificate is; `None` when
    /// there is none or the chain could not be read.
    pub self_issued: Option<usize>,
    /// Why the order is unknown.
    pub why_unknown: Option<String>,
}

/// Compares the subject and issuer names of a chain as octets (RFC 9846 section 4.5.1 paragraphs 7 and 8: the
/// sender's certificate first, each following one should certify the one before it, and a certificate that
/// specifies a trust anchor may be left out).
#[must_use]
pub fn chain_facts(chain: &[Vec<u8>]) -> ChainFacts {
    let unknown = |why: String| ChainFacts {
        order: Order::Unknown,
        first_break: None,
        off_path: 0,
        self_issued: None,
        why_unknown: Some(why),
    };
    if chain.is_empty() {
        return unknown("no certificate".to_owned());
    }
    if chain.len() > MAX_CHAIN {
        return unknown(format!(
            "{} certificates, more than the {MAX_CHAIN} this tool examines",
            chain.len()
        ));
    }
    let mut all = Vec::with_capacity(chain.len());
    for (i, der) in chain.iter().enumerate() {
        match facts::names(der) {
            Ok(n) => all.push(n),
            Err(_) => return unknown(format!("certificate [{i}] could not be read")),
        }
    }
    let first_break = (0..all.len() - 1).find(|&i| all[i].issuer != all[i + 1].subject);
    // The issuer path from the first certificate: at each step, a certificate not used yet whose subject is the
    // issuer of the current one. A self-issued certificate ends it.
    let mut used = vec![false; all.len()];
    used[0] = true;
    let mut current = 0;
    while !all[current].self_issued() {
        let Some(next) =
            (0..all.len()).find(|&j| !used[j] && all[j].subject == all[current].issuer)
        else {
            break;
        };
        used[next] = true;
        current = next;
    }
    let off_path = used.iter().filter(|u| !**u).count();
    ChainFacts {
        order: match (first_break, off_path) {
            (None, _) => Order::Ok,
            (Some(_), 0) => Order::OutOfOrder,
            (Some(_), _) => Order::Unlinked,
        },
        first_break,
        off_path,
        self_issued: all.iter().position(facts::Names::self_issued),
        why_unknown: None,
    }
}

impl ChainFacts {
    /// `yes`, `no` or `unknown`: whether a self-issued certificate was among those sent.
    #[must_use]
    pub const fn root_word(&self) -> &'static str {
        match (self.order, self.self_issued) {
            (Order::Unknown, _) => "unknown",
            (_, Some(_)) => "yes",
            (_, None) => "no",
        }
    }

    /// The two report lines: the order and the root.
    #[must_use]
    pub fn lines(&self, count: usize) -> Vec<String> {
        const BY_NAME: &str = "by name only; no certificate signature was checked";
        let order = match self.order {
            Order::Ok if count == 1 => format!("ok: one certificate ({BY_NAME})"),
            Order::Ok => format!("ok: each certificate is issued by the next ({BY_NAME})"),
            Order::OutOfOrder => format!(
                "NOT in order: [{}] is not issued by [{}]; the same certificates in another order would chain ({BY_NAME})",
                self.first_break.unwrap_or(0),
                self.first_break.unwrap_or(0) + 1
            ),
            Order::Unlinked => format!(
                "NOT in order: [{}] is not issued by [{}], and {} certificate(s) are not on the issuer path from [0] ({BY_NAME})",
                self.first_break.unwrap_or(0),
                self.first_break.unwrap_or(0) + 1,
                self.off_path
            ),
            Order::Unknown => format!(
                "unknown: {}",
                self.why_unknown.as_deref().unwrap_or("not examined")
            ),
        };
        let root = match (self.order, self.self_issued) {
            (Order::Unknown, _) => "unknown".to_owned(),
            (_, Some(i)) => format!(
                "sent: [{i}] is self-issued (subject equals issuer; its signature was NOT checked, and a root a server sends is never a reason to trust it)"
            ),
            (_, None) => "not sent (no certificate is self-issued)".to_owned(),
        };
        vec![
            format!("  chain order                 {order}"),
            format!("  root certificate            {root}"),
        ]
    }

    /// The `chain_order` member of the JSON.
    #[must_use]
    pub fn json(&self) -> Json {
        let index = |i: Option<usize>| i.map_or(Json::Null, |i| Json::UInt(i as u64));
        Json::obj(vec![
            ("order", Json::str(self.order.word())),
            ("checked", Json::str("names_only")),
            ("signatures_verified", Json::Bool(false)),
            ("first_break", index(self.first_break)),
            ("off_path", Json::UInt(self.off_path as u64)),
            ("root_sent", Json::str(self.root_word())),
            ("self_issued", index(self.self_issued)),
            ("reason", Json::opt_str(self.why_unknown.clone())),
        ])
    }
}

// ---- SCTs ------------------------------------------------------------------------------------------------------

/// Where a list of SCTs came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SctSource {
    /// The `signed_certificate_timestamp` TLS extension.
    TlsExtension,
    /// The extension 1.3.6.1.4.1.11129.2.4.2 of the certificate.
    Certificate,
}

impl SctSource {
    const fn word(self) -> &'static str {
        match self {
            Self::TlsExtension => "tls_extension",
            Self::Certificate => "certificate",
        }
    }
}

/// One list of SCTs and the certificate of the chain it is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scts {
    /// Where it came from.
    pub source: SctSource,
    /// The certificate it is for.
    pub certificate: usize,
    /// The length of the list in octets.
    pub bytes: usize,
    /// The decoded list, or why it does not decode.
    pub list: Result<SctList, &'static str>,
}

/// The SCT lists the server sent in the handshake: in an extension of a `CertificateEntry` (TLS 1.3) or of the
/// `ServerHello` (TLS 1.2 and below), RFC 9846 section 4.5.1.1.
#[must_use]
pub fn scts_of_extensions(engine: &Engine) -> Vec<Scts> {
    let of = |certificate: usize, list: &[(u16, Vec<u8>)]| {
        list.iter()
            .find(|(t, _)| *t == SIGNED_CERTIFICATE_TIMESTAMP)
            .map(|(_, d)| Scts {
                source: SctSource::TlsExtension,
                certificate,
                bytes: d.len(),
                list: sct::parse_list(d),
            })
    };
    let mut v: Vec<Scts> = engine
        .entries
        .iter()
        .take(MAX_CHAIN)
        .enumerate()
        .filter_map(|(i, e)| of(i, e))
        .collect();
    v.extend(of(0, &engine.server_hello));
    v
}

/// The SCT lists embedded in the certificates of a chain.
#[must_use]
pub fn scts_of_chain(chain: &[Vec<u8>]) -> Vec<Scts> {
    chain
        .iter()
        .take(MAX_CHAIN)
        .enumerate()
        .filter_map(|(certificate, der)| match facts::embedded_sct_list(der) {
            Ok(Some(list)) => Some(Scts {
                source: SctSource::Certificate,
                certificate,
                bytes: list.len(),
                list: sct::parse_list(&list),
            }),
            Ok(None) => None,
            Err(tlskit_pki::Error::Invalid(why)) => Some(Scts {
                source: SctSource::Certificate,
                certificate,
                bytes: 0,
                list: Err(why),
            }),
            Err(_) => None,
        })
        .collect()
}

const NOT_VERIFIED: &str =
    "signatures NOT verified: this tool knows no log and checks no SCT signature";

fn timestamp_text(ms: u64) -> String {
    facts::iso_time_ms(ms)
        .unwrap_or_else(|| format!("{ms} ms since 1970 (not a date this tool renders)"))
}

fn sct_entry_line(chain: &[Vec<u8>], checks: &Checks, list: &Scts, e: &Entry) -> String {
    match e {
        Entry::V1(s) => {
            let mut line = format!(
                "      v1  log {}  {}  {}",
                names::hex(&s.log_id),
                timestamp_text(s.timestamp_ms),
                s.algorithm_text()
            );
            if !checks.log_keys.is_empty() {
                let (status, entry) = checks.sct(chain, list, s);
                let entry = entry.unwrap_or("no entry");
                line.push_str(&match status {
                    ct::Status::Verified => format!("  signature verified ({entry})"),
                    ct::Status::Failed(why) => format!("  FAILED ({entry}): {why}"),
                    ct::Status::NotVerified(why) => format!("  NOT verified: {why}"),
                });
            }
            line
        }
        Entry::UnknownVersion(v, n) => {
            format!("      version {v} (not known to this tool), {n} octets, not decoded")
        }
        Entry::Malformed(n, why) => format!("      malformed v1 entry, {n} octets: {why}"),
    }
}

fn scts_lines(
    label: &str,
    chain: &[Vec<u8>],
    checks: &Checks,
    lists: &[Scts],
    none: &str,
) -> Vec<String> {
    if lists.is_empty() {
        return vec![format!("  {label:<27} {none}")];
    }
    let how = if checks.log_keys.is_empty() {
        NOT_VERIFIED.to_owned()
    } else {
        format!(
            "checked under the {} log key(s) of --sct-log-keys",
            checks.log_keys.len()
        )
    };
    let mut v = Vec::new();
    for s in lists {
        match &s.list {
            Ok(l) => {
                v.push(format!(
                    "  {label:<27} {} for certificate [{}], {how}",
                    l.total, s.certificate
                ));
                v.extend(
                    l.entries
                        .iter()
                        .map(|e| sct_entry_line(chain, checks, s, e)),
                );
                if l.total > l.entries.len() {
                    v.push(format!(
                        "      and {} more, not shown",
                        l.total - l.entries.len()
                    ));
                }
            }
            Err(why) => v.push(format!(
                "  {label:<27} for certificate [{}]: {} octets that do not decode ({why})",
                s.certificate, s.bytes
            )),
        }
    }
    v
}

fn sct_entry_json(chain: &[Vec<u8>], checks: &Checks, list: &Scts, e: &Entry) -> Json {
    let (status, entry) = match e {
        Entry::V1(s) => checks.sct(chain, list, s),
        _ => (ct::Status::NotVerified("not a version 1 SCT"), None),
    };
    let (word, reason) = match status {
        ct::Status::Verified => ("verified", None),
        ct::Status::Failed(why) => ("failed", Some(why)),
        ct::Status::NotVerified(why) => ("not_verified", Some(why)),
    };
    let mut v = vec![
        ("source", Json::str(list.source.word())),
        ("certificate", Json::UInt(list.certificate as u64)),
        ("verified", Json::Bool(status == ct::Status::Verified)),
        ("status", Json::str(word)),
        ("reason", Json::opt_str(reason.map(str::to_owned))),
        ("entry_type", Json::opt_str(entry.map(str::to_owned))),
    ];
    match e {
        Entry::V1(s) => v.extend([
            ("version", Json::str("v1")),
            ("log_id", Json::str(names::hex(&s.log_id))),
            ("timestamp_ms", Json::UInt(s.timestamp_ms)),
            (
                "timestamp",
                Json::opt_str(facts::iso_time_ms(s.timestamp_ms)),
            ),
            ("signature_algorithm", Json::str(s.algorithm_text())),
            (
                "signature_algorithm_id",
                Json::UInt(u64::from(s.algorithm_id())),
            ),
            ("signature_bytes", Json::UInt(s.signature_len as u64)),
            ("extensions_bytes", Json::UInt(s.extensions_len as u64)),
        ]),
        Entry::UnknownVersion(ver, n) => v.extend([
            ("version", Json::str(format!("unknown({ver})"))),
            ("bytes", Json::UInt(*n as u64)),
        ]),
        Entry::Malformed(n, why) => v.extend([
            ("version", Json::str("v1")),
            ("bytes", Json::UInt(*n as u64)),
            ("error", Json::str(*why)),
        ]),
    }
    Json::obj(v)
}

fn scts_json(chain: &[Vec<u8>], checks: &Checks, lists: &[Scts]) -> (Json, u64, Json) {
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut errors = Vec::new();
    for s in lists {
        match &s.list {
            Ok(l) => {
                total += l.total as u64;
                entries.extend(
                    l.entries
                        .iter()
                        .map(|e| sct_entry_json(chain, checks, s, e)),
                );
            }
            Err(why) => errors.push(Json::obj(vec![
                ("source", Json::str(s.source.word())),
                ("certificate", Json::UInt(s.certificate as u64)),
                ("bytes", Json::UInt(s.bytes as u64)),
                ("error", Json::str(*why)),
            ])),
        }
    }
    (Json::Arr(entries), total, Json::Arr(errors))
}

/// The SCTs of `lists` as `--show scts` prints them: `source:certificate:log_id:timestamp:algorithm`, comma separated.
fn scts_show(lists: &[Scts]) -> Vec<String> {
    let mut v = Vec::new();
    for s in lists {
        let Ok(l) = &s.list else { continue };
        for e in &l.entries {
            if let Entry::V1(x) = e {
                v.push(format!(
                    "{}:{}:{}:{}:0x{:04x}",
                    s.source.word(),
                    s.certificate,
                    names::hex(&x.log_id),
                    facts::iso_time_ms(x.timestamp_ms)
                        .unwrap_or_else(|| x.timestamp_ms.to_string()),
                    x.algorithm_id()
                ));
            }
        }
    }
    v
}

fn sct_total(lists: &[Scts]) -> usize {
    lists
        .iter()
        .filter_map(|s| s.list.as_ref().ok())
        .map(|l| l.total)
        .sum()
}

/// The lines a certificate file gets under its certificates: the order by name and the embedded SCTs.
#[must_use]
pub fn chain_lines(chain: &[Vec<u8>], checks: &Checks) -> Vec<String> {
    let mut v = chain_facts(chain).lines(chain.len());
    v.extend(scts_lines(
        "SCTs (in certificate)",
        chain,
        checks,
        &scts_of_chain(chain),
        "none embedded",
    ));
    v
}

/// The members a certificate file's JSON object gets: `chain_order` and `embedded_scts`.
#[must_use]
pub fn chain_json_members(chain: &[Vec<u8>], checks: &Checks) -> Vec<(&'static str, Json)> {
    let lists = scts_of_chain(chain);
    let (list, total, errors) = scts_json(chain, checks, &lists);
    vec![
        ("chain_order", chain_facts(chain).json()),
        (
            "embedded_scts",
            Json::obj(vec![
                ("verified", Json::Bool(checks.all_verified(chain, &lists))),
                ("count", Json::UInt(total)),
                ("list", list),
                ("errors", errors),
            ]),
        ),
    ]
}

// ---- tickets ---------------------------------------------------------------------------------------------------

fn ticket_text(t: &TicketInfo) -> String {
    format!(
        "lifetime {} s, {}, ticket {} octets",
        t.lifetime_secs,
        t.max_early_data_size.map_or_else(
            || "no early data".to_owned(),
            |n| format!("early data up to {n} octets")
        ),
        t.ticket_len
    )
}

/// The `session tickets` line. `waited` is how long the command waited for TLS 1.3 tickets, when it did.
#[must_use]
pub fn tickets_line(
    version: Option<ProtocolVersion>,
    tickets: &[TicketInfo],
    count: usize,
    waited_ms: Option<u64>,
) -> String {
    let when = waited_ms.map_or_else(String::new, |ms| {
        format!(" within {ms} ms of the handshake")
    });
    let body = if count == 0 {
        match version {
            Some(ProtocolVersion::Tls13) => format!(
                "none received{when} (a TLS 1.3 server sends them after the handshake, when it wants to)"
            ),
            Some(_) => "none (a TLS 1.2 server sends one only to a client that offers session_ticket, which this tool does with --session-file)".to_owned(),
            None => "none".to_owned(),
        }
    } else {
        format!(
            "{count} received{when}: {} (the tickets themselves are not shown)",
            joined(tickets, ticket_text)
        )
    };
    format!("  session tickets             {body}")
}

/// The `tickets` member of the JSON: the count and the facts, never a ticket.
#[must_use]
pub fn tickets_json(tickets: &[TicketInfo], count: usize, waited_ms: Option<u64>) -> Json {
    Json::obj(vec![
        ("count", Json::UInt(count as u64)),
        ("waited_ms", waited_ms.map_or(Json::Null, Json::UInt)),
        (
            "list",
            Json::Arr(
                tickets
                    .iter()
                    .take(MAX_LISTED)
                    .map(|t| {
                        Json::obj(vec![
                            ("lifetime_seconds", Json::UInt(u64::from(t.lifetime_secs))),
                            (
                                "early_data_limit",
                                t.max_early_data_size
                                    .map_or(Json::Null, |n| Json::UInt(u64::from(n))),
                            ),
                            ("bytes", Json::UInt(t.ticket_len as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// Reads from the connection for at most `wait`, so that the session tickets a TLS 1.3 server sends after its
/// Finished can arrive; `count` says how many the engine has. It returns early when the peer closes, on any error
/// other than a quiet line, and [`TICKET_SETTLE`] after the first ticket. Application data that arrives meanwhile is
/// dropped: the callers are commands that exchange no data.
///
/// A ticket raises no event, so the connection is read in short slices and the count looked at after each: waiting
/// for an event would always use up the whole allowance.
pub fn await_tickets<E: StreamEngine>(
    driver: &mut TcpDriver<E>,
    wait: Duration,
    count: impl Fn(&E) -> usize,
) {
    let mut end = Instant::now() + wait;
    let before = count(driver.engine());
    let mut arrived = false;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        match driver.next_event(left.min(TICKET_SLICE)) {
            Ok(tls::Event::PeerClosed) => return,
            Ok(_) | Err(tlskit_io::DriveError::Timeout) => {}
            Err(_) => return,
        }
        if !arrived && count(driver.engine()) > before {
            arrived = true;
            end = end.min(Instant::now() + TICKET_SETTLE);
        }
    }
}

// ---- the report ------------------------------------------------------------------------------------------------

impl Detail {
    /// The SCT lists of the handshake.
    #[must_use]
    pub fn extension_scts(&self) -> Vec<Scts> {
        scts_of_extensions(&self.engine)
    }

    /// The `HelloRetryRequest`, when there was one.
    #[must_use]
    pub fn retry(&self) -> Option<Retry> {
        self.engine.retry.as_deref().map(Retry::of)
    }

    fn ocsp_lines(&self) -> Vec<String> {
        const LABEL: &str = "OCSP staple";
        if self.staples.is_empty() {
            let text = if self.asked_ocsp {
                "asked for (status_request); none stapled"
            } else {
                "not asked for (no status_request was sent)"
            };
            return vec![format!("  {LABEL:<27} {text}")];
        }
        let mut v = Vec::new();
        for (entry, der) in self.staples.iter().take(MAX_LISTED) {
            v.push(format!(
                "  {LABEL:<27} for certificate [{entry}]: {} octets, sha256 {}",
                der.len(),
                names::hex(&tlskit_pki::spki::fingerprint_sha256(der))
            ));
            v.extend(self.staple_lines(*entry, der));
            let shown = &der[..der.len().min(32)];
            v.push(format!(
                "      der {}{} (--show ocsp-staple prints all of it)",
                names::hex(shown),
                if shown.len() < der.len() { "..." } else { "" }
            ));
        }
        v
    }

    /// What one stapled response says, and what of it was verified.
    fn staple_lines(&self, entry: usize, der: &[u8]) -> Vec<String> {
        const UNCHECKED: &str = "      signature NOT verified; binding to the certificate NOT verified; this response says nothing this tool has checked";
        let response = match ocsp::decode(der) {
            Ok(r) => r,
            Err(why) => return vec![format!("      NOT decoded: {why}"), UNCHECKED.to_owned()],
        };
        let mut v = vec![
            format!("      responder: {}", responder_text(&response.responder)),
            format!("      produced at             {}", response.produced_at),
        ];
        let (about, ours) = entries_about(&response, self.chain.get(entry));
        if !ours {
            v.push(format!(
                "      no entry has this certificate's serial number; the response holds {} entries",
                response.total
            ));
        }
        for s in about {
            v.push(format!(
                "      entry for serial {}: status {}{}, this update {}, next update {} (as written)",
                names::hex(&s.serial[..s.serial.len().min(32)]),
                s.status.word(),
                s.revoked_at
                    .as_ref()
                    .map_or_else(String::new, |t| format!(" since {t}")),
                s.this_update,
                s.next_update.as_deref().unwrap_or("not given")
            ));
        }
        let Some(j) = self.checks.judge(&self.chain, entry, der) else {
            v.push(UNCHECKED.to_owned());
            return v;
        };
        let issuer = match j.issuer {
            Some(IssuerSource::Caller) => "the issuer of --leaf-issuer".to_owned(),
            Some(_) => format!(
                "certificate [{}] as the server sent it, which nothing here trusts",
                entry + 1
            ),
            None => "no issuer".to_owned(),
        };
        v.push(if j.signature_verified {
            format!(
                "      signature verified, {}against {issuer}",
                match j.delegated {
                    Some(true) => "by a responder the issuer delegated to, ",
                    Some(false) => "by the issuer itself, ",
                    None => "",
                }
            )
        } else {
            format!("      signature NOT verified ({issuer})")
        });
        v.push(if j.binding_verified {
            "      binding to the certificate verified (issuer name hash, issuer key hash, serial number)".to_owned()
        } else {
            "      binding to the certificate NOT verified".to_owned()
        });
        v.push(match j.status {
            Some(s) => format!(
                "      certificate status      {} (signature and binding verified, current now; not a trust decision)",
                s.word()
            ),
            None => format!(
                "      certificate status      NOT established: {}",
                j.reason.unwrap_or("not checked")
            ),
        });
        v
    }

    fn request_lines(&self) -> Vec<String> {
        const LABEL: &str = "client certificate request";
        let Some(r) = &self.engine.request else {
            return vec![format!("  {LABEL:<27} none")];
        };
        let mut v = vec![format!(
            "  {LABEL:<27} yes: the server asked this client to authenticate"
        )];
        // TLS 1.0 and 1.1 have no scheme list; TLS 1.2 and 1.3 require a non-empty one.
        let schemes = if r.signature_algorithms.is_empty() {
            "not sent (TLS 1.0 and 1.1 have no such list)".to_owned()
        } else {
            joined(&r.signature_algorithms, |s| scheme_text(*s))
        };
        v.push(format!("      signature schemes       {schemes}"));
        if let Some(c) = &r.signature_algorithms_cert {
            v.push(format!(
                "      schemes in certificates {}",
                joined(c, |s| scheme_text(*s))
            ));
        }
        if !r.certificate_types.is_empty() {
            v.push(format!(
                "      certificate types       {}",
                joined(&r.certificate_types, |t| certificate_type(*t))
            ));
        }
        if r.certificate_authorities.is_empty() {
            v.push("      acceptable CAs          none named".to_owned());
        } else {
            v.push(format!(
                "      acceptable CAs          {} named",
                r.certificate_authorities.len()
            ));
            for name in r.certificate_authorities.iter().take(MAX_LISTED) {
                v.push(format!("          {}", authority_text(name)));
            }
            if r.certificate_authorities.len() > MAX_LISTED {
                v.push(format!(
                    "          and {} more",
                    r.certificate_authorities.len() - MAX_LISTED
                ));
            }
        }
        if !r.extensions.is_empty() {
            v.push(format!(
                "      request extensions      {}",
                extensions_text(&r.extensions)
            ));
        }
        v
    }

    /// The report block, without the ticket line (a command adds it when its tickets are in).
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![
            "handshake detail (as received; nothing in this block is a trust decision)".to_owned(),
            format!(
                "  ServerHello extensions      {}",
                extensions_text(&self.engine.server_hello)
            ),
        ];
        if self.version == Some(ProtocolVersion::Tls13) {
            v.push(format!(
                "  EncryptedExtensions         {}",
                extensions_text(&self.engine.encrypted)
            ));
            v.push(format!(
                "  HelloRetryRequest           {}",
                match self.retry() {
                    None => "no".to_owned(),
                    Some(r) => format!(
                        "yes: {}{} ({})",
                        r.group.map_or_else(
                            || "no other group asked for".to_owned(),
                            |g| format!("the server asked for a key share of {}", group_text(g))
                        ),
                        r.cookie_len
                            .map_or_else(String::new, |n| format!(", with a cookie of {n} octets")),
                        extensions_text(self.engine.retry.as_deref().unwrap_or_default())
                    ),
                }
            ));
        }
        v.push(format!(
            "  key share group             {}",
            self.group.map_or_else(
                || "none (no key exchange in this handshake)".to_owned(),
                group_text
            )
        ));
        v.push(format!(
            "  server supported_groups     {}",
            match &self.engine.server_groups {
                Some(g) => joined(g, |g| group_text(*g)),
                None if self.version == Some(ProtocolVersion::Tls13) => "not sent".to_owned(),
                None => "not applicable (a TLS 1.3 EncryptedExtensions field)".to_owned(),
            }
        ));
        v.push("  record size limit           none negotiated: this tool offers neither record_size_limit nor max_fragment_length, so the protocol maximum applies".to_owned());
        v.extend(self.ocsp_lines());
        v.extend(scts_lines(
            "SCTs (TLS extension)",
            &self.chain,
            &self.checks,
            &self.extension_scts(),
            if self.asked_sct {
                "asked for (signed_certificate_timestamp); none sent"
            } else {
                "not asked for (no signed_certificate_timestamp was sent)"
            },
        ));
        v.extend(scts_lines(
            "SCTs (in certificate)",
            &self.chain,
            &self.checks,
            &scts_of_chain(&self.chain),
            "none embedded",
        ));
        v.extend(self.request_lines());
        v.extend(chain_facts(&self.chain).lines(self.chain.len()));
        v
    }

    /// The ticket line for this detail.
    #[must_use]
    pub fn tickets_line(&self) -> String {
        tickets_line(
            self.version,
            &self.engine.tickets,
            self.engine.ticket_count,
            self.ticket_wait_ms,
        )
    }

    fn ocsp_json(&self) -> Json {
        Json::obj(vec![
            ("asked", Json::Bool(self.asked_ocsp)),
            (
                "stapled",
                Json::Arr(
                    self.staples
                        .iter()
                        .take(MAX_LISTED)
                        .map(|(entry, der)| {
                            let (hex, cut) = hex_capped(der);
                            let mut v = vec![
                                ("certificate", Json::UInt(*entry as u64)),
                                ("bytes", Json::UInt(der.len() as u64)),
                                (
                                    "sha256",
                                    Json::str(names::hex(&tlskit_pki::spki::fingerprint_sha256(
                                        der,
                                    ))),
                                ),
                            ];
                            v.extend(self.staple_members(*entry, der));
                            v.push(("der", Json::str(hex)));
                            v.push(("truncated", Json::Bool(cut)));
                            Json::obj(v)
                        })
                        .collect(),
                ),
            ),
        ])
    }

    fn staple_members(&self, entry: usize, der: &[u8]) -> Vec<(&'static str, Json)> {
        let response = ocsp::decode(der);
        let judged = response
            .is_ok()
            .then(|| self.checks.judge(&self.chain, entry, der))
            .flatten();
        let verified = |yes: bool| Json::str(if yes { "verified" } else { "not_verified" });
        let mut v = vec![
            ("decoded", Json::Bool(response.is_ok())),
            (
                "signature",
                verified(judged.is_some_and(|j| j.signature_verified)),
            ),
            (
                "binding",
                verified(judged.is_some_and(|j| j.binding_verified)),
            ),
            (
                "status",
                Json::opt_str(judged.and_then(|j| j.status).map(|s| s.word().to_owned())),
            ),
            (
                "reason",
                Json::opt_str(match &response {
                    Err(why) => Some((*why).to_owned()),
                    Ok(_) => judged.and_then(|j| j.reason).map(str::to_owned),
                }),
            ),
            (
                "issuer",
                Json::opt_str(judged.and_then(|j| j.issuer).map(|i| {
                    if i == IssuerSource::Caller {
                        "leaf_issuer_file".to_owned()
                    } else {
                        "chain".to_owned()
                    }
                })),
            ),
        ];
        let Ok(response) = response else { return v };
        let (about, ours) = entries_about(&response, self.chain.get(entry));
        v.extend([
            ("responder", Json::str(responder_text(&response.responder))),
            ("produced_at", Json::str(response.produced_at.clone())),
            ("entries_total", Json::UInt(response.total as u64)),
            ("entries_match_serial", Json::Bool(ours)),
            (
                "entries",
                Json::Arr(
                    about
                        .iter()
                        .map(|s| {
                            Json::obj(vec![
                                (
                                    "serial",
                                    Json::str(names::hex(&s.serial[..s.serial.len().min(32)])),
                                ),
                                ("status", Json::str(s.status.word())),
                                ("revoked_at", Json::opt_str(s.revoked_at.clone())),
                                ("this_update", Json::str(s.this_update.clone())),
                                ("next_update", Json::opt_str(s.next_update.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        v
    }

    fn request_json(&self) -> Json {
        let Some(r) = &self.engine.request else {
            return Json::Null;
        };
        let schemes = |l: &[u16]| {
            Json::Arr(
                l.iter()
                    .take(MAX_LISTED)
                    .map(|s| {
                        Json::obj(vec![
                            ("id", Json::UInt(u64::from(*s))),
                            ("name", Json::str(names::scheme_name(*s))),
                        ])
                    })
                    .collect(),
            )
        };
        Json::obj(vec![
            ("signature_schemes", schemes(&r.signature_algorithms)),
            (
                "signature_schemes_cert",
                r.signature_algorithms_cert
                    .as_deref()
                    .map_or(Json::Null, schemes),
            ),
            (
                "certificate_types",
                Json::Arr(
                    r.certificate_types
                        .iter()
                        .take(MAX_LISTED)
                        .map(|t| {
                            Json::obj(vec![
                                ("id", Json::UInt(u64::from(*t))),
                                ("name", Json::str(certificate_type_name(*t))),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "certificate_authorities_count",
                Json::UInt(r.certificate_authorities.len() as u64),
            ),
            (
                "certificate_authorities",
                Json::Arr(
                    r.certificate_authorities
                        .iter()
                        .take(MAX_LISTED)
                        .map(|n| {
                            let (hex, cut) = hex_capped(n);
                            Json::obj(vec![
                                (
                                    "name",
                                    Json::opt_str(facts::distinguished_name_text(n).ok()),
                                ),
                                ("der", Json::str(hex)),
                                ("truncated", Json::Bool(cut)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("extensions", extensions_json(&r.extensions)),
        ])
    }

    /// The members of the `detail` event, without the tickets.
    #[must_use]
    pub fn json_members(&self) -> Vec<(&'static str, Json)> {
        let group = |g: u16| {
            Json::obj(vec![
                ("id", Json::UInt(u64::from(g))),
                ("name", Json::str(names::group_name(g))),
            ])
        };
        let in_extension = self.extension_scts();
        let in_certificate = scts_of_chain(&self.chain);
        let (ext_list, ext_total, ext_errors) = scts_json(&self.chain, &self.checks, &in_extension);
        let (cert_list, cert_total, cert_errors) =
            scts_json(&self.chain, &self.checks, &in_certificate);
        let mut both = in_extension;
        both.extend(in_certificate);
        let all_verified = self.checks.all_verified(&self.chain, &both);
        vec![
            (
                "server_hello_extensions",
                extensions_json(&self.engine.server_hello),
            ),
            (
                "encrypted_extensions",
                if self.version == Some(ProtocolVersion::Tls13) {
                    extensions_json(&self.engine.encrypted)
                } else {
                    Json::Null
                },
            ),
            (
                "hello_retry_request",
                self.retry().map_or(Json::Null, |r| {
                    Json::obj(vec![
                        ("group", r.group.map_or(Json::Null, group)),
                        (
                            "cookie_bytes",
                            r.cookie_len.map_or(Json::Null, |n| Json::UInt(n as u64)),
                        ),
                        (
                            "extensions",
                            extensions_json(self.engine.retry.as_deref().unwrap_or_default()),
                        ),
                    ])
                }),
            ),
            ("key_share_group", self.group.map_or(Json::Null, group)),
            (
                "server_supported_groups",
                self.engine.server_groups.as_ref().map_or(Json::Null, |l| {
                    Json::Arr(l.iter().take(MAX_LISTED).map(|g| group(*g)).collect())
                }),
            ),
            (
                "record_size_limit",
                Json::obj(vec![
                    ("offered", Json::Bool(false)),
                    ("negotiated", Json::Null),
                ]),
            ),
            ("ocsp", self.ocsp_json()),
            (
                "scts",
                Json::obj(vec![
                    ("asked", Json::Bool(self.asked_sct)),
                    ("verified", Json::Bool(all_verified)),
                    ("from_extension_count", Json::UInt(ext_total)),
                    ("from_extension", ext_list),
                    ("from_certificate_count", Json::UInt(cert_total)),
                    ("from_certificate", cert_list),
                    (
                        "errors",
                        Json::Arr(match (ext_errors, cert_errors) {
                            (Json::Arr(mut a), Json::Arr(b)) => {
                                a.extend(b);
                                a
                            }
                            _ => Vec::new(),
                        }),
                    ),
                ]),
            ),
            ("certificate_request", self.request_json()),
            ("chain_order", chain_facts(&self.chain).json()),
        ]
    }

    /// The `detail` event.
    #[must_use]
    pub fn json(&self) -> Json {
        let mut v = vec![("event", Json::str("detail"))];
        v.extend(self.json_members());
        Json::obj(v)
    }

    /// The facts of the session tickets as JSON, without the tickets.
    #[must_use]
    pub fn tickets_json(&self) -> Json {
        tickets_json(
            &self.engine.tickets,
            self.engine.ticket_count,
            self.ticket_wait_ms,
        )
    }

    /// The `tickets` event of `connect`.
    #[must_use]
    pub fn tickets_event(&self) -> Json {
        Json::obj(vec![
            ("event", Json::str("tickets")),
            ("tickets", self.tickets_json()),
        ])
    }
}

// ---- --show ----------------------------------------------------------------------------------------------------

/// A `--show` field this module answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fact {
    /// The extensions the server sent, by name.
    ServerExtensions,
    /// The stapled OCSP response for the leaf, hex.
    OcspStaple,
    /// The SCTs, one item each.
    Scts,
    /// How many SCTs.
    SctCount,
    /// Whether the server asked for a client certificate.
    ClientCertRequested,
    /// The signature schemes of that request.
    ClientCertSigalgs,
    /// The TLS 1.2 certificate types of that request.
    ClientCertTypes,
    /// The server's `supported_groups`.
    ServerGroups,
    /// How many tickets.
    Tickets,
    /// The lifetime of the first ticket.
    TicketLifetime,
    /// The early data limit of the first ticket that has one.
    EarlyDataLimit,
    /// Whether a `HelloRetryRequest` happened.
    HelloRetry,
    /// The negotiated record size limit.
    RecordSizeLimit,
    /// The order of the chain, by name.
    ChainOrder,
    /// Whether a self-issued certificate was sent.
    RootSent,
}

impl Fact {
    /// Whether the fact is about a connection (the others can be read from a file of certificates).
    #[must_use]
    pub const fn needs_connection(self) -> bool {
        !matches!(
            self,
            Self::Scts | Self::SctCount | Self::ChainOrder | Self::RootSent
        )
    }

    /// Whether the fact is about session tickets, which a TLS 1.3 server sends after the handshake.
    #[must_use]
    pub const fn about_tickets(self) -> bool {
        matches!(
            self,
            Self::Tickets | Self::TicketLifetime | Self::EarlyDataLimit
        )
    }
}

/// The value of one fact. `detail` is `None` for a file of certificates.
///
/// # Errors
///
/// A connection fact without a connection.
pub fn show_value(
    fact: Fact,
    chain: &[Vec<u8>],
    detail: Option<&Detail>,
) -> Result<String, String> {
    let need = || detail.ok_or_else(|| "this field needs a connection".to_owned());
    let bare = |s: String| s.replace(' ', "");
    Ok(match fact {
        Fact::ChainOrder => chain_facts(chain).order.word().to_owned(),
        Fact::RootSent => chain_facts(chain).root_word().to_owned(),
        Fact::Scts | Fact::SctCount => {
            let mut lists = detail.map(Detail::extension_scts).unwrap_or_default();
            lists.extend(scts_of_chain(chain));
            if fact == Fact::SctCount {
                sct_total(&lists).to_string()
            } else {
                scts_show(&lists).join(",")
            }
        }
        Fact::ServerExtensions => {
            let d = need()?;
            let mut all: Vec<String> = Vec::new();
            for list in [
                d.engine.retry.as_deref().unwrap_or_default(),
                d.engine.server_hello.as_slice(),
                d.engine.encrypted.as_slice(),
            ] {
                for (t, _) in list.iter().take(MAX_LISTED) {
                    let n = names::extension(*t);
                    if !all.contains(&n) {
                        all.push(n);
                    }
                }
            }
            all.join(",")
        }
        Fact::OcspStaple => need()?
            .staples
            .iter()
            .find(|(entry, _)| *entry == 0)
            .map_or_else(String::new, |(_, der)| names::hex(der)),
        Fact::ClientCertRequested => if need()?.engine.request.is_some() {
            "yes"
        } else {
            "no"
        }
        .to_owned(),
        Fact::ClientCertSigalgs => need()?
            .engine
            .request
            .as_ref()
            .map_or_else(String::new, |r| {
                bare(joined(&r.signature_algorithms, |s| names::scheme_name(*s)).replace(", ", ","))
            }),
        Fact::ClientCertTypes => need()?
            .engine
            .request
            .as_ref()
            .map_or_else(String::new, |r| {
                bare(joined(&r.certificate_types, |t| certificate_type(*t)).replace(", ", ","))
            }),
        Fact::ServerGroups => need()?
            .engine
            .server_groups
            .as_ref()
            .map_or_else(String::new, |g| {
                bare(joined(g, |g| names::group_name(*g)).replace(", ", ","))
            }),
        Fact::Tickets => need()?.engine.ticket_count.to_string(),
        Fact::TicketLifetime => need()?
            .engine
            .tickets
            .first()
            .map_or_else(String::new, |t| t.lifetime_secs.to_string()),
        Fact::EarlyDataLimit => need()?
            .engine
            .tickets
            .iter()
            .find_map(|t| t.max_early_data_size)
            .map_or_else(String::new, |n| n.to_string()),
        Fact::HelloRetry => if need()?.engine.retry.is_some() {
            "yes"
        } else {
            "no"
        }
        .to_owned(),
        Fact::RecordSizeLimit => {
            need()?;
            String::new()
        }
    })
}
