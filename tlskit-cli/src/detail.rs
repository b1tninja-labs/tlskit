//! What a handshake showed beyond the negotiated parameters: the server's extensions as received, a stapled OCSP
//! response, Signed Certificate Timestamps, a request for a client certificate, the server's `supported_groups`, a
//! `HelloRetryRequest`, session ticket facts, and whether the chain is in issuing order. `connect` and
//! `cert HOST:PORT` print it; `--show` reads single values out of it.
//!
//! **Nothing here is a trust decision, and the report says so line by line.** In particular:
//!
//! * A stapled OCSP response is shown as octets. No first-party OCSP decoder exists yet (x509kit reads certificates
//!   and CRLs), so the tool neither decodes the response nor verifies its signature or its binding to the leaf, and
//!   says exactly that.
//! * SCTs are decoded ([`crate::sct`]) and never verified: the tool has no list of logs.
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
use tlskit_pki::facts;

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

fn sct_entry_line(e: &Entry) -> String {
    match e {
        Entry::V1(s) => format!(
            "      v1  log {}  {}  {}",
            names::hex(&s.log_id),
            timestamp_text(s.timestamp_ms),
            s.algorithm_text()
        ),
        Entry::UnknownVersion(v, n) => {
            format!("      version {v} (not known to this tool), {n} octets, not decoded")
        }
        Entry::Malformed(n, why) => format!("      malformed v1 entry, {n} octets: {why}"),
    }
}

fn scts_lines(label: &str, lists: &[Scts], none: &str) -> Vec<String> {
    if lists.is_empty() {
        return vec![format!("  {label:<27} {none}")];
    }
    let mut v = Vec::new();
    for s in lists {
        match &s.list {
            Ok(l) => {
                v.push(format!(
                    "  {label:<27} {} for certificate [{}], {NOT_VERIFIED}",
                    l.total, s.certificate
                ));
                v.extend(l.entries.iter().map(sct_entry_line));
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

fn sct_entry_json(source: SctSource, certificate: usize, e: &Entry) -> Json {
    let mut v = vec![
        ("source", Json::str(source.word())),
        ("certificate", Json::UInt(certificate as u64)),
        ("verified", Json::Bool(false)),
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

fn scts_json(lists: &[Scts]) -> (Json, u64, Json) {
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
                        .map(|e| sct_entry_json(s.source, s.certificate, e)),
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
pub fn chain_lines(chain: &[Vec<u8>]) -> Vec<String> {
    let mut v = chain_facts(chain).lines(chain.len());
    v.extend(scts_lines(
        "SCTs (in certificate)",
        &scts_of_chain(chain),
        "none embedded",
    ));
    v
}

/// The members a certificate file's JSON object gets: `chain_order` and `embedded_scts`.
#[must_use]
pub fn chain_json_members(chain: &[Vec<u8>]) -> Vec<(&'static str, Json)> {
    let (list, total, errors) = scts_json(&scts_of_chain(chain));
    vec![
        ("chain_order", chain_facts(chain).json()),
        (
            "embedded_scts",
            Json::obj(vec![
                ("verified", Json::Bool(false)),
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
            v.push("      NOT decoded: no first-party OCSP decoder exists yet, so the responder, the times and the certificate status are not shown".to_owned());
            v.push("      signature NOT verified; binding to the certificate NOT verified; this response says nothing this tool has checked".to_owned());
            let shown = &der[..der.len().min(32)];
            v.push(format!(
                "      der {}{} (--show ocsp-staple prints all of it)",
                names::hex(shown),
                if shown.len() < der.len() { "..." } else { "" }
            ));
        }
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
            &self.extension_scts(),
            if self.asked_sct {
                "asked for (signed_certificate_timestamp); none sent"
            } else {
                "not asked for (no signed_certificate_timestamp was sent)"
            },
        ));
        v.extend(scts_lines(
            "SCTs (in certificate)",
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
                            Json::obj(vec![
                                ("certificate", Json::UInt(*entry as u64)),
                                ("bytes", Json::UInt(der.len() as u64)),
                                (
                                    "sha256",
                                    Json::str(names::hex(&tlskit_pki::spki::fingerprint_sha256(
                                        der,
                                    ))),
                                ),
                                ("decoded", Json::Bool(false)),
                                ("signature", Json::str("not_verified")),
                                ("binding", Json::str("not_verified")),
                                ("der", Json::str(hex)),
                                ("truncated", Json::Bool(cut)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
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
        let (ext_list, ext_total, ext_errors) = scts_json(&self.extension_scts());
        let (cert_list, cert_total, cert_errors) = scts_json(&scts_of_chain(&self.chain));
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
                    ("verified", Json::Bool(false)),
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
