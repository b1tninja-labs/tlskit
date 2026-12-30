//! `--show FIELD[,FIELD]`, `--cert-index N` and `--save-chain PATH`: one fact about a server or a certificate, on
//! stdout, with no label, for a script. One line per field, in the order asked. A field that has no value on this
//! connection (no ALPN protocol was chosen) is an empty line, so line N is always field N; a field that cannot be
//! computed (the certificate does not parse) fails the run instead of printing something a script would take for a
//! value.
//!
//! Every value that came from the peer goes through [`names::safe_text`] or [`names::printable`]: a certificate's
//! subject cannot put a line break or an escape sequence into the output.

use std::io::Write;
use std::net::SocketAddr;

use tlskit::tls::ProtocolVersion;
use tlskit_pki::{pem, summary};

use crate::args::{Args, Flag};
use crate::certs;
use crate::common::csv;
use crate::detail::{self, Detail, Fact};
use crate::names;

/// One thing `--show` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// SHA-256 of the certificate, 64 hex digits.
    Fingerprint,
    /// SHA-256 of the certificate's `subjectPublicKeyInfo`, 64 hex digits.
    SpkiFingerprint,
    /// The `--pin` text of the certificate: `sha256:<hex>`.
    Pin,
    /// The `--pin` text of its public key: `spki-sha256:<hex>`.
    SpkiPin,
    /// The subject name.
    Subject,
    /// The issuer name.
    Issuer,
    /// The serial number, hex.
    Serial,
    /// The start of the validity period.
    NotBefore,
    /// The end of the validity period.
    NotAfter,
    /// Whole days until the end of the validity period (negative once it has passed).
    Expiry,
    /// The DNS names and IP addresses of the subject alternative name, comma separated.
    Sans,
    /// The public key, in words (`EC P-256`).
    Key,
    /// The negotiated protocol version.
    Version,
    /// The negotiated cipher suite.
    Suite,
    /// The key exchange group.
    Group,
    /// The scheme of the server's handshake signature.
    Sigalg,
    /// The ALPN protocol the server chose.
    Alpn,
    /// How many certificates the server presented (or the file holds).
    ChainLength,
    /// The address the connection went to, `IP:PORT`.
    Address,
    /// A value of the handshake detail ([`crate::detail`]).
    Detail(Fact),
}

/// Every field: its name, the field, whether it needs a connection, and what it is.
pub const FIELDS: &[(&str, Field, bool, &str)] = &[
    (
        "fingerprint",
        Field::Fingerprint,
        false,
        "SHA-256 of the certificate (hex)",
    ),
    (
        "spki-fingerprint",
        Field::SpkiFingerprint,
        false,
        "SHA-256 of its public key info (hex)",
    ),
    (
        "pin",
        Field::Pin,
        false,
        "the --pin text of the certificate",
    ),
    (
        "spki-pin",
        Field::SpkiPin,
        false,
        "the --pin text of its public key",
    ),
    ("subject", Field::Subject, false, "subject name"),
    ("issuer", Field::Issuer, false, "issuer name"),
    ("serial", Field::Serial, false, "serial number (hex)"),
    (
        "not-before",
        Field::NotBefore,
        false,
        "start of the validity period",
    ),
    (
        "not-after",
        Field::NotAfter,
        false,
        "end of the validity period",
    ),
    (
        "expiry",
        Field::Expiry,
        false,
        "whole days left until not-after (negative once expired)",
    ),
    (
        "sans",
        Field::Sans,
        false,
        "subject alternative names, comma separated",
    ),
    ("key", Field::Key, false, "public key, in words"),
    (
        "version",
        Field::Version,
        true,
        "negotiated protocol version",
    ),
    ("suite", Field::Suite, true, "negotiated cipher suite"),
    ("group", Field::Group, true, "key exchange group"),
    (
        "sigalg",
        Field::Sigalg,
        true,
        "scheme of the server's handshake signature",
    ),
    (
        "alpn",
        Field::Alpn,
        true,
        "ALPN protocol the server chose (empty when none)",
    ),
    (
        "chain-length",
        Field::ChainLength,
        false,
        "number of certificates presented",
    ),
    (
        "address",
        Field::Address,
        true,
        "address the connection went to",
    ),
    (
        "server-extensions",
        Field::Detail(Fact::ServerExtensions),
        true,
        "extensions the server sent (HelloRetryRequest, ServerHello, EncryptedExtensions), comma separated",
    ),
    (
        "ocsp-staple",
        Field::Detail(Fact::OcspStaple),
        true,
        "the stapled OCSP response for the leaf as hex (empty when none); NOT decoded or verified",
    ),
    (
        "scts",
        Field::Detail(Fact::Scts),
        false,
        "signed certificate timestamps as source:certificate:log-id:time:algorithm, comma separated; NOT verified",
    ),
    (
        "sct-count",
        Field::Detail(Fact::SctCount),
        false,
        "number of signed certificate timestamps",
    ),
    (
        "client-cert-requested",
        Field::Detail(Fact::ClientCertRequested),
        true,
        "yes or no: whether the server asked for a client certificate",
    ),
    (
        "client-cert-sigalgs",
        Field::Detail(Fact::ClientCertSigalgs),
        true,
        "signature schemes of that request, comma separated",
    ),
    (
        "client-cert-types",
        Field::Detail(Fact::ClientCertTypes),
        true,
        "TLS 1.2 certificate types of that request, comma separated",
    ),
    (
        "server-groups",
        Field::Detail(Fact::ServerGroups),
        true,
        "the server's supported_groups, comma separated (empty when not sent)",
    ),
    (
        "tickets",
        Field::Detail(Fact::Tickets),
        true,
        "number of session tickets received",
    ),
    (
        "ticket-lifetime",
        Field::Detail(Fact::TicketLifetime),
        true,
        "lifetime of the first session ticket in seconds (empty when none)",
    ),
    (
        "early-data-limit",
        Field::Detail(Fact::EarlyDataLimit),
        true,
        "early data limit of the first ticket that allows 0-RTT, in octets (empty when none)",
    ),
    (
        "hello-retry",
        Field::Detail(Fact::HelloRetry),
        true,
        "yes or no: whether the server sent a HelloRetryRequest",
    ),
    (
        "record-size-limit",
        Field::Detail(Fact::RecordSizeLimit),
        true,
        "negotiated record size limit (always empty: the tool does not offer the extension)",
    ),
    (
        "chain-order",
        Field::Detail(Fact::ChainOrder),
        false,
        "ok, out-of-order, unlinked or unknown: the chain's issuing order by name (no signature checked)",
    ),
    (
        "root-sent",
        Field::Detail(Fact::RootSent),
        false,
        "yes, no or unknown: whether a self-issued certificate is in the chain",
    ),
];

/// The names of [`FIELDS`], comma separated, for messages and help.
#[must_use]
pub fn field_names() -> String {
    FIELDS
        .iter()
        .map(|(n, ..)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The flags of `--show`, for a command that has certificates to show.
#[must_use]
pub fn show_flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "show",
            value: Some("FIELD[,FIELD]"),
            help: "print only these values on stdout, one per line in the order asked, no label: fingerprint, spki-fingerprint, pin, spki-pin, subject, issuer, serial, not-before, not-after, expiry (days left), sans, key, version, suite, group, sigalg, alpn, chain-length, address, server-extensions, ocsp-staple (hex), scts, sct-count, client-cert-requested, client-cert-sigalgs, client-cert-types, server-groups, tickets, ticket-lifetime, early-data-limit, hello-retry, record-size-limit, chain-order, root-sent",
        },
        Flag {
            name: "cert-index",
            value: Some("N"),
            help: "which certificate of the chain --show is about (default 0, the leaf)",
        },
        Flag {
            name: "save-chain",
            value: Some("PATH"),
            help: "write the presented chain to PATH as PEM, leaf first (`-` is stdout, where the command writes nothing else there)",
        },
    ]
}

/// Parses the value of `--show`.
///
/// # Errors
///
/// An empty item, a field named twice, or an unknown field (the message lists the valid ones).
pub fn parse_fields(text: &str) -> Result<Vec<Field>, String> {
    let mut out = Vec::new();
    for name in csv(text)? {
        let Some((_, field, ..)) = FIELDS.iter().find(|(n, ..)| *n == name) else {
            return Err(format!(
                "--show: `{name}` is not a field (the fields are: {})",
                field_names()
            ));
        };
        if out.contains(field) {
            return Err(format!("--show: `{name}` is named twice"));
        }
        out.push(*field);
    }
    Ok(out)
}

fn needs_connection(field: Field) -> bool {
    FIELDS.iter().any(|(_, f, conn, _)| *f == field && *conn)
}

fn name_of(field: Field) -> &'static str {
    FIELDS
        .iter()
        .find(|(_, f, ..)| *f == field)
        .map_or("?", |(n, ..)| n)
}

/// What a command was asked to show and to save.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShowOpts {
    /// `--show`: the fields, or `None` when the flag was not given.
    pub fields: Option<Vec<Field>>,
    /// `--cert-index`.
    pub index: usize,
    /// `--save-chain`.
    pub save: Option<String>,
}

/// What stdout already carries in this run, which decides whether `--save-chain -` may use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdout {
    /// Nothing else: `--save-chain -` is allowed (unless `--show` or `--json` was given).
    Free,
    /// The peer's application data (`connect`): `--save-chain -` is refused.
    PeerData,
}

impl ShowOpts {
    /// Reads the flags of [`show_flags`]. `connection` says whether the run has one (a file has none).
    ///
    /// # Errors
    ///
    /// A bad field list, `--show` with `--json`, a connection field without a connection, `--cert-index` without
    /// `--show`, or `--save-chain -` where stdout carries something else.
    pub fn from_args(args: &Args, connection: bool, stdout: Stdout) -> Result<Self, String> {
        let fields = args.value("show").map(parse_fields).transpose()?;
        if fields.is_some() && args.flag("json") {
            return Err(
                "--show and --json exclude each other (--show prints bare values, --json objects)"
                    .to_owned(),
            );
        }
        if let Some(f) = fields
            .iter()
            .flatten()
            .find(|f| !connection && needs_connection(**f))
        {
            return Err(format!(
                "--show {}: a file has no connection; give HOST:PORT to look at a server",
                name_of(*f)
            ));
        }
        let index = match args.number("cert-index").map_err(|e| e.0)? {
            None => 0,
            Some(_) if fields.is_none() => {
                return Err(
                    "--cert-index selects the certificate of --show: give --show too".to_owned(),
                );
            }
            Some(n) => usize::try_from(n).map_err(|_| "--cert-index is too large".to_owned())?,
        };
        let save = args.value("save-chain").map(str::to_owned);
        if save.as_deref() == Some("-") {
            let busy = match stdout {
                Stdout::PeerData => Some(
                    "stdout carries the peer's data here: give a path, or use `tlskit cert HOST:PORT --save-chain -`",
                ),
                Stdout::Free if fields.is_some() => {
                    Some("stdout carries the --show values: give a path")
                }
                Stdout::Free if args.flag("json") => {
                    Some("stdout carries the JSON lines: give a path")
                }
                Stdout::Free => None,
            };
            if let Some(why) = busy {
                return Err(format!("--save-chain -: {why}"));
            }
        }
        Ok(Self {
            fields,
            index,
            save,
        })
    }

    /// Whether the run should wait for the session tickets a TLS 1.3 server sends after the handshake: `--show` names
    /// a ticket field.
    #[must_use]
    pub fn wants_ticket_field(&self) -> bool {
        self.fields.iter().flatten().any(|f| match f {
            Field::Detail(fact) => fact.about_tickets(),
            _ => false,
        })
    }

    /// Whether `--save-chain -` was asked for: stdout then carries the PEM text and nothing else.
    #[must_use]
    pub fn chain_on_stdout(&self) -> bool {
        self.save.as_deref() == Some("-")
    }
}

/// The facts of a connection that `--show` can print.
#[derive(Clone, Debug)]
pub struct Connection {
    /// The negotiated version.
    pub version: Option<ProtocolVersion>,
    /// The negotiated suite.
    pub suite: Option<u16>,
    /// The key exchange group.
    pub group: Option<u16>,
    /// The scheme of the server's handshake signature.
    pub scheme: Option<u16>,
    /// The ALPN protocol the server chose.
    pub alpn: Option<Vec<u8>>,
    /// Where the connection went.
    pub peer: SocketAddr,
    /// The handshake detail, for the fields of [`crate::detail`].
    pub detail: Option<Detail>,
}

/// Whole days from `now` to `not_after` (Unix seconds), rounded down: 0 on the last day, negative once it has passed.
#[must_use]
pub const fn days_left(not_after_unix: i64, now_unix: i64) -> i64 {
    not_after_unix.saturating_sub(now_unix).div_euclid(86_400)
}

/// A subject alternative name entry as text.
#[must_use]
pub fn san_text(e: &summary::SanEntry) -> String {
    match e {
        summary::SanEntry::Dns(d) => names::safe_text(d),
        summary::SanEntry::Ip(i) => i.to_string(),
        _ => "(other name)".to_owned(),
    }
}

/// The values of `fields` for certificate `index` of `chain`, one string per field, in order.
///
/// # Errors
///
/// `index` is past the end of the chain, a certificate field of a certificate that does not parse, or a connection
/// field without a connection.
pub fn values(
    fields: &[Field],
    chain: &[Vec<u8>],
    index: usize,
    conn: Option<&Connection>,
    now_unix: i64,
) -> Result<Vec<String>, String> {
    let der = chain.get(index).ok_or_else(|| {
        format!(
            "--cert-index {index}: the chain has {} certificate(s), numbered from 0",
            chain.len()
        )
    })?;
    let d = certs::describe(der);
    let summary = || {
        d.summary.as_ref().ok_or_else(|| {
            format!(
                "certificate [{index}] could not be parsed: {}",
                d.error.as_deref().unwrap_or("unknown")
            )
        })
    };
    let spki = || {
        d.spki_sha256
            .ok_or_else(|| format!("certificate [{index}]: the public key info could not be found"))
    };
    let connection =
        |f: Field| conn.ok_or_else(|| format!("--show {}: there is no connection", name_of(f)));
    fields
        .iter()
        .map(|f| {
            Ok(match f {
                Field::Fingerprint => names::hex(&d.sha256),
                Field::SpkiFingerprint => names::hex(&spki()?),
                Field::Pin => d.pin(),
                Field::SpkiPin => format!("spki-sha256:{}", names::hex(&spki()?)),
                Field::Subject => names::safe_text(&summary()?.subject),
                Field::Issuer => names::safe_text(&summary()?.issuer),
                Field::Serial => names::safe_text(&summary()?.serial_hex),
                Field::NotBefore => names::safe_text(&summary()?.not_before),
                Field::NotAfter => names::safe_text(&summary()?.not_after),
                Field::Expiry => days_left(summary()?.not_after_unix, now_unix).to_string(),
                Field::Sans => summary()?
                    .san
                    .iter()
                    .map(san_text)
                    .collect::<Vec<_>>()
                    .join(","),
                Field::Key => names::safe_text(&summary()?.public_key),
                Field::ChainLength => chain.len().to_string(),
                Field::Version => connection(*f)?
                    .version
                    .map_or("", names::version_name)
                    .to_owned(),
                Field::Suite => connection(*f)?
                    .suite
                    .map_or_else(String::new, names::suite_name),
                Field::Group => connection(*f)?
                    .group
                    .map_or_else(String::new, names::group_name),
                Field::Sigalg => connection(*f)?
                    .scheme
                    .map_or_else(String::new, names::scheme_name),
                Field::Alpn => connection(*f)?
                    .alpn
                    .as_deref()
                    .map_or_else(String::new, names::printable),
                Field::Address => connection(*f)?.peer.to_string(),
                Field::Detail(fact) => detail::show_value(
                    *fact,
                    chain,
                    if fact.needs_connection() {
                        connection(*f)?.detail.as_ref()
                    } else {
                        conn.and_then(|c| c.detail.as_ref())
                    },
                )?,
            })
        })
        .collect()
}

/// The chain as PEM text: one `CERTIFICATE` block per certificate, leaf first (RFC 7468 section 5.1).
///
/// # Errors
///
/// An empty chain, or a certificate the encoder refuses.
pub fn chain_pem(chain: &[Vec<u8>]) -> Result<String, String> {
    if chain.is_empty() {
        return Err("there is no certificate to save".to_owned());
    }
    let mut text = String::new();
    for der in chain {
        text.push_str(&pem::encode("CERTIFICATE", der).map_err(|e| e.to_string())?);
    }
    Ok(text)
}

/// Does what [`ShowOpts`] asks with a chain: writes the PEM file (or stdout) and prints the `--show` values.
///
/// # Errors
///
/// As [`values`] and [`chain_pem`], or the file cannot be written. Nothing is printed when a value cannot be computed.
pub fn emit(
    opts: &ShowOpts,
    chain: &[Vec<u8>],
    conn: Option<&Connection>,
    now_unix: i64,
) -> Result<(), String> {
    // Compute everything before writing anything: a run that fails prints no partial answer.
    let lines = opts
        .fields
        .as_ref()
        .map(|f| values(f, chain, opts.index, conn, now_unix))
        .transpose()?;
    if let Some(path) = &opts.save {
        let text = chain_pem(chain)?;
        if path == "-" {
            let mut o = std::io::stdout().lock();
            let _ = o.write_all(text.as_bytes());
            let _ = o.flush();
        } else {
            std::fs::write(path, text).map_err(|e| format!("--save-chain {path}: {e}"))?;
        }
    }
    if let Some(lines) = lines {
        let mut o = std::io::stdout().lock();
        for l in lines {
            let _ = writeln!(o, "{l}");
        }
        let _ = o.flush();
    }
    Ok(())
}
