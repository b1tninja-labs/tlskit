//! `tlskit cert FILE` and `tlskit cert HOST:PORT`: the certificates of a file, or the chain a server presents.
//!
//! The argument decides which, by its form alone (the file system is not asked): `-` is standard input; something that
//! reads as `HOST:PORT`, with a host made of the characters of a name or an IP literal and a port from 1 to 65535, is a
//! server; everything else is a file. `--file` says that an argument of the first form is a file after all.
//!
//! Looking at a server is an observation ([`crate::observe`]): one handshake, no application data, no trust decision.
//! The command exits 0 when it could look, whatever it saw.

use std::io::Write;
use std::time::Duration;

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::{
    ClientSettings, Failure, chain_json, client_flags, now_unix_ms, result_json, timeout_secs,
};
use crate::detail;
use crate::inspect::read_input;
use crate::json::Json;
use crate::names::{self, hex};
use crate::observe::{Observation, observe_with, widened};
use crate::out::{Out, exit};
use crate::reach::{Reach, Target, address_json, reach_flags};
use crate::show::{self, ShowOpts, Stdout};
use crate::trust::Signature;

/// The `--help` of `cert`.
#[must_use]
pub fn spec() -> Spec {
    let mut flags = vec![Flag {
        name: "file",
        value: None,
        help: "the argument is a file even though it reads as HOST:PORT",
    }];
    flags.extend(show::show_flags());
    flags.extend(reach_flags());
    flags.extend(crate::pretls::flags());
    flags.extend(client_flags());
    flags.extend(detail::check_flags());
    flags.extend(crate::observe::looking_flags());
    flags.push(Flag {
        name: "save",
        value: Some("PATH"),
        help: "write the observation (what the server presented: the connection and the chain, as the `observation` object of --json) to PATH, only when the server was observed; `tlskit diff --against PATH` reads it. No shell redirect is needed, and none is advised: some shells rewrite the text",
    });
    flags.push(Flag {
        name: "ticket-wait",
        value: Some("MS"),
        help: "after a TLS 1.3 handshake, wait up to MS milliseconds for the session tickets the server sends (default 250; 0 does not wait)",
    });
    Spec {
        name: "cert",
        summary: "Show certificates: every certificate of a PEM or DER FILE (`-` is stdin), or the chain the server at HOST:PORT presents.\nSubject, issuer, validity, key, serial, names, SHA-256 fingerprints of the certificate and of its public key, and the --pin texts; for a server also the version, suite, group and signature scheme of the handshake.\nFor a server also the handshake detail: its extensions by name and code point, the stapled OCSP response (decoded; a status only when its signature and binding verify and it is current), signed certificate timestamps (verified only under the log keys of --sct-log-keys), a request for a client certificate, its supported_groups, a HelloRetryRequest, session ticket facts, and whether the chain is in issuing order by name. The server is asked for the staple and the timestamps unless --no-ocsp or --no-sct says otherwise.\nNOTHING IS TRUSTED OR VALIDATED: a server is only observed (one handshake, no application data, the handshake signature checked against the leaf key). `connect` is the command that decides trust.\nThe flags from --address on apply to HOST:PORT only.",
        positionals: &["FILE|HOST:PORT|-"],
        flags,
    }
}

/// Whether `arg` reads as a server: `HOST:PORT` with a plausible host. A path with a separator, a drive letter
/// (`C:\x.pem`: the part after the colon is no port) and a name without a port are files.
#[must_use]
pub fn reads_as_target(arg: &str) -> bool {
    Target::parse(arg).is_ok_and(|t| {
        t.host.contains(':')
            || t.host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    })
}

/// The flags that only make sense with a connection.
fn connection_flag_given(args: &Args) -> Option<&'static str> {
    client_flags()
        .into_iter()
        .chain(reach_flags())
        .chain(crate::pretls::flags())
        .map(|f| f.name)
        .chain(["no-ocsp", "no-sct", "ticket-wait", "save"])
        .filter(|n| !matches!(*n, "json" | "quiet"))
        .find(|n| args.flag(n) || args.value(n).is_some())
}

/// The certificates as the report shows them: one block per certificate with the pin texts. DISPLAY ONLY.
fn chain_lines(chain: &[Vec<u8>]) -> Vec<String> {
    let mut v = Vec::new();
    for (i, der) in chain.iter().enumerate() {
        let d = certs::describe(der);
        v.push(format!("[{i}]"));
        for l in d.lines() {
            v.push(format!("    {l}"));
        }
        v.push(format!("    pin:      {}", d.pin()));
        if let Some(k) = d.spki_sha256 {
            v.push(format!("    pin:      spki-sha256:{}", hex(&k)));
        }
    }
    v
}

/// Where the report of this run goes: stdout, or stderr when stdout carries the PEM text of `--save-chain -`.
struct Report {
    to_stderr: bool,
}

impl Report {
    fn line(&self, text: &str) {
        if self.to_stderr {
            let _ = writeln!(std::io::stderr(), "{text}");
        } else {
            let _ = writeln!(std::io::stdout(), "{text}");
        }
    }
}

fn now_unix() -> i64 {
    i64::try_from(now_unix_ms() / 1000).unwrap_or(i64::MAX)
}

/// Runs `cert`.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let arg = &args.positionals[0];
    if arg != "-" && !args.flag("file") && reads_as_target(arg) {
        return run_target(args, arg);
    }
    run_file(args, arg)
}

/// `cert FILE`. With `--json` the last line is the result line of every command, whatever happened.
fn run_file(args: &Args, path: &str) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let mut extra: Vec<(&'static str, Json)> = Vec::new();
    let failure = file_inner(args, path, &out, &mut extra).err();
    if let Some(f) = &failure {
        // Always on stderr, as before this command had a result line; with --json it is in the result as well.
        if f.code == exit::USAGE {
            out.always(&format!("tlskit cert: {}", f.message));
        } else {
            out.always(&format!("tlskit: {}", f.message));
        }
    }
    out.event(&result_json(failure.as_ref(), extra));
    failure.map_or(exit::OK, |f| f.code)
}

fn file_inner(
    args: &Args,
    path: &str,
    out: &Out,
    extra: &mut Vec<(&'static str, Json)>,
) -> Result<(), Failure> {
    if let Some(n) = connection_flag_given(args) {
        return Err(Failure::usage(format!(
            "--{n} applies to a server: `{path}` is read as a file (a server is HOST:PORT)"
        )));
    }
    let opts = ShowOpts::from_args(args, false, Stdout::Free).map_err(Failure::usage)?;
    let checks = detail::Checks::from_args(args).map_err(Failure::usage)?;
    extra.push(("trust", Json::str("none")));
    let raw = read_input(path).map_err(|e| {
        let hint = if path != "-" && !path.contains(['/', '\\', ':']) && !args.flag("file") {
            format!(
                " (`{path}` was read as a file name; to look at a server give HOST:PORT, as in `tlskit cert {path}:443`)"
            )
        } else {
            String::new()
        };
        Failure::io(format!("{e}{hint}"))
    })?;
    let chain = certs::certificates_from_bytes(&raw).map_err(|e| Failure {
        code: exit::FAILURE,
        kind: "not_a_certificate",
        message: e,
        alert: None,
    })?;
    show::emit(&opts, &chain, None, now_unix()).map_err(|m| Failure {
        code: exit::FAILURE,
        kind: "output_failed",
        message: m,
        alert: None,
    })?;
    extra.push(("certificates", Json::UInt(chain.len() as u64)));
    if opts.fields.is_some() {
        return Ok(());
    }
    if out.json {
        let mut members = vec![
            ("event", Json::str("cert")),
            ("certificates", chain_json(&chain)),
        ];
        members.extend(detail::chain_json_members(&chain, &checks));
        out.event(&Json::obj(members));
        return Ok(());
    }
    if out.quiet {
        return Ok(());
    }
    let report = Report {
        to_stderr: opts.chain_on_stdout(),
    };
    report.line("(display only: nothing here is validated)");
    for l in chain_lines(&chain) {
        report.line(&l);
    }
    report.line("chain facts (by name only: nothing here is validated)");
    for l in detail::chain_lines(&chain, &checks) {
        report.line(&l);
    }
    Ok(())
}

/// How long `cert HOST:PORT` waits for TLS 1.3 session tickets unless `--ticket-wait` says otherwise.
pub const DEFAULT_TICKET_WAIT_MS: u64 = 250;
/// The most `--ticket-wait` accepts.
pub const MAX_TICKET_WAIT_MS: u64 = 60_000;

/// The line every observation carries, in words nobody can read as "verified".
pub const NOT_TRUSTED: &str = "NOT TRUSTED: this is an observation. The chain was not validated, no name was checked and nothing was pinned; `tlskit connect --pin` decides trust.";

fn run_target(args: &Args, target: &str) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let mut extra: Vec<(&'static str, Json)> = Vec::new();
    let failure = target_inner(args, target, &out, &mut extra).err();
    if let Some(f) = &failure {
        out.error(&f.message);
    }
    out.event(&result_json(failure.as_ref(), extra));
    failure.map_or(exit::OK, |f| f.code)
}

fn target_inner(
    args: &Args,
    target: &str,
    out: &Out,
    extra: &mut Vec<(&'static str, Json)>,
) -> Result<(), Failure> {
    let reach = Reach::from_args(args, target).map_err(Failure::usage)?;
    // Looking at a server asks for what there is to see (`observe::looking`).
    let settings = crate::observe::looking(
        args,
        widened(ClientSettings::from_args(args, &reach.target.host).map_err(Failure::usage)?),
    )
    .map_err(Failure::usage)?;
    settings.config().map_err(Failure::usage)?;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(Failure::usage)?);
    let ticket_wait = args
        .number("ticket-wait")
        .map_err(|e| Failure::usage(e.0))?
        .unwrap_or(DEFAULT_TICKET_WAIT_MS);
    if ticket_wait > MAX_TICKET_WAIT_MS {
        return Err(Failure::usage(format!(
            "--ticket-wait is at most {MAX_TICKET_WAIT_MS} milliseconds"
        )));
    }
    let opts = ShowOpts::from_args(args, true, Stdout::Free).map_err(Failure::usage)?;
    let checks = detail::Checks::from_args(args).map_err(Failure::usage)?;
    let save = args.value("save");
    if save == Some("-") {
        return Err(Failure::usage(
            "--save takes a file path: the observation goes to stdout with --json",
        ));
    }
    let report = Report {
        to_stderr: opts.chain_on_stdout(),
    };
    let plain = !out.json && !out.quiet && opts.fields.is_none();
    extra.push(("trust", Json::str("none")));

    // Tickets are waited for when something will show them: the report, the JSON, or a ticket field of --show.
    let tickets_shown = if opts.fields.is_some() {
        opts.wants_ticket_field()
    } else {
        plain || out.json
    };
    crate::pretls::warn(out, &reach);
    let mut seen = match observe_with(
        &reach,
        &settings,
        timeout,
        tickets_shown.then_some(Duration::from_millis(ticket_wait)),
    ) {
        Ok(o) => o,
        Err(e) => {
            for n in reach.notes.events() {
                out.event(&n);
            }
            if let Some((peer, source)) = e.peer {
                extra.extend(address_json(peer, source));
            }
            if !e.chain.is_empty() {
                if plain {
                    report.line(&format!(
                        "tlskit cert {target}: the handshake FAILED; the server presented this chain (display only: nothing here is validated)"
                    ));
                    for l in chain_lines(&e.chain) {
                        report.line(&l);
                    }
                }
                out.event(&Json::obj(vec![
                    ("event", Json::str("chain")),
                    ("chain", chain_json(&e.chain)),
                ]));
            }
            return Err(e.failure);
        }
    };
    seen.detail.checks = checks;
    extra.extend(address_json(seen.peer, seen.source));
    let mut connected = vec![("event", Json::str("connected"))];
    connected.extend(address_json(seen.peer, seen.source));
    connected.push(("name", Json::str(reach.target.host.clone())));
    connected.push(("connect_ms", Json::UInt(seen.connect_ms as u64)));
    connected.push((
        "pre_tls",
        Json::Arr(seen.pre_tls.iter().map(|n| Json::str(*n)).collect()),
    ));
    out.event(&Json::obj(connected));
    for e in reach.notes.events() {
        out.event(&e);
    }
    out.event(&seen.json());
    if matches!(
        seen.version,
        Some(tlskit::tls::ProtocolVersion::Tls10 | tlskit::tls::ProtocolVersion::Tls11)
    ) {
        out.warn(&format!(
            "{} was negotiated: RFC 8996 says it MUST NOT be used (--legacy-tls is for peers that cannot do better)",
            seen.version.map_or("?", names::version_name)
        ));
    }
    extra.push(("certificates", Json::UInt(seen.chain.len() as u64)));

    show::emit(&opts, &seen.chain, Some(&seen.connection()), now_unix()).map_err(|m| Failure {
        code: exit::FAILURE,
        kind: "output_failed",
        message: m,
        alert: None,
    })?;
    // The observation itself, for `diff --against`: written here, when the server was observed and everything asked
    // for was printed, so a run that failed leaves no file that looks like a baseline.
    if let Some(path) = save {
        std::fs::write(path, format!("{}\n", seen.json().encode())).map_err(|e| Failure {
            code: exit::FAILURE,
            kind: "output_failed",
            message: format!("--save {path}: {e}"),
            alert: None,
        })?;
        extra.push(("saved", Json::str(path)));
    }
    if opts.fields.is_some() {
        // The values are bare: the statement that goes with them is on stderr.
        out.info(NOT_TRUSTED);
        return Ok(());
    }
    if plain {
        for l in report_lines(target, &seen) {
            report.line(&l);
            // The notes of --proxy and --starttls go where the steps are named.
            if l.starts_with("  before TLS ") {
                for n in reach.notes.lines() {
                    report.line(&n);
                }
            }
        }
    }
    Ok(())
}

fn report_lines(target: &str, o: &Observation) -> Vec<String> {
    let mut v = vec![
        format!(
            "tlskit cert {target}  (peer {}, {})",
            o.peer,
            o.source.phrase()
        ),
        NOT_TRUSTED.to_owned(),
        format!(
            "  version      {}",
            o.version.map_or("?", names::version_name)
        ),
        format!(
            "  suite        {}",
            o.suite.map_or_else(|| "?".to_owned(), names::suite)
        ),
        format!(
            "  group        {}",
            o.group.map_or_else(|| "none".to_owned(), names::group_name)
        ),
    ];
    let scheme = o.scheme.map_or_else(|| "?".to_owned(), names::scheme);
    v.push(format!(
        "  signature    {}",
        match &o.signature {
            Signature::Verified => format!(
                "{scheme} (verified under the leaf key: the peer holds the key of certificate [0]; that is not trust)"
            ),
            Signature::Unchecked(why) =>
                format!("{scheme} (NOT verified: {})", names::safe_text(why)),
            _ => scheme,
        }
    ));
    v.push(format!(
        "  alpn         {}",
        o.alpn
            .as_deref()
            .map_or_else(|| "none".to_owned(), names::printable)
    ));
    v.push(format!(
        "  sni          {}",
        o.sni.as_deref().unwrap_or("none (not sent)")
    ));
    if !o.ocsp.is_empty() {
        v.push(format!(
            "  ocsp         {} (NOT validated on this line: see OCSP staple)",
            o.ocsp
                .iter()
                .map(|(i, n)| format!("[{i}] {n} octets"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !o.pre_tls.is_empty() {
        v.push(format!("  before TLS   {}", o.pre_tls.join(", ")));
    }
    v.push(format!(
        "  timing       connected in {:.1} ms, handshake {:.1} ms",
        o.connect_ms, o.handshake_ms
    ));
    v.extend(o.detail.lines());
    v.push(o.detail.tickets_line());
    v.push(format!(
        "certificate chain, {} certificate(s) (display only: nothing here is validated)",
        o.chain.len()
    ));
    v.extend(chain_lines(&o.chain));
    v
}
