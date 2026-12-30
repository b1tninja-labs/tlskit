//! The `tlskit` command line as a library, so its parser, encoders and file formats are testable. The binary
//! (`src/main.rs`) only calls [`run`]. `docs/notes/cli.md` has the design; `docs/usage.md` the examples.
//!
//! **This library has no stable API.** It exists for the binary and its tests; any release may change it. It holds
//! authenticators that check nothing ([`trust::InsecureAcceptAny`], [`trust::Observer`]).
// Library code returns an error where it could panic (ROADMAP.md D40). Unit tests, tests and examples may panic.
#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![doc(hidden)]
// A command-line front end: long commands, small integers cast for display, and `Out` passed around by reference are
// deliberate; the pedantic lints below are about library API style and add noise here.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::trivially_copy_pass_by_ref,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::missing_errors_doc,
    clippy::needless_pass_by_value,
    clippy::struct_excessive_bools,
    clippy::too_many_arguments,
    clippy::format_push_string,
    clippy::assigning_clones,
    clippy::match_same_arms
)]

pub mod args;
pub mod cert;
pub mod certs;
pub mod common;
pub mod connect;
pub mod detail;
pub mod diff;
pub mod dtls_cmd;
pub mod expiry;
pub mod facts;
pub mod hello;
pub mod inspect;
pub mod json;
pub mod keylog;
pub mod listen;
pub mod names;
pub mod observe;
pub mod out;
pub mod pretls;
pub mod probe;
pub mod proxy;
pub mod reach;
pub mod roots;
pub mod saved;
pub mod sct;
pub mod secrets;
pub mod session;
pub mod show;
pub mod starttls;
pub mod trust;

use args::{Parsed, Spec, help_text, parse};
use out::exit;

const TOP_HELP: &str = "tlskit: a TLS and DTLS command line built on the first-party tlskit library.

Usage: tlskit <command> [flags]

Commands:
  connect HOST:PORT      TLS client: handshake report on stderr, data on stdin/stdout
  listen PORT            TLS test-peer server (lab use only; `serve` is the same command)
  dtls connect HOST:PORT DTLS client over UDP (1.2, or --dtls-version 1.3)
  dtls listen PORT       DTLS 1.2 test-peer server (lab use only)
  probe HOST:PORT        which versions, suites, groups and signature schemes a server accepts
  inspect FILE|-         decode a captured TLS or DTLS byte stream
  cert FILE|HOST:PORT    show the certificates of a file, or the chain a server presents (nothing is trusted)
  expiry HOST:PORT...    when the certificates of some servers expire
  diff HOST:PORT...      what two or more servers present, compared (or every address of one name, or a saved observation)
  roots PATH...          the trust anchors a bundle, a directory or the system holds (nothing is validated)
  suites, groups, sigalgs, versions
                         what this build supports, with code points and the default offer (no network)

Every command takes long flags only (`--flag value` or `--flag=value`) and `--help`; `tlskit help <command>` prints the same.
Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without close_notify.
`expiry` adds: 6 a certificate has expired or is expiring, 7 a target could not be checked.
`diff` adds: 8 the sides differ (and 7 as `expiry`).
Trust: no chain is validated yet (`connect --roots` is refused; `roots` only lists trust anchors): pin a server with
--pin, or use --insecure in a lab. `cert`, `expiry`, `diff` and `probe` only look and trust nothing.
One value for a script: `--show FIELD[,FIELD]` on connect and cert. Another address for the same name: `--address`.
Before the handshake, on connect, cert, expiry, diff and probe: `--starttls PROTOCOL` (smtp, imap, pop3, ftp, ldap, xmpp,
postgres, mysql, nntp, sieve, ...) and `--proxy URL` (http://, socks5://, socks5h://).
";

fn usage(msg: &str) -> i32 {
    eprintln!("tlskit: {msg}\n(see `tlskit --help`)");
    exit::USAGE
}

/// Worked examples shown after the flags of `help <command>` and `<command> --help`.
fn examples(name: &str) -> &'static [&'static str] {
    match name {
        "connect" => &[
            "tlskit connect example.org:443 --pin spki-sha256:<hex>",
            "tlskit connect 10.0.0.5:4433 --insecure --send 'GET / HTTP/1.0\\r\\n\\r\\n'",
            "tlskit connect lab:4433 --pin sha256:<hex> --json",
            "tlskit connect lab:4433 --pin sha256:<hex> --cert client.pem --key client.key",
            "tlskit connect example.org:443 --pin spki-sha256:<hex> --address 192.0.2.7",
            "tlskit connect example.org:443 --pin spki-sha256:<hex> --show version,suite,alpn",
            "tlskit connect mail.example.org:587 --starttls smtp --pin spki-sha256:<hex>",
            "tlskit connect example.org:443 --pin spki-sha256:<hex> --proxy http://proxy.example:3128 --proxy-auth-file proxy.txt",
            "tlskit connect example.org:443 --pin spki-sha256:<hex> --ocsp --sct --json",
        ],
        "listen" => &[
            "tlskit listen 4433 --cert chain.pem --key key.pem --reply hello",
            "tlskit serve 4433 --cert chain.pem --key key.pem --once --json",
        ],
        "probe" => &[
            "tlskit probe lab:4433",
            "tlskit probe lab:4433 --json --concurrency 4",
            "tlskit probe imap.example.org:143 --starttls imap",
        ],
        "inspect" => &[
            "tlskit inspect capture.hex",
            "tlskit inspect datagrams.bin --dtls",
        ],
        "cert" => &[
            "tlskit cert example.org:443",
            "tlskit cert example.org:443 --show expiry,not-after,spki-pin",
            "tlskit cert example.org:443 --address 192.0.2.7 --save-chain chain.pem",
            "tlskit cert example.org:443 --save saved.json",
            "tlskit cert example.org:443 --save-chain - > chain.pem",
            "tlskit cert mail.example.org:25 --starttls smtp",
            "tlskit cert example.org:443 --proxy socks5h://127.0.0.1:9050",
            "tlskit cert example.org:443 --show chain-order,root-sent,sct-count,tickets",
            "tlskit cert example.org:443 --show ocsp-staple | xxd -r -p > staple.der",
            "tlskit cert example.org:443 --no-ocsp --no-sct --ticket-wait 0",
            "tlskit cert chain.pem",
            "tlskit cert chain.pem --show fingerprint --cert-index 1",
            "tlskit cert server.der --json",
        ],
        "expiry" => &[
            "tlskit expiry example.org:443",
            "tlskit expiry a.example:443 b.example:8443 --within 14d",
            "tlskit expiry db.example.org:5432 --starttls postgres",
            "tlskit expiry --targets-file hosts.txt --within 12h --json --concurrency 16",
        ],
        "diff" => &[
            "tlskit diff a.example:443 b.example:443",
            "tlskit diff www.example:443 --all-addresses",
            "tlskit diff 192.0.2.1:443 192.0.2.2:443 --sni www.example --all",
            "tlskit cert www.example:443 --save saved.json --quiet",
            "tlskit diff --against saved.json www.example:443 --quiet",
            "tlskit diff --against chain.pem www.example:443 --all-addresses --json",
            "tlskit diff mx1.example:25 mx2.example:25 --starttls smtp",
            "tlskit diff 192.0.2.1:443 192.0.2.2:443 --sni www.example --proxy http://proxy.example:3128",
        ],
        "roots" => &[
            "tlskit roots ca-bundle.pem",
            "tlskit roots /etc/ssl/certs --json",
            "tlskit roots --system-roots",
            "tlskit roots corporate-ca.der --system-roots --quiet",
        ],
        "suites" => &["tlskit suites", "tlskit suites --json"],
        "groups" => &["tlskit groups", "tlskit groups --json"],
        "sigalgs" => &["tlskit sigalgs", "tlskit sigalgs --json"],
        "versions" => &["tlskit versions", "tlskit versions --json"],
        "dtls connect" => &["tlskit dtls connect lab:4444 --insecure --mtu 600 --send ping"],
        "dtls listen" => &["tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600"],
        _ => &[],
    }
}

/// The exit codes of one command, as shown by its help (`docs/cli.md` has the same table).
fn exit_codes(name: &str) -> &'static str {
    match name {
        "connect" | "dtls connect" => {
            "0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O error or timeout, 5 the peer ended the transport without close_notify."
        }
        "listen" | "dtls listen" => {
            "0 served (with --once: the connection succeeded), 1 the connection failed (with --once), 2 usage, 4 cannot bind or I/O error."
        }
        "probe" => {
            "0 some handshake succeeded, 1 none did, 2 usage, 4 the server cannot be reached."
        }
        "inspect" => {
            "0 ok, 1 the input could not be decoded, 2 usage, 4 the input could not be read."
        }
        "expiry" => {
            "0 every certificate of every target is valid for longer than --within, 2 usage, 6 some certificate has expired, expires within --within or is not valid yet, 7 none of that, but some target could not be checked (not reached, handshake failed, unreadable certificate)."
        }
        "diff" => {
            "0 every target was observed and no compared field differs, 1 the file of --against is not a saved observation or chain, 2 usage, 4 the file of --against could not be read, or the name of --all-addresses does not resolve, 7 no field differs, but some target could not be observed (not reached, handshake failed), 8 some compared field differs (8 wins over 7)."
        }
        "roots" => {
            "0 every source loaded and every entry is a certificate, 1 a source is empty, too large or holds something that is not a certificate, 2 usage (and --system-roots on a platform without a documented location), 4 a source does not exist or cannot be read."
        }
        "suites" | "groups" | "sigalgs" | "versions" => "0 ok, 2 usage.",
        _ => {
            "0 ok (a server was observed, whatever it presented), 1 a file is not a certificate, or the handshake failed, or the handshake signature does not verify under the leaf key, or a --show value does not exist, or --save or --save-chain could not write, 2 usage, 4 the file could not be read or the server could not be reached."
        }
    }
}

/// The text of `<command> --help`: the usage and the flags, then the exit codes and the examples.
fn full_help(spec: &Spec) -> String {
    let mut s = help_text(spec);
    s.push_str("\nExit codes: ");
    s.push_str(exit_codes(spec.name));
    s.push('\n');
    let ex = examples(spec.name);
    if !ex.is_empty() {
        s.push_str("\nExamples:\n");
        for l in ex {
            s.push_str("  ");
            s.push_str(l);
            s.push('\n');
        }
    }
    s
}

/// `tlskit help [command]`.
fn help_for(words: &[String]) -> i32 {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let spec = match words.as_slice() {
        [] | ["dtls"] => {
            print!("{TOP_HELP}");
            return exit::OK;
        }
        ["connect"] => connect::spec(),
        ["listen" | "serve"] => listen::spec(),
        ["probe"] => probe::spec(),
        ["inspect"] => inspect::spec(),
        ["cert"] => cert::spec(),
        ["expiry"] => expiry::spec(),
        ["diff"] => diff::spec(),
        ["roots"] => roots::spec(),
        ["suites"] => facts::suites_spec(),
        ["groups"] => facts::groups_spec(),
        ["sigalgs"] => facts::sigalgs_spec(),
        ["versions"] => facts::versions_spec(),
        ["dtls", "connect"] => dtls_cmd::connect_spec(),
        ["dtls", "listen"] => dtls_cmd::listen_spec(),
        other => return usage(&format!("`help {}` is not a command", other.join(" "))),
    };
    print!("{}", full_help(&spec));
    exit::OK
}

fn with_spec(spec: &Spec, rest: &[String], f: impl FnOnce(&args::Args) -> i32) -> i32 {
    match parse(spec, rest) {
        Ok(Parsed::Help) => {
            print!("{}", full_help(spec));
            exit::OK
        }
        Ok(Parsed::Args(a)) => f(&a),
        Err(e) => {
            eprintln!("tlskit {}: {e}", spec.name);
            // `--json` runs still get a machine-readable line for a usage error: the result line of every command,
            // with the same members (`common::result_json`).
            if rest.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    common::result_json(Some(&common::Failure::usage(e.0)), Vec::new()).encode()
                );
            }
            exit::USAGE
        }
    }
}

/// Runs the tool on `argv` (without the program name) and returns the exit code.
#[must_use]
pub fn run(argv: &[String]) -> i32 {
    let Some(cmd) = argv.first() else {
        return usage("no command given");
    };
    let rest = &argv[1..];
    match cmd.as_str() {
        "help" => help_for(rest),
        "--help" | "-h" => {
            print!("{TOP_HELP}");
            exit::OK
        }
        "--version" | "version" => {
            println!("tlskit {}", env!("CARGO_PKG_VERSION"));
            exit::OK
        }
        "connect" => with_spec(&connect::spec(), rest, connect::run),
        "listen" | "serve" => with_spec(&listen::spec(), rest, listen::run),
        "probe" => with_spec(&probe::spec(), rest, probe::run),
        "inspect" => with_spec(&inspect::spec(), rest, inspect::run),
        "cert" => with_spec(&cert::spec(), rest, cert::run),
        "expiry" => with_spec(&expiry::spec(), rest, expiry::run),
        "diff" => with_spec(&diff::spec(), rest, diff::run),
        "roots" => with_spec(&roots::spec(), rest, roots::run),
        "suites" => with_spec(&facts::suites_spec(), rest, facts::run_suites),
        "groups" => with_spec(&facts::groups_spec(), rest, facts::run_groups),
        "sigalgs" => with_spec(&facts::sigalgs_spec(), rest, facts::run_sigalgs),
        "versions" => with_spec(&facts::versions_spec(), rest, facts::run_versions),
        "dtls" => match rest.first().map(String::as_str) {
            Some("connect") => {
                with_spec(&dtls_cmd::connect_spec(), &rest[1..], dtls_cmd::run_connect)
            }
            Some("listen") => with_spec(&dtls_cmd::listen_spec(), &rest[1..], dtls_cmd::run_listen),
            Some("--help") => {
                print!("{TOP_HELP}");
                exit::OK
            }
            Some(o) => usage(&format!(
                "`dtls {o}` is not a command (dtls connect, dtls listen)"
            )),
            None => usage("`dtls` needs `connect` or `listen`"),
        },
        other => usage(&format!("unknown command `{other}`")),
    }
}
