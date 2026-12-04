//! The `tlskit` command line as a library, so its parser, encoders and file formats are testable. The binary
//! (`src/main.rs`) only calls [`run`]. `docs/notes/cli.md` has the design; `docs/usage.md` the examples.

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
pub mod certs;
pub mod common;
pub mod connect;
pub mod dtls_cmd;
pub mod hello;
pub mod inspect;
pub mod json;
pub mod keylog;
pub mod listen;
pub mod names;
pub mod out;
pub mod probe;
pub mod session;
pub mod trust;

use args::{Parsed, Spec, help_text, parse};
use out::exit;

const TOP_HELP: &str = "tlskit: a TLS and DTLS command line built on the first-party tlskit library.

Usage: tlskit <command> [flags]

Commands:
  connect HOST:PORT      TLS client: handshake report on stderr, data on stdin/stdout
  listen PORT            TLS test-peer server (lab use only)
  dtls connect HOST:PORT DTLS 1.2 client over UDP
  dtls listen PORT       DTLS 1.2 test-peer server (lab use only)
  probe HOST:PORT        which versions, suites, groups and signature schemes a server accepts
  inspect FILE|-         decode a captured TLS or DTLS byte stream
  cert FILE              show a certificate (display only) and its fingerprints

Every command takes long flags only (`--flag value` or `--flag=value`) and `--help`.
Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without close_notify.
Trust: no trust store exists yet; pin a server with --pin, or use --insecure in a lab.
";

fn usage(msg: &str) -> i32 {
    eprintln!("tlskit: {msg}\n(see `tlskit --help`)");
    exit::USAGE
}

fn with_spec(spec: &Spec, rest: &[String], f: impl FnOnce(&args::Args) -> i32) -> i32 {
    match parse(spec, rest) {
        Ok(Parsed::Help) => {
            print!("{}", help_text(spec));
            exit::OK
        }
        Ok(Parsed::Args(a)) => f(&a),
        Err(e) => {
            eprintln!("tlskit {}: {e}", spec.name);
            // `--json` runs still get a machine-readable line for a usage error.
            if rest.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    json::Json::obj(vec![
                        ("event", json::Json::str("result")),
                        ("outcome", json::Json::str("usage")),
                        ("exit_code", json::Json::UInt(2)),
                        ("error", json::Json::str(e.0)),
                    ])
                    .encode()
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
        "--help" | "help" | "-h" => {
            print!("{TOP_HELP}");
            exit::OK
        }
        "--version" | "version" => {
            println!("tlskit {}", env!("CARGO_PKG_VERSION"));
            exit::OK
        }
        "connect" => with_spec(&connect::spec(), rest, connect::run),
        "listen" => with_spec(&listen::spec(), rest, listen::run),
        "probe" => with_spec(&probe::spec(), rest, probe::run),
        "inspect" => with_spec(&inspect::spec(), rest, inspect::run),
        "cert" => with_spec(&inspect::cert_spec(), rest, inspect::run_cert),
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
