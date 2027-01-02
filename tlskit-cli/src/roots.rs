//! The command line's side of the trust anchors: what `--roots PATH` and `--system-roots` name, and the command
//! `tlskit roots` that lists them. The loading itself is [`tlskit_pki::trust::files`], re-exported here.
//! `docs/notes/cli-trust-roots.md` has the design and the reading record.
//!
//! **This module loads; it does not validate.** `connect --ca-file` and `--roots` give what is loaded to
//! [`tlskit_pki::chain::ChainAuthenticator`] (`ROADMAP.md` D31). `connect --system-roots` is refused before any
//! connection ([`SYSTEM_ROOTS_NOT_BUILT`]): path validation for the system's anchors stays in `certpath` (D37).
//!
//! `tlskit roots` reads files only: on Windows and macOS `--system-roots` is a usage error. The platform stores are
//! read by [`tlskit_pki::trust::load`], which this command does not call.

use std::path::{Path, PathBuf};

use tlskit_pki::summary;
pub use tlskit_pki::trust::files::{
    Anchor, Kind, Loaded, Location, MAX_ANCHORS, MAX_BLOCKS, MAX_ENTRIES, MAX_FILE, MAX_TOTAL,
    Origin, Os, Reason, Roots, RootsError, Source, certificates_of, load, load_sources, locations,
};

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::{Failure, chain_json, now_unix_ms, result_json};
use crate::json::Json;
use crate::names::{hex, safe_text};
use crate::out::{Out, exit};

/// What `connect` and `dtls connect` answer to `--system-roots` (exit 2, no connection).
pub const SYSTEM_ROOTS_NOT_BUILT: &str = "--system-roots is not available on this command: validating to the system's trust anchors belongs to `certpath` (ROADMAP.md D37). Nothing was connected and nothing was trusted. Name the anchors with --ca-file or --roots, or pin the server with --pin; `tlskit roots --system-roots` shows what this system holds";

/// The exit code of a reason: 4 when the source could not be reached, 1 when what it holds is not usable, 2 when the
/// request cannot be met on this platform.
#[must_use]
pub const fn exit_code(reason: Reason) -> i32 {
    match reason {
        Reason::Missing | Reason::Unreadable | Reason::NoSystemSource => exit::IO,
        Reason::Empty | Reason::NotACertificate | Reason::TooLarge => exit::FAILURE,
        Reason::Unavailable => exit::USAGE,
        // A reason added later: the command failed.
        _ => exit::FAILURE,
    }
}

/// A failure to load, as the failure of a command.
#[must_use]
pub fn failure(error: &RootsError) -> Failure {
    Failure {
        code: exit_code(error.reason),
        kind: error.reason.code(),
        message: error.message.clone(),
        alert: None,
    }
}

/// [`tlskit_pki::trust::files::system_sources`], with the refusals worded for `--system-roots`.
///
/// # Errors
///
/// As [`tlskit_pki::trust::files::system_sources`].
pub fn system_sources(
    os: Os,
    env_file: Option<&str>,
    env_dir: Option<&str>,
    root: &Path,
) -> Result<Vec<Source>, RootsError> {
    tlskit_pki::trust::files::system_sources(os, env_file, env_dir, root)
        .map_err(|e| flagged(os, e))
}

fn flagged(os: Os, mut error: RootsError) -> RootsError {
    const NAME_IT: &str = "Name a PEM bundle or a directory of certificates with --roots PATH (`tlskit roots PATH` lists one)";
    match error.reason {
        Reason::Unavailable => {
            error.message = match os {
                Os::Windows | Os::MacOs => format!(
                    "--system-roots is not available on {} yet: its trust anchors are behind a platform interface this tool does not call (ROADMAP.md D25). {NAME_IT}",
                    os.name()
                ),
                _ => format!(
                    "--system-roots is not available on this operating system: no documented location of its trust anchors is known to this tool. {NAME_IT}"
                ),
            };
        }
        Reason::NoSystemSource => {
            error.message = format!(
                "--system-roots: {}. {NAME_IT}, or set SSL_CERT_FILE",
                error.message
            );
        }
        _ => {}
    }
    error
}

/// The sources of `--system-roots` on this system, from the process environment.
///
/// # Errors
///
/// As [`system_sources`].
pub fn system_sources_here() -> Result<Vec<Source>, RootsError> {
    tlskit_pki::trust::files::system_sources_here().map_err(|e| flagged(Os::current(), e))
}

/// A path as a report shows it.
fn shown(path: &Path) -> String {
    safe_text(&path.to_string_lossy())
}

/// The `--help` of `roots`.
#[must_use]
pub fn spec() -> Spec {
    Spec {
        name: "roots",
        summary: "List the trust anchors of a source: each PATH is a PEM bundle, one DER certificate, or a directory whose files are such files (subdirectories are not entered); --system-roots is the documented bundle or directory of this operating system.\nThe sources are read as `--roots` reads them and fail closed: a source that is missing, unreadable, empty or too large, or that holds anything that is not a certificate, is an error and nothing is listed. A certificate found twice is listed once.\nNOTHING IS VALIDATED AND NOTHING IS TRUSTED BY THIS COMMAND: no chain is built, no signature, validity period or revocation status is checked. It says what a source holds.\n--system-roots: Linux (the Debian locations), FreeBSD, OpenBSD and NetBSD; the first documented location that exists, the bundle before the directory. SSL_CERT_FILE and SSL_CERT_DIR (a colon-separated list), when set, are read instead of it. Not available on Windows and macOS, whose anchors are behind platform interfaces.",
        positionals: &["PATH..."],
        flags: vec![
            Flag {
                name: "system-roots",
                value: None,
                help: "also read the trust anchors of this operating system (see above)",
            },
            Flag {
                name: "json",
                value: None,
                help: "one `roots` object and the result, as JSON lines on stdout",
            },
            Flag {
                name: "quiet",
                value: None,
                help: "no list: the exit code says whether the sources load",
            },
        ],
    }
}

/// The line the list carries.
pub const NOT_VALIDATED: &str = "NOT A TRUST DECISION: this is what the sources hold. No chain was built to these certificates, and no signature, validity period or revocation status was checked.";

fn now_unix() -> i64 {
    i64::try_from(now_unix_ms() / 1000).unwrap_or(i64::MAX)
}

/// How many anchors are past `notAfter`, and how many before `notBefore`, at `now`.
#[must_use]
pub fn out_of_period(roots: &Roots, now: i64) -> (usize, usize) {
    let (mut expired, mut early) = (0, 0);
    for a in &roots.anchors {
        if let Ok(s) = summary::summarize(&a.der) {
            if now > s.not_after_unix {
                expired += 1;
            } else if now < s.not_before_unix {
                early += 1;
            }
        }
    }
    (expired, early)
}

fn sources_json(roots: &Roots) -> Json {
    Json::Arr(
        roots
            .sources
            .iter()
            .map(|l| {
                Json::obj(vec![
                    ("path", Json::str(l.source.path.to_string_lossy())),
                    ("kind", Json::str(l.kind.word())),
                    ("origin", Json::str(l.source.origin.word())),
                    (
                        "documented_by",
                        match l.source.origin {
                            Origin::System(doc) => Json::str(doc),
                            _ => Json::Null,
                        },
                    ),
                    ("files", Json::UInt(l.files as u64)),
                    (
                        "skipped_directories",
                        Json::UInt(l.skipped_directories as u64),
                    ),
                ])
            })
            .collect(),
    )
}

fn certificates_json(roots: &Roots) -> Json {
    let ders: Vec<Vec<u8>> = roots.anchors.iter().map(|a| a.der.clone()).collect();
    let Json::Arr(mut items) = chain_json(&ders) else {
        return Json::Arr(Vec::new());
    };
    for (item, a) in items.iter_mut().zip(&roots.anchors) {
        if let Json::Obj(members) = item {
            members.push(("file".to_owned(), Json::str(a.file.to_string_lossy())));
        }
    }
    Json::Arr(items)
}

fn report(roots: &Roots, now: i64) -> Vec<String> {
    let (expired, early) = out_of_period(roots, now);
    let mut v = vec![format!(
        "tlskit roots: {} certificate(s) from {} source(s)",
        roots.anchors.len(),
        roots.sources.len()
    )];
    for l in &roots.sources {
        let mut line = format!(
            "  source       {} (a {}, {}",
            shown(&l.source.path),
            l.kind.word(),
            l.source.origin.phrase()
        );
        if l.kind == Kind::Directory {
            line.push_str(&format!("; {} file(s) read", l.files));
            if l.skipped_directories > 0 {
                line.push_str(&format!(
                    ", {} subdirectory(ies) not entered",
                    l.skipped_directories
                ));
            }
        }
        line.push(')');
        v.push(line);
    }
    if roots.duplicates > 0 {
        v.push(format!(
            "  duplicates   {} (a certificate found again is listed once)",
            roots.duplicates
        ));
    }
    v.push(format!(
        "  validity     {expired} expired, {early} not valid yet, at this machine's clock (display only)"
    ));
    v.push(NOT_VALIDATED.to_owned());
    let several =
        roots.sources.len() > 1 || roots.sources.iter().any(|l| l.kind == Kind::Directory);
    for (i, a) in roots.anchors.iter().enumerate() {
        let d = certs::describe(&a.der);
        v.push(format!("[{i}]"));
        for l in d.lines() {
            v.push(format!("    {l}"));
        }
        if several {
            v.push(format!("    file:     {}", shown(&a.file)));
        }
        v.push(format!("    pin:      sha256:{}", hex(&d.sha256)));
    }
    v
}

/// The sources a `roots` command line names: the arguments in order, then the system's.
fn named_sources(args: &Args) -> Result<Vec<Source>, Failure> {
    let mut sources: Vec<Source> = args
        .positionals
        .iter()
        .map(|p| Source::new(PathBuf::from(p), Origin::Argument))
        .collect();
    if args.flag("system-roots") {
        sources.extend(system_sources_here().map_err(|e| failure(&e))?);
    }
    if sources.is_empty() {
        return Err(Failure::usage(
            "name a source: a PEM bundle, a certificate or a directory as PATH, or --system-roots",
        ));
    }
    if sources.iter().any(|s| s.path.as_os_str().is_empty()) {
        return Err(Failure::usage("an empty PATH names no source"));
    }
    Ok(sources)
}

/// Runs `roots`.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let loaded = named_sources(args).and_then(|s| load_sources(&s).map_err(|e| failure(&e)));
    let now = now_unix();
    let mut extra: Vec<(&'static str, Json)> = vec![("trust", Json::str("none"))];
    match &loaded {
        Ok(roots) => {
            let (expired, early) = out_of_period(roots, now);
            out.event(&Json::obj(vec![
                ("event", Json::str("roots")),
                ("validated", Json::Bool(false)),
                ("sources", sources_json(roots)),
                ("count", Json::UInt(roots.anchors.len() as u64)),
                ("duplicates", Json::UInt(roots.duplicates as u64)),
                ("expired", Json::UInt(expired as u64)),
                ("not_yet_valid", Json::UInt(early as u64)),
                ("now_unix", Json::Int(now)),
                ("certificates", certificates_json(roots)),
            ]));
            extra.push(("certificates", Json::UInt(roots.anchors.len() as u64)));
            if !out.json && !out.quiet {
                let mut o = std::io::stdout().lock();
                for l in report(roots, now) {
                    let _ = std::io::Write::write_all(&mut o, l.as_bytes());
                    let _ = std::io::Write::write_all(&mut o, b"\n");
                }
            }
        }
        Err(f) => out.error(&f.message),
    }
    let failure = loaded.err();
    out.event(&result_json(failure.as_ref(), extra));
    failure.map_or(exit::OK, |f| f.code)
}
