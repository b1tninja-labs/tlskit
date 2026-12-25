//! Trust anchors from files: what `--roots PATH` and `--system-roots` name, read and checked, and the command
//! `tlskit roots` that lists them. `docs/notes/cli-trust-roots.md` has the design and the reading record.
//!
//! **This module loads; it does not validate.** A chain is validated to these certificates by a path validator, and
//! the first-party one (`certpath`) is not a dependency this crate may take yet (`ROADMAP.md` D26). Until the owner
//! decides that, `connect --roots` and `connect --system-roots` are refused before any connection
//! ([`CONNECT_NOT_BUILT`]) and nothing here makes a server trusted.
//!
//! Loading fails closed. A source that is missing, cannot be read, holds nothing, is too large, or holds one entry
//! that is not a certificate is an error with a stable reason code ([`Reason::code`]); there is no partial result. A
//! message names the path the caller gave and the position of the entry, never the content of a file.
//!
//! No platform interface is called: a system source is a PEM bundle or a directory at a location the operating
//! system's own documentation names ([`locations`]). Windows and macOS keep their anchors behind platform interfaces
//! (`ROADMAP.md` D25), so there `--system-roots` is a usage error.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use tlskit_pki::{pem, summary};

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::{Failure, chain_json, now_unix_ms, result_json};
use crate::json::Json;
use crate::names::{hex, safe_text};
use crate::out::{Out, exit};

/// Most octets read of one file (the bound `pemkit` puts on a PEM text).
pub const MAX_FILE: u64 = 1 << 24;
/// Most PEM blocks in one file (the bound `pemkit` puts on a PEM text).
pub const MAX_BLOCKS: usize = 4096;
/// Most entries looked at in one directory.
pub const MAX_ENTRIES: usize = 4096;
/// Most certificates one run holds, duplicates included.
pub const MAX_ANCHORS: usize = 8192;
/// Most octets read in one run.
pub const MAX_TOTAL: u64 = 1 << 26;

/// What `connect` and `dtls connect` answer to `--roots` and `--system-roots` (exit 2, no connection).
pub const CONNECT_NOT_BUILT: &str = "--roots and --system-roots are not available on this command yet: validating a chain to trust anchors needs the first-party path validator `certpath`, which this tool may not depend on until the owner decides ROADMAP.md D26. Nothing was connected and nothing was trusted. Pin the server with --pin; `tlskit roots` reads and checks the same sources today";

/// Why a set of trust anchors could not be loaded. Each has one stable machine word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The path does not exist.
    Missing,
    /// The path exists and could not be read, or is neither a file nor a directory.
    Unreadable,
    /// A file with no content, or a directory with no file in it.
    Empty,
    /// A file, a PEM block or a directory entry that is not a certificate.
    NotACertificate,
    /// A bound was passed: [`MAX_FILE`], [`MAX_ENTRIES`], [`MAX_ANCHORS`], [`MAX_TOTAL`], or a PEM bound.
    TooLarge,
    /// `--system-roots` on a platform whose anchors are behind a platform interface.
    Unavailable,
    /// `--system-roots` where none of the documented locations exists.
    NoSystemSource,
}

impl Reason {
    /// The machine word: the `outcome` of the JSON result.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "roots_missing",
            Self::Unreadable => "roots_unreadable",
            Self::Empty => "roots_empty",
            Self::NotACertificate => "roots_not_a_certificate",
            Self::TooLarge => "roots_too_large",
            Self::Unavailable => "roots_unavailable",
            Self::NoSystemSource => "roots_no_system_source",
        }
    }

    /// The exit code: 4 when the source could not be reached, 1 when what it holds is not usable, 2 when the request
    /// cannot be met on this platform.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Missing | Self::Unreadable | Self::NoSystemSource => exit::IO,
            Self::Empty | Self::NotACertificate | Self::TooLarge => exit::FAILURE,
            Self::Unavailable => exit::USAGE,
        }
    }
}

/// A failure to load, ready to print. The message never carries the content of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootsError {
    /// The reason.
    pub reason: Reason,
    /// The message, safe for a terminal.
    pub message: String,
}

impl RootsError {
    fn new(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    /// As the failure of a command.
    #[must_use]
    pub fn failure(&self) -> Failure {
        Failure {
            code: self.reason.exit_code(),
            kind: self.reason.code(),
            message: self.message.clone(),
            alert: None,
        }
    }
}

impl std::fmt::Display for RootsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RootsError {}

/// A file or a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One file: a PEM text with one or more `CERTIFICATE` blocks, or one DER certificate.
    File,
    /// A directory: every file directly in it is such a file. Subdirectories are not entered.
    Directory,
}

impl Kind {
    /// `file` or `directory`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }
}

/// Who named a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The caller, on the command line.
    Argument,
    /// The environment variable `SSL_CERT_FILE`.
    EnvFile,
    /// The environment variable `SSL_CERT_DIR`.
    EnvDir,
    /// A location the operating system documents; the document.
    System(&'static str),
}

impl Origin {
    /// The machine word: `argument`, `SSL_CERT_FILE`, `SSL_CERT_DIR` or `system`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Argument => "argument",
            Self::EnvFile => "SSL_CERT_FILE",
            Self::EnvDir => "SSL_CERT_DIR",
            Self::System(_) => "system",
        }
    }

    /// The phrase of the report.
    #[must_use]
    pub fn phrase(self) -> String {
        match self {
            Self::Argument => "given on the command line".to_owned(),
            Self::EnvFile => "named by the environment variable SSL_CERT_FILE".to_owned(),
            Self::EnvDir => "named by the environment variable SSL_CERT_DIR".to_owned(),
            Self::System(doc) => format!("the system location documented by {doc}"),
        }
    }
}

/// One place certificates are read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The path.
    pub path: PathBuf,
    /// Who named it.
    pub origin: Origin,
}

/// One certificate that was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// The certificate, DER.
    pub der: Vec<u8>,
    /// The file it came from.
    pub file: PathBuf,
}

/// What one source held, for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The source.
    pub source: Source,
    /// Whether it was a file or a directory.
    pub kind: Kind,
    /// Files read.
    pub files: usize,
    /// Subdirectories that were not entered.
    pub skipped_directories: usize,
}

/// A set of trust anchors, every one a certificate that parses. Never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roots {
    /// The sources, in the order they were read.
    pub sources: Vec<Loaded>,
    /// The certificates, each once, in the order they were first seen.
    pub anchors: Vec<Anchor>,
    /// Certificates seen again (a hash link beside a file, a bundle beside its parts) and not repeated.
    pub duplicates: usize,
}

fn shown(path: &Path) -> String {
    safe_text(&path.to_string_lossy())
}

/// Why a path could not be used, without the system's own wording of a missing file.
fn why(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "does not exist".to_owned()
    } else {
        format!("cannot be read: {}", e.kind())
    }
}

/// Reads at most [`MAX_FILE`] octets of a file.
fn read_bounded(path: &Path, budget: &mut u64) -> Result<Vec<u8>, RootsError> {
    let unreadable = |e: &std::io::Error| {
        let reason = if e.kind() == std::io::ErrorKind::NotFound {
            Reason::Missing
        } else {
            Reason::Unreadable
        };
        RootsError::new(reason, format!("`{}` {}", shown(path), why(e)))
    };
    let file = fs::File::open(path).map_err(|e| unreadable(&e))?;
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|e| unreadable(&e))?;
    let len = data.len() as u64;
    if len > MAX_FILE {
        return Err(RootsError::new(
            Reason::TooLarge,
            format!(
                "`{}` is larger than {MAX_FILE} octets: not read as trust anchors",
                shown(path)
            ),
        ));
    }
    if len > *budget {
        return Err(RootsError::new(
            Reason::TooLarge,
            format!(
                "more than {MAX_TOTAL} octets of trust anchors: stopped at `{}`",
                shown(path)
            ),
        ));
    }
    *budget -= len;
    Ok(data)
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The certificates of one file: every block of a PEM text (all of them `CERTIFICATE`, RFC 7468 section 5.1; text
/// outside the blocks is the explanatory text of section 5.2 and is ignored), or one DER certificate. Each must parse.
///
/// # Errors
///
/// [`Reason::Empty`] for no content, [`Reason::NotACertificate`] for anything that is not a certificate,
/// [`Reason::TooLarge`] for a PEM text beyond the parser's bounds.
pub fn certificates_of(data: &[u8], path: &Path) -> Result<Vec<Vec<u8>>, RootsError> {
    let not_cert = |what: String| {
        RootsError::new(
            Reason::NotACertificate,
            format!(
                "`{}`: {what}; a source of trust anchors holds certificates and nothing else",
                shown(path)
            ),
        )
    };
    if data.iter().all(u8::is_ascii_whitespace) {
        return Err(RootsError::new(
            Reason::Empty,
            format!("`{}` is empty: no trust anchor in it", shown(path)),
        ));
    }
    let ders = if find(data, b"-----BEGIN ") {
        let text = std::str::from_utf8(data)
            .map_err(|_| not_cert("the PEM text is not UTF-8".to_owned()))?;
        // The parser's own bound on blocks, asked first so that passing it reads as "too large" and not as "malformed".
        if data.windows(11).filter(|w| *w == b"-----BEGIN ").count() > MAX_BLOCKS {
            return Err(RootsError::new(
                Reason::TooLarge,
                format!(
                    "`{}` holds more than {MAX_BLOCKS} PEM blocks: not read as trust anchors",
                    shown(path)
                ),
            ));
        }
        let blocks = pem::parse_all_with(text, pem::Mode::Lenient)
            .map_err(|e| not_cert(format!("the PEM text is malformed ({e})")))?;
        let mut v = Vec::with_capacity(blocks.len());
        for (i, b) in blocks.into_iter().enumerate() {
            if b.label != "CERTIFICATE" {
                // The label is content of the file and is not echoed: a key pasted here by mistake stays unseen.
                return Err(not_cert(format!(
                    "PEM block {} is not a CERTIFICATE block",
                    i + 1
                )));
            }
            v.push((b.data.clone(), format!("PEM block {}", i + 1)));
        }
        v
    } else {
        vec![(data.to_vec(), "the file".to_owned())]
    };
    let mut out = Vec::with_capacity(ders.len());
    for (der, what) in ders {
        if summary::summarize(&der).is_err() {
            return Err(not_cert(format!("{what} is not an X.509 certificate")));
        }
        out.push(der);
    }
    Ok(out)
}

struct Loader {
    seen: BTreeSet<Vec<u8>>,
    anchors: Vec<Anchor>,
    duplicates: usize,
    budget: u64,
}

impl Loader {
    fn file(&mut self, path: &Path) -> Result<(), RootsError> {
        let data = read_bounded(path, &mut self.budget)?;
        for der in certificates_of(&data, path)? {
            if self.anchors.len() + self.duplicates >= MAX_ANCHORS {
                return Err(RootsError::new(
                    Reason::TooLarge,
                    format!(
                        "more than {MAX_ANCHORS} certificates: stopped at `{}`",
                        shown(path)
                    ),
                ));
            }
            if self.seen.insert(der.clone()) {
                self.anchors.push(Anchor {
                    der,
                    file: path.to_path_buf(),
                });
            } else {
                self.duplicates += 1;
            }
        }
        Ok(())
    }

    fn source(&mut self, source: &Source) -> Result<Loaded, RootsError> {
        let path = &source.path;
        let stat_error = |p: &Path, e: &std::io::Error| {
            let reason = if e.kind() == std::io::ErrorKind::NotFound {
                Reason::Missing
            } else {
                Reason::Unreadable
            };
            RootsError::new(
                reason,
                format!("`{}` ({}) {}", shown(p), source.origin.phrase(), why(e)),
            )
        };
        let meta = fs::metadata(path).map_err(|e| stat_error(path, &e))?;
        if meta.is_file() {
            self.file(path)?;
            return Ok(Loaded {
                source: source.clone(),
                kind: Kind::File,
                files: 1,
                skipped_directories: 0,
            });
        }
        if !meta.is_dir() {
            return Err(RootsError::new(
                Reason::Unreadable,
                format!("`{}` is neither a file nor a directory", shown(path)),
            ));
        }
        let mut names: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| stat_error(path, &e))? {
            let entry = entry.map_err(|e| stat_error(path, &e))?;
            if names.len() >= MAX_ENTRIES {
                return Err(RootsError::new(
                    Reason::TooLarge,
                    format!(
                        "`{}` has more than {MAX_ENTRIES} entries: not read as trust anchors",
                        shown(path)
                    ),
                ));
            }
            names.push(entry.path());
        }
        // The order of a directory listing is the file system's; the order of the result is not left to it.
        names.sort();
        let (mut files, mut skipped) = (0, 0);
        for p in &names {
            // A link is followed (the hash links of a certificate directory); one that leads nowhere is an error.
            let meta = fs::metadata(p).map_err(|e| stat_error(p, &e))?;
            if meta.is_dir() {
                skipped += 1;
                continue;
            }
            // A pipe, a socket or a device is not opened: opening one can block for ever, and it is no certificate
            // file. The rule is the one the path of a source gets.
            if !meta.is_file() {
                return Err(RootsError::new(
                    Reason::Unreadable,
                    format!("`{}` is neither a file nor a directory", shown(p)),
                ));
            }
            self.file(p)?;
            files += 1;
        }
        if files == 0 {
            return Err(RootsError::new(
                Reason::Empty,
                format!(
                    "the directory `{}` holds no file: no trust anchor in it",
                    shown(path)
                ),
            ));
        }
        Ok(Loaded {
            source: source.clone(),
            kind: Kind::Directory,
            files,
            skipped_directories: skipped,
        })
    }
}

/// Loads every source, in order. All of them must load.
///
/// # Errors
///
/// The first failure; nothing is returned of what loaded before it.
pub fn load_sources(sources: &[Source]) -> Result<Roots, RootsError> {
    let mut loader = Loader {
        seen: BTreeSet::new(),
        anchors: Vec::new(),
        duplicates: 0,
        budget: MAX_TOTAL,
    };
    let mut loaded = Vec::with_capacity(sources.len());
    for s in sources {
        loaded.push(loader.source(s)?);
    }
    if loader.anchors.is_empty() {
        return Err(RootsError::new(
            Reason::Empty,
            "no source of trust anchors was named",
        ));
    }
    Ok(Roots {
        sources: loaded,
        anchors: loader.anchors,
        duplicates: loader.duplicates,
    })
}

/// Loads the file or directory the caller named (`--roots PATH`).
///
/// # Errors
///
/// As [`load_sources`].
pub fn load(path: &str) -> Result<Roots, RootsError> {
    load_sources(&[Source {
        path: PathBuf::from(path),
        origin: Origin::Argument,
    }])
}

/// The operating systems `--system-roots` tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    /// Linux.
    Linux,
    /// FreeBSD.
    FreeBsd,
    /// OpenBSD.
    OpenBsd,
    /// NetBSD.
    NetBsd,
    /// Windows: the anchors are in the system certificate stores.
    Windows,
    /// macOS: the anchors are behind the Security framework.
    MacOs,
    /// Anything else.
    Other,
}

impl Os {
    /// The system this binary was built for.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "freebsd") {
            Self::FreeBsd
        } else if cfg!(target_os = "openbsd") {
            Self::OpenBsd
        } else if cfg!(target_os = "netbsd") {
            Self::NetBsd
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Other
        }
    }

    /// The name in a message.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::FreeBsd => "FreeBSD",
            Self::OpenBsd => "OpenBSD",
            Self::NetBsd => "NetBSD",
            Self::Windows => "Windows",
            Self::MacOs => "macOS",
            Self::Other => "this operating system",
        }
    }
}

/// A location an operating system documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    /// The absolute path.
    pub path: &'static str,
    /// The document that names it (`docs/sources.md` has the citation).
    pub documented_by: &'static str,
}

const DEBIAN: &str = "update-ca-certificates(8) of Debian";
const FREEBSD: &str = "certctl(8) of FreeBSD";
const OPENBSD: &str = "X509_STORE_load_locations(3) of OpenBSD";
const NETBSD: &str = "certctl(8) of NetBSD";

/// The documented locations of a system, in the order they are tried: the single-file bundle, then the directory.
/// The first that exists is the source; a later one is never a fallback for an earlier one that fails to load.
///
/// On Linux only the Debian locations are listed, because only they are in a document this project could read;
/// another distribution's bundle is named with `--roots` or `SSL_CERT_FILE`.
#[must_use]
pub const fn locations(os: Os) -> &'static [Location] {
    match os {
        Os::Linux => &[
            Location {
                path: "/etc/ssl/certs/ca-certificates.crt",
                documented_by: DEBIAN,
            },
            Location {
                path: "/etc/ssl/certs",
                documented_by: DEBIAN,
            },
        ],
        Os::FreeBsd => &[
            Location {
                path: "/etc/ssl/cert.pem",
                documented_by: FREEBSD,
            },
            Location {
                path: "/etc/ssl/certs",
                documented_by: FREEBSD,
            },
        ],
        Os::OpenBsd => &[
            Location {
                path: "/etc/ssl/cert.pem",
                documented_by: OPENBSD,
            },
            Location {
                path: "/etc/ssl/certs",
                documented_by: OPENBSD,
            },
        ],
        Os::NetBsd => &[
            Location {
                path: "/etc/openssl/certs/ca-certificates.crt",
                documented_by: NETBSD,
            },
            Location {
                path: "/etc/openssl/certs",
                documented_by: NETBSD,
            },
        ],
        Os::Windows | Os::MacOs | Os::Other => &[],
    }
}

/// Decides what `--system-roots` reads, without reading it.
///
/// On a system with documented locations: when `SSL_CERT_FILE` or `SSL_CERT_DIR` is set and not empty, exactly what
/// they name (the file, then each directory of the colon-separated list) and no system location; otherwise the first
/// of [`locations`] that exists under `root` (`root` is empty outside tests).
///
/// # Errors
///
/// [`Reason::Unavailable`] on Windows, macOS and unknown systems, whatever the environment says;
/// [`Reason::NoSystemSource`] when no documented location exists; [`Reason::Unreadable`] when one cannot be examined.
pub fn system_sources(
    os: Os,
    env_file: Option<&str>,
    env_dir: Option<&str>,
    root: &Path,
) -> Result<Vec<Source>, RootsError> {
    let candidates = locations(os);
    if candidates.is_empty() {
        return Err(RootsError::new(
            Reason::Unavailable,
            match os {
                Os::Windows | Os::MacOs => format!(
                    "--system-roots is not available on {} yet: its trust anchors are behind a platform interface this tool does not call (ROADMAP.md D25). Name a PEM bundle or a directory of certificates with --roots PATH (`tlskit roots PATH` lists one)",
                    os.name()
                ),
                _ => "--system-roots is not available on this operating system: no documented location of its trust anchors is known to this tool. Name a PEM bundle or a directory of certificates with --roots PATH (`tlskit roots PATH` lists one)".to_owned(),
            },
        ));
    }
    let mut from_env = Vec::new();
    if let Some(f) = env_file.filter(|f| !f.is_empty()) {
        from_env.push(Source {
            path: PathBuf::from(f),
            origin: Origin::EnvFile,
        });
    }
    if let Some(d) = env_dir.filter(|d| !d.is_empty()) {
        for one in d.split(':').filter(|p| !p.is_empty()) {
            from_env.push(Source {
                path: PathBuf::from(one),
                origin: Origin::EnvDir,
            });
        }
    }
    if !from_env.is_empty() {
        return Ok(from_env);
    }
    for c in candidates {
        let path = if root.as_os_str().is_empty() {
            PathBuf::from(c.path)
        } else {
            root.join(c.path.trim_start_matches('/'))
        };
        match fs::metadata(&path) {
            Ok(_) => {
                return Ok(vec![Source {
                    path,
                    origin: Origin::System(c.documented_by),
                }]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(RootsError::new(
                    Reason::Unreadable,
                    format!(
                        "`{}` (the system location documented by {}) cannot be examined: {}",
                        shown(&path),
                        c.documented_by,
                        e.kind()
                    ),
                ));
            }
        }
    }
    let tried: Vec<&str> = candidates.iter().map(|c| c.path).collect();
    Err(RootsError::new(
        Reason::NoSystemSource,
        format!(
            "--system-roots: none of the documented locations of {} exists ({}). Name a PEM bundle or a directory of certificates with --roots PATH (`tlskit roots PATH` lists one), or set SSL_CERT_FILE",
            os.name(),
            tried.join(", ")
        ),
    ))
}

/// The sources of `--system-roots` on this system, from the process environment.
///
/// # Errors
///
/// As [`system_sources`].
pub fn system_sources_here() -> Result<Vec<Source>, RootsError> {
    let var = |n: &str| std::env::var_os(n).map(|v| v.to_string_lossy().into_owned());
    system_sources(
        Os::current(),
        var("SSL_CERT_FILE").as_deref(),
        var("SSL_CERT_DIR").as_deref(),
        Path::new(""),
    )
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
        .map(|p| Source {
            path: PathBuf::from(p),
            origin: Origin::Argument,
        })
        .collect();
    if args.flag("system-roots") {
        sources.extend(system_sources_here().map_err(|e| e.failure())?);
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
    let loaded = named_sources(args).and_then(|s| load_sources(&s).map_err(|e| e.failure()));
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
