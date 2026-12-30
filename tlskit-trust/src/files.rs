//! Trust anchors read from files: a PEM bundle, one DER certificate or a directory of them, and the locations Linux
//! and the BSDs document for their bundles. `tlskit roots` and `--roots` of the command line read through this module.
//!
//! Loading fails closed and whole. A source that is missing, cannot be read, holds nothing, is too large, or holds one
//! entry that is not a certificate is an error with a stable reason code ([`Reason::code`]); there is no partial result.
//! A message names the path the caller gave and the position of the entry, never the content of a file. Nothing here
//! validates a certificate.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use tlskit_pki::{pem, summary};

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

/// Why a set of trust anchors could not be loaded. Each has one stable machine word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
    /// The system's anchors asked as files on a platform that keeps them behind an interface.
    Unavailable,
    /// None of the documented locations exists.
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
}

/// A failure to load, ready to print. The message never carries the content of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
pub struct Source {
    /// The path.
    pub path: PathBuf,
    /// Who named it.
    pub origin: Origin,
}

impl Source {
    /// A bundle or directory and who named it.
    #[must_use]
    pub fn new(path: PathBuf, origin: Origin) -> Self {
        Self { path, origin }
    }
}

/// One certificate that was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Anchor {
    /// The certificate, DER.
    pub der: Vec<u8>,
    /// The file it came from.
    pub file: PathBuf,
}

/// What one source held, for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
    let mut held = Vec::with_capacity(sources.len());
    for s in sources {
        held.push(loader.source(s)?);
    }
    if loader.anchors.is_empty() {
        return Err(RootsError::new(
            Reason::Empty,
            "no source of trust anchors was named",
        ));
    }
    Ok(Roots {
        sources: held,
        anchors: loader.anchors,
        duplicates: loader.duplicates,
    })
}

/// Loads the file or directory the caller named.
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
#[non_exhaustive]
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
#[non_exhaustive]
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

/// Decides what the system's anchors are read from, without reading them.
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
            format!(
                "no documented location of the trust anchors of {} as files is known",
                os.name()
            ),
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
            "none of the documented locations of {} exists ({})",
            os.name(),
            tried.join(", ")
        ),
    ))
}

/// The system sources of this machine, from the process environment.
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

/// Text that came from a file, made safe for a terminal and for line-oriented output: every control character (C0, DEL,
/// C1), the line and paragraph separators and the bidirectional formatting characters become `\u{XXXX}`.
#[must_use]
pub fn safe_text(text: &str) -> String {
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        let n = c as u32;
        let hostile = c.is_control()
            || matches!(n, 0x2028 | 0x2029 | 0x200e | 0x200f | 0x061c)
            || (0x202a..=0x202e).contains(&n)
            || (0x2066..=0x2069).contains(&n);
        if hostile {
            let _ = write!(s, "\\u{{{n:04x}}}");
        } else {
            s.push(c);
        }
    }
    s
}
