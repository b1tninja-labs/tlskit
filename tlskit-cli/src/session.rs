//! The `--session-file` format: a small first-party text file holding one resumable session.
//!
//! ```text
//! tlskit-session 1
//! version 1.3
//! server example.test
//! suite 0x1301
//! hash sha256
//! identity <hex>
//! psk <hex>
//! lifetime 7200
//! age_add 305419896
//! received_unix_ms 1700000000000
//! ```
//!
//! A TLS 1.2 session has `version 1.2`, `server`, `suite`, `session_id`, `main_secret`, `ems`, `created_unix_ms` and
//! an optional `ticket`. Either has an optional `trust` line: how the server was authenticated when the session was made
//! (`crate::trust::Trust::session_context`). The CLI resumes only a session whose line matches the run.
//!
//! The file holds secrets (the PSK or the main secret): it is written as a new file, with mode 0600 where the platform
//! has modes, and renamed over the old one, so an existing file's permissions and links are not inherited. On Windows
//! the file gets the access rules of its directory. `Debug` of a stored session redacts the secrets, and they are wiped
//! when it is dropped. A TLS 1.3 ticket is single use, so the CLI replaces the file with the ticket of the connection
//! it just made (or removes it).

use std::fmt;
use std::path::{Path, PathBuf};

use tlskit::ct;

use crate::names::unhex;

/// The largest session file read.
pub const MAX_FILE: u64 = 64 * 1024;

/// A stored session.
#[derive(Clone, PartialEq, Eq)]
pub enum Stored {
    /// A TLS 1.3 ticket with its PSK.
    Tls13 {
        /// The server name the ticket was issued for.
        server: String,
        /// The cipher suite code point.
        suite: u16,
        /// `true` for a SHA-384 suite, `false` for SHA-256.
        sha384: bool,
        /// The ticket (PSK identity).
        identity: Vec<u8>,
        /// The PSK.
        psk: Vec<u8>,
        /// The usable lifetime in seconds.
        lifetime_secs: u32,
        /// `ticket_age_add`.
        age_add: u32,
        /// When the ticket was received, Unix milliseconds.
        received_unix_ms: u64,
    },
    /// A TLS 1.2 session.
    Tls12 {
        /// The server name.
        server: String,
        /// The cipher suite code point.
        suite: u16,
        /// The session id (0 to 32 octets).
        session_id: Vec<u8>,
        /// The 48-octet main secret.
        main_secret: Vec<u8>,
        /// Whether the session used the extended main secret.
        ems: bool,
        /// When the session was created, Unix milliseconds.
        created_unix_ms: u64,
        /// The session ticket, if the server issued one.
        ticket: Option<Vec<u8>>,
    },
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls13 { server, suite, .. } => {
                write!(
                    f,
                    "Stored::Tls13({server}, 0x{suite:04x}, secrets redacted)"
                )
            }
            Self::Tls12 { server, suite, .. } => {
                write!(
                    f,
                    "Stored::Tls12({server}, 0x{suite:04x}, secrets redacted)"
                )
            }
        }
    }
}

impl Drop for Stored {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Appends `key <hex of value>` to `s` without a temporary `String` that would keep a copy of a secret.
fn hex_line(s: &mut String, key: &str, value: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    s.push_str(key);
    s.push(' ');
    for b in value {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    s.push('\n');
}

impl Stored {
    /// Overwrites the secrets (the PSK or the main secret, and a ticket's identity) with zeros. Also done on drop.
    pub fn wipe(&mut self) {
        match self {
            Self::Tls13 { identity, psk, .. } => {
                ct::zeroize(identity);
                ct::zeroize(psk);
            }
            Self::Tls12 {
                main_secret,
                ticket,
                ..
            } => {
                ct::zeroize(main_secret);
                if let Some(t) = ticket {
                    ct::zeroize(t);
                }
            }
        }
    }

    /// The server name the session belongs to.
    #[must_use]
    pub fn server(&self) -> &str {
        match self {
            Self::Tls13 { server, .. } | Self::Tls12 { server, .. } => server,
        }
    }

    /// The text of the file.
    #[must_use]
    pub fn to_text(&self) -> String {
        let secrets = match self {
            Self::Tls13 { identity, psk, .. } => identity.len() + psk.len(),
            Self::Tls12 {
                session_id,
                main_secret,
                ticket,
                ..
            } => session_id.len() + main_secret.len() + ticket.as_ref().map_or(0, Vec::len),
        };
        // Large enough for the whole text, so that no reallocation leaves a copy behind.
        let mut s = String::with_capacity(2 * secrets + self.server().len() + 512);
        s.push_str("tlskit-session 1\n");
        match self {
            Self::Tls13 {
                server,
                suite,
                sha384,
                identity,
                psk,
                lifetime_secs,
                age_add,
                received_unix_ms,
            } => {
                s.push_str("version 1.3\n");
                s.push_str(&format!("server {server}\n"));
                s.push_str(&format!("suite 0x{suite:04x}\n"));
                s.push_str(&format!(
                    "hash {}\n",
                    if *sha384 { "sha384" } else { "sha256" }
                ));
                hex_line(&mut s, "identity", identity);
                hex_line(&mut s, "psk", psk);
                s.push_str(&format!("lifetime {lifetime_secs}\n"));
                s.push_str(&format!("age_add {age_add}\n"));
                s.push_str(&format!("received_unix_ms {received_unix_ms}\n"));
            }
            Self::Tls12 {
                server,
                suite,
                session_id,
                main_secret,
                ems,
                created_unix_ms,
                ticket,
            } => {
                s.push_str("version 1.2\n");
                s.push_str(&format!("server {server}\n"));
                s.push_str(&format!("suite 0x{suite:04x}\n"));
                hex_line(&mut s, "session_id", session_id);
                hex_line(&mut s, "main_secret", main_secret);
                s.push_str(&format!("ems {}\n", u8::from(*ems)));
                s.push_str(&format!("created_unix_ms {created_unix_ms}\n"));
                if let Some(t) = ticket {
                    hex_line(&mut s, "ticket", t);
                }
            }
        }
        s
    }

    /// Parses the text of a session file. Strict: the header, every key at most once, no unknown key, every value
    /// well formed, every required key present.
    ///
    /// # Errors
    ///
    /// A message naming the first problem.
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_with_trust(text).map(|(s, _)| s)
    }

    /// As [`Stored::parse`], with the `trust` line, if there is one.
    ///
    /// # Errors
    ///
    /// As [`Stored::parse`].
    pub fn parse_with_trust(text: &str) -> Result<(Self, Option<String>), String> {
        let mut lines = text.lines();
        if lines.next() != Some("tlskit-session 1") {
            return Err("not a tlskit session file (first line must be `tlskit-session 1`)".into());
        }
        let mut kv: Vec<(&str, &str)> = Vec::new();
        for l in lines {
            if l.is_empty() {
                continue;
            }
            let (k, v) = l
                .split_once(' ')
                .ok_or_else(|| format!("malformed line `{l}`"))?;
            if kv.iter().any(|(k2, _)| *k2 == k) {
                return Err(format!("`{k}` given twice"));
            }
            kv.push((k, v));
        }
        let trust = kv
            .iter()
            .position(|(k, _)| *k == "trust")
            .map(|i| kv.remove(i).1.to_owned());
        let get = |k: &str| kv.iter().find(|(k2, _)| *k2 == k).map(|(_, v)| *v);
        let need = |k: &str| get(k).ok_or_else(|| format!("missing `{k}`"));
        let num = |k: &str| -> Result<u64, String> {
            need(k)?
                .parse::<u64>()
                .map_err(|_| format!("`{k}` is not a number"))
        };
        let bytes = |k: &str| -> Result<Vec<u8>, String> {
            unhex(need(k)?).ok_or_else(|| format!("`{k}` is not hex"))
        };
        let suite = {
            let v = need("suite")?;
            v.strip_prefix("0x")
                .and_then(|h| u16::from_str_radix(h, 16).ok())
                .ok_or("`suite` is not 0xNNNN")?
        };
        let server = need("server")?.to_owned();
        let allowed: &[&str];
        let out = match need("version")? {
            "1.3" => {
                allowed = &[
                    "version",
                    "server",
                    "suite",
                    "hash",
                    "identity",
                    "psk",
                    "lifetime",
                    "age_add",
                    "received_unix_ms",
                ];
                let sha384 = match need("hash")? {
                    "sha256" => false,
                    "sha384" => true,
                    _ => return Err("`hash` must be sha256 or sha384".into()),
                };
                let psk = bytes("psk")?;
                if psk.len() != if sha384 { 48 } else { 32 } {
                    return Err("`psk` length does not match `hash`".into());
                }
                let identity = bytes("identity")?;
                if identity.is_empty() || identity.len() > 0xffff {
                    return Err("`identity` must be 1 to 65535 octets".into());
                }
                Self::Tls13 {
                    server,
                    suite,
                    sha384,
                    identity,
                    psk,
                    lifetime_secs: u32::try_from(num("lifetime")?)
                        .map_err(|_| "`lifetime` too large")?,
                    age_add: u32::try_from(num("age_add")?).map_err(|_| "`age_add` too large")?,
                    received_unix_ms: num("received_unix_ms")?,
                }
            }
            "1.2" => {
                allowed = &[
                    "version",
                    "server",
                    "suite",
                    "session_id",
                    "main_secret",
                    "ems",
                    "created_unix_ms",
                    "ticket",
                ];
                let session_id = bytes("session_id")?;
                if session_id.len() > 32 {
                    return Err("`session_id` is longer than 32 octets".into());
                }
                let main_secret = bytes("main_secret")?;
                if main_secret.len() != 48 {
                    return Err("`main_secret` must be 48 octets".into());
                }
                let ems = match need("ems")? {
                    "1" => true,
                    "0" => false,
                    _ => return Err("`ems` must be 0 or 1".into()),
                };
                let ticket = match get("ticket") {
                    Some(t) => {
                        let t = unhex(t).ok_or("`ticket` is not hex")?;
                        if t.is_empty() || t.len() > 0xffff {
                            return Err("`ticket` must be 1 to 65535 octets".into());
                        }
                        Some(t)
                    }
                    None => None,
                };
                Self::Tls12 {
                    server,
                    suite,
                    session_id,
                    main_secret,
                    ems,
                    created_unix_ms: num("created_unix_ms")?,
                    ticket,
                }
            }
            _ => return Err("`version` must be 1.2 or 1.3".into()),
        };
        if let Some((k, _)) = kv.iter().find(|(k, _)| !allowed.contains(k)) {
            return Err(format!("unknown key `{k}`"));
        }
        Ok((out, trust))
    }
}

/// Reads the session file; `Ok(None)` when the file does not exist.
///
/// # Errors
///
/// The file cannot be read, is larger than [`MAX_FILE`], or does not parse.
pub fn read(path: &Path) -> Result<Option<Stored>, String> {
    read_with_trust(path).map(|r| r.map(|(s, _)| s))
}

/// As [`read`], with the file's `trust` line.
///
/// # Errors
///
/// As [`read`].
pub fn read_with_trust(path: &Path) -> Result<Option<(Stored, Option<String>)>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.len() > MAX_FILE {
        return Err(format!("{}: larger than {MAX_FILE} octets", path.display()));
    }
    let mut text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let parsed = core::str::from_utf8(&text)
        .map_err(|_| "not UTF-8 text".to_owned())
        .and_then(Stored::parse_with_trust);
    ct::zeroize(&mut text);
    parsed
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes the session file (replacing it) without a `trust` line, so the CLI will not resume it.
///
/// # Errors
///
/// As [`write_with_trust`].
pub fn write(path: &Path, s: &Stored) -> std::io::Result<()> {
    write_with_trust(path, s, None)
}

/// A name beside `path` for the new file.
fn sibling(path: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}-{nanos}.tmp", std::process::id()));
    PathBuf::from(name)
}

/// Writes the session file: a new file beside `path`, created with mode 0600 where the platform has modes, renamed
/// over `path`.
///
/// # Errors
///
/// `path` names something other than a file (a directory, a device), or the file cannot be written or renamed.
pub fn write_with_trust(path: &Path, s: &Stored, trust: Option<&str>) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut text = s.to_text();
    if let Some(t) = trust {
        text.push_str("trust ");
        text.push_str(t);
        text.push('\n');
    }
    let mut text = text.into_bytes();
    let new = sibling(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = opts.open(&new).and_then(|mut f| {
        let r = f
            .write_all(&text)
            .and_then(|()| f.sync_all())
            .and_then(|()| {
                drop(f);
                std::fs::rename(&new, path)
            });
        if r.is_err() {
            let _ = std::fs::remove_file(&new);
        }
        r
    });
    ct::zeroize(&mut text);
    written
}
