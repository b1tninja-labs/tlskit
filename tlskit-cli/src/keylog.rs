//! The key-log file of `--keylog`, in the `SSLKEYLOGFILE` format of RFC 9850 (section 2): one line
//! `LABEL <client_random hex> <secret hex>` per secret, three fields separated by single spaces, appended as the
//! handshake derives each one. The secrets come from the core's opt-in hook ([`tlskit::keylog`]), which also names
//! the labels. This is the only place the CLI writes a secret, and only to the file the user named. **For test
//! traffic only** (RFC 9850 section 1.1: whoever holds the file can read the connection).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tlskit::keylog::{KeyLog, KeyLogSink};

use crate::json::Json;
use crate::names::hex;
use crate::out::Out;

/// One line of the file.
#[must_use]
pub fn line(label: &str, random: &[u8; 32], secret: &[u8]) -> String {
    format!("{label} {} {}", hex(random), hex(secret))
}

#[derive(Debug, Default)]
struct Outcome {
    lines: usize,
    error: Option<String>,
}

#[derive(Debug)]
struct Shared {
    path: PathBuf,
    outcome: Mutex<Outcome>,
}

impl KeyLogSink for Sink {
    fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]) {
        let written = append(&self.0.path, &[line(label, client_random, secret)]);
        let mut o = self
            .0
            .outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match written {
            Ok(()) => o.lines += 1,
            Err(e) => o.error = Some(e.to_string()),
        }
    }
}

struct Sink(Arc<Shared>);

/// The file named by `--keylog`: the hook to give the engines, and what became of the writes.
#[derive(Clone, Debug)]
pub struct KeyLogFile(Arc<Shared>);

impl KeyLogFile {
    /// Nothing is opened until a secret arrives.
    #[must_use]
    pub fn new(path: &str) -> Self {
        Self(Arc::new(Shared {
            path: PathBuf::from(path),
            outcome: Mutex::default(),
        }))
    }

    /// The hook for a configuration's `key_log`.
    #[must_use]
    pub fn hook(&self) -> KeyLog {
        KeyLog::new(Sink(Arc::clone(&self.0)))
    }

    /// Says what was written, or why it could not be. After a failed handshake, `quiet_if_empty` keeps the report to
    /// the cases where there is something to say.
    pub(crate) fn report(&self, out: &Out, quiet_if_empty: bool) {
        let path = self.0.path.display();
        let o = self
            .0
            .outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = &o.error {
            out.warn(&format!("--keylog: cannot write {path}: {e}"));
        } else if o.lines > 0 || !quiet_if_empty {
            out.info(&format!(
                "  keylog       {} line(s) appended to {path}",
                o.lines
            ));
            out.event(&Json::obj(vec![
                ("event", Json::str("keylog")),
                ("lines", Json::UInt(o.lines as u64)),
            ]));
        }
    }
}

/// Appends `lines` to the file at `path`, created with mode 0600 where the platform has modes. A file that is already
/// there with access for group or others is first narrowed to 0600; where that is refused (another owner's file)
/// nothing is written. On Windows the file has the access rules of its directory.
///
/// # Errors
///
/// The file cannot be opened or written.
pub fn append(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f.metadata()?;
        if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    f.write_all(text.as_bytes())?;
    f.flush()
}
