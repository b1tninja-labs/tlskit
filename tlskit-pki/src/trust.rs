//! The operating system's trust anchors, loaded only when the caller asks ([`load`]), as
//! [`TrustAnchors`].
//!
//! This module is behind the feature `system-trust` of `tlskit-pki`, off by default (`ROADMAP.md` D42; until 2026-12-31 it
//! was the crate `tlskit-trust`). With the feature off, the crate forbids `unsafe`; with it on, `unsafe` is in the
//! modules `windows` and `macos` only.
//!
//! | [`Store`] | Read through | [`Purpose`] |
//! |---|---|---|
//! | [`Store::WindowsCurrentUser`], [`Store::WindowsLocalMachine`] | the `Root` system store, without what the `Disallowed` stores, the certificate's properties or the platform's chain check refuse | both |
//! | [`Store::MacOs`] | `SecTrustCopyAnchorCertificates`, without what user or administrator trust settings restrict | server authentication |
//! | [`Store::Files`] | the documented bundle or directory of Linux and the BSDs ([`files`]) | server authentication |
//!
//! **This module loads; it validates nothing.** The certificate stores are only read: no certificate or setting is added,
//! removed or changed. Loading fails closed: a store that cannot be read, or in which nothing usable is left, is an
//! [`Error`]. What was left out is counted ([`Excluded`]), so that a smaller set is never silent.
//!
//! # What an anchor set cannot carry
//!
//! A root a platform trusts only for some uses, dates or names is loaded only if it is allowed for the [`Purpose`]
//! asked for and has no date or name condition. So the set is smaller than the platform's own. It is a snapshot: what
//! the platform distrusts later, or only when it meets a certificate (roots fetched on demand, revocation), is not in
//! it. On macOS, roots added by the user or an administrator are not loaded.
//!
//! **The macOS module has not been compiled for or run on macOS by its authors**; the weekly `platforms` workflow is
//! what runs it.
//!
//! # Example
//!
//! ```no_run
//! use tlskit_pki::chain::ChainAuthenticator;
//! use tlskit_pki::trust::{Purpose, Store, load};
//!
//! # fn f(now: i64) -> Result<(), tlskit_pki::trust::Error> {
//! let system = load(Store::WindowsLocalMachine, Purpose::ServerAuth)?;
//! let auth = ChainAuthenticator::new(system.anchors, now);
//! # let _ = auth;
//! # Ok(())
//! # }
//! ```

pub mod files;
pub mod select;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

use std::fmt;
use std::path::Path;

use crate::chain::TrustAnchors;

pub use select::Excluded;

/// Where the anchors are read from. The caller says; there is no default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Store {
    /// Windows: the current user's view of the `Root` store, which includes the machine's.
    WindowsCurrentUser,
    /// Windows: the local machine's `Root` store.
    WindowsLocalMachine,
    /// macOS: the system's anchor certificates.
    MacOs,
    /// Linux and the BSDs: the documented bundle or directory, or what `SSL_CERT_FILE` and `SSL_CERT_DIR` name when
    /// either is set ([`files::system_sources`]).
    Files,
}

/// What the anchors are wanted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Purpose {
    /// Authenticating a server.
    ServerAuth,
    /// Authenticating a client. Only the Windows stores record it; elsewhere it is [`Error::Unavailable`].
    ClientAuth,
}

/// The anchors and how they were arrived at.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SystemAnchors {
    /// The anchors.
    pub anchors: TrustAnchors,
    /// What was read: the store, or the files.
    pub source: String,
    /// What was read there and left out.
    pub excluded: Excluded,
}

/// Why no anchors were loaded.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// This store or purpose does not exist on this system.
    Unavailable,
    /// A platform call failed.
    Platform {
        /// The function.
        what: &'static str,
        /// Its status, or the system's error number.
        code: i64,
    },
    /// Nothing usable is left.
    Empty,
    /// The files did not load.
    Files(files::RootsError),
    /// The certificates were not taken as anchors.
    Pki(crate::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => {
                f.write_str("this trust store or purpose is not available on this system")
            }
            Self::Platform { what, code } => write!(f, "{what} failed with status {code}"),
            Self::Empty => f.write_str("no usable trust anchor in the store"),
            Self::Files(e) => e.fmt(f),
            Self::Pki(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<files::RootsError> for Error {
    fn from(e: files::RootsError) -> Self {
        Self::Files(e)
    }
}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        Self::Pki(e)
    }
}

/// Reads the anchors of `store` for `purpose`.
///
/// # Errors
///
/// [`Error`]: the store is not of this system, cannot be read, or has nothing usable.
pub fn load(store: Store, purpose: Purpose) -> Result<SystemAnchors, Error> {
    match store {
        #[cfg(windows)]
        Store::WindowsCurrentUser => windows::load(windows::Location::CurrentUser, purpose),
        #[cfg(windows)]
        Store::WindowsLocalMachine => windows::load(windows::Location::LocalMachine, purpose),
        #[cfg(target_os = "macos")]
        Store::MacOs => macos::load(purpose),
        Store::Files => {
            let var = |n: &str| std::env::var_os(n).map(|v| v.to_string_lossy().into_owned());
            load_files(
                files::Os::current(),
                var("SSL_CERT_FILE").as_deref(),
                var("SSL_CERT_DIR").as_deref(),
                Path::new(""),
                purpose,
            )
        }
        _ => Err(Error::Unavailable),
    }
}

/// [`Store::Files`] with the system, the environment and the root of the file system given (`root` is empty outside
/// tests).
///
/// # Errors
///
/// [`Error::Unavailable`] for client authentication (a bundle does not say what its certificates are for), and
/// [`Error::Files`] as [`files::system_sources`] and [`files::load_sources`].
pub fn load_files(
    os: files::Os,
    env_file: Option<&str>,
    env_dir: Option<&str>,
    root: &Path,
    purpose: Purpose,
) -> Result<SystemAnchors, Error> {
    if purpose != Purpose::ServerAuth {
        return Err(Error::Unavailable);
    }
    let sources = files::system_sources(os, env_file, env_dir, root)?;
    let roots = files::load_sources(&sources)?;
    let source = roots
        .sources
        .iter()
        .map(|l| {
            format!(
                "{} ({})",
                files::safe_text(&l.source.path.to_string_lossy()),
                l.source.origin.phrase()
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let excluded = Excluded {
        duplicates: roots.duplicates,
        ..Excluded::default()
    };
    Ok(SystemAnchors {
        anchors: TrustAnchors::from_der(roots.anchors.into_iter().map(|a| a.der))?,
        source,
        excluded,
    })
}
