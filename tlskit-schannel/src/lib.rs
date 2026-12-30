//! A TLS client that **Windows Schannel** runs, chosen explicitly, moving octets as `tlskit`'s own engines do: the
//! caller owns the socket, passes what arrives to `Client::read_tls` and sends what `Client::take_output` returns.
//! `tlskit`'s native engines stay the default; nothing uses this crate unless a consumer names it.
//!
//! `Client` exists on Windows only. On other systems this crate holds the configuration types and nothing else.
//!
//! # Trust
//!
//! The caller says who decides, and there is no default ([`Trust`]):
//!
//! * [`Trust::Platform`]: Schannel validates the server's certificate chain and name by the platform's defaults.
//! * [`Trust::Caller`]: Schannel is told not to validate (`SCH_CRED_MANUAL_CRED_VALIDATION`), and a [`Verifier`] the
//!   caller implements is given the chain. **The whole decision is then the verifier's**: chain, name, dates and
//!   revocation. Nothing is sent or returned as application data until it has accepted.
//!
//! # What it does not do
//!
//! No server, no DTLS, no TLS 1.0 or 1.1, no client certificate (a server that requires one ends the connection), no ALPN, no session or key
//! export, no renegotiation, no certificate revocation setting beyond Schannel's default, no keys held by CNG.
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(windows)]
//! # fn f() -> Result<(), Box<dyn std::error::Error>> {
//! use std::io::{Read, Write};
//! use tlskit_schannel::{Client, Config, Trust};
//!
//! let mut socket = std::net::TcpStream::connect("example.com:443")?;
//! let mut tls = Client::new(&Config::new("example.com", Trust::Platform)?)?;
//! let mut buffer = [0; 16 * 1024];
//! while !tls.is_established() {
//!     socket.write_all(&tls.take_output())?;
//!     let n = socket.read(&mut buffer)?;
//!     if n == 0 {
//!         tls.read_eof()?;
//!         break;
//!     }
//!     tls.read_tls(&buffer[..n])?;
//! }
//! tls.write(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
//! socket.write_all(&tls.take_output())?;
//! # Ok(())
//! # }
//! ```

// Library code returns an error where it could panic (ROADMAP.md D40). Unit tests, tests and examples may panic.
#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(windows)]
mod client;
#[cfg(windows)]
mod windows;

use std::fmt;
use std::sync::Arc;

#[cfg(windows)]
pub use client::Client;

/// Judges a server's certificates under [`Trust::Caller`].
pub trait Verifier: Send + Sync {
    /// Whether to trust the server: `server_name` is the name the client asked for, `leaf` the server's certificate
    /// in DER, `others` the further certificates it sent, in no particular order. Returning `false` ends the
    /// connection. Schannel has checked that the server holds the key of `leaf`; **nothing else has been checked**.
    fn accepts(&self, server_name: &str, leaf: &[u8], others: &[Vec<u8>]) -> bool;
}

/// Who decides whether the server is trusted. There is no default.
#[derive(Clone)]
#[non_exhaustive]
pub enum Trust {
    /// Schannel validates the chain and the server name against the Windows trust stores.
    Platform,
    /// The caller's verifier decides alone; Schannel validates nothing.
    Caller(Arc<dyn Verifier>),
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Platform => "Platform",
            Self::Caller(_) => "Caller(..)",
        })
    }
}

/// The protocol versions offered. TLS 1.0 and 1.1 cannot be asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Versions {
    /// TLS 1.2 and, where this Windows build has it, TLS 1.3.
    #[default]
    Tls12AndTls13,
    /// TLS 1.2 alone.
    Tls12,
    /// TLS 1.3 alone. On a Windows build without it (before Windows 11 and Server 2022) the handshake fails.
    Tls13,
}

/// What a client is configured with.
#[derive(Clone, Debug)]
// Only the Windows client reads the fields.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Config {
    server_name: String,
    trust: Trust,
    versions: Versions,
}

impl Config {
    /// A configuration for the server `server_name` (a DNS name or an address, as the certificate names it), which is
    /// also what Schannel sends as the server name indication.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidServerName`] for an empty name, one over 255 octets, or one with anything but ASCII letters,
    /// digits, `.`, `-`, `_` and `:`.
    pub fn new(server_name: &str, trust: Trust) -> Result<Self, Error> {
        let fits = |b: u8| b.is_ascii_alphanumeric() || b".-_:".contains(&b);
        if server_name.is_empty() || server_name.len() > 255 || !server_name.bytes().all(fits) {
            return Err(Error::InvalidServerName);
        }
        Ok(Self {
            server_name: server_name.to_owned(),
            trust,
            versions: Versions::default(),
        })
    }

    /// Offers only `versions`.
    #[must_use]
    pub fn with_versions(mut self, versions: Versions) -> Self {
        self.versions = versions;
        self
    }
}

/// Why a connection could not be made or has ended. No variant carries input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The server name is not one [`Config::new`] takes.
    InvalidServerName,
    /// A platform call failed: under [`Trust::Platform`] this is also how an untrusted certificate or a wrong name
    /// arrives.
    Platform {
        /// The function.
        what: &'static str,
        /// Its `SECURITY_STATUS`.
        status: i32,
    },
    /// The [`Verifier`] refused the server.
    Refused,
    /// The server asked to renegotiate, which this crate does not do.
    Renegotiation,
    /// What Schannel negotiated is not what was asked for.
    Unmet(&'static str),
    /// The transport ended without a `close_notify`.
    Truncated,
    /// More input is waiting on one message than this crate holds.
    TooMuchInput,
    /// The handshake is not complete.
    NotEstablished,
    /// The connection has failed or this side has closed it.
    Closed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidServerName => f.write_str("not a server name"),
            Self::Platform { what, status } => {
                write!(f, "{what} failed with status 0x{status:08X}")
            }
            Self::Refused => f.write_str("the verifier refused the server"),
            Self::Renegotiation => f.write_str("the server asked to renegotiate"),
            Self::Unmet(what) => write!(f, "the connection lacks {what}"),
            Self::Truncated => f.write_str("the transport ended without a close_notify"),
            Self::TooMuchInput => f.write_str("too much input for one message"),
            Self::NotEstablished => f.write_str("the handshake is not complete"),
            Self::Closed => f.write_str("the connection is closed"),
        }
    }
}

impl std::error::Error for Error {}
