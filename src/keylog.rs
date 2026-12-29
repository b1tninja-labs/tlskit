//! The opt-in key log hook, for decrypting captures of test traffic (`ROADMAP.md` D40).
//!
//! **Whoever holds the logged values can read the connection.** RFC 9850 section 1.1 says key logging is for systems
//! where TLS protects only test data and MUST NOT be used in a production system. The hook is off by default: every
//! configuration has `key_log: None`, and nothing in this crate reads an environment variable or opens a file. A
//! caller that sets it names the one place the secrets go, its own [`KeyLogSink`].
//!
//! The labels are those of RFC 9850, sections 2.1 and 2.2; a line of an `SSLKEYLOGFILE` is the label, the 32 octets
//! of `ClientHello.random` and the secret, the last two in hexadecimal, separated by single spaces (section 2). The
//! sink gets the three values and writes them as it likes.
//!
//! | Engines | Labels |
//! |---|---|
//! | TLS 1.3 client and server | `CLIENT_EARLY_TRAFFIC_SECRET`, `EARLY_EXPORTER_SECRET` (early data only), `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET` |
//! | DTLS 1.3 client and server | the same without `EARLY_EXPORTER_SECRET`, which they do not derive |
//! | TLS 1.2 and DTLS 1.2 client and server | `CLIENT_RANDOM` (the main secret), for a full and a resumed handshake |
//!
//! Each value is given once, as it is derived, so a handshake that later fails has logged what it had. The secrets of
//! later `KeyUpdate` generations are not given: RFC 9850 defines no label for them. The TLS 1.0 and 1.1 engines have
//! no hook.

use alloc::sync::Arc;
use core::fmt;

/// Where a connection's secrets go, when the caller asks for them. See the module documentation before writing one.
pub trait KeyLogSink: Send + Sync {
    /// One secret of the connection whose `ClientHello.random` is `client_random`; `label` is the RFC 9850 label.
    ///
    /// Called inside the handshake: it should not block for long, and it cannot fail the connection.
    fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]);
}

/// A shared [`KeyLogSink`], as a configuration holds it. Its `Debug` names the type only and never calls the sink's.
#[derive(Clone)]
pub struct KeyLog(Arc<dyn KeyLogSink>);

impl KeyLog {
    /// Wraps the caller's sink.
    #[must_use]
    pub fn new(sink: impl KeyLogSink + 'static) -> Self {
        Self(Arc::new(sink))
    }

    pub(crate) fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]) {
        self.0.log(label, client_random, secret);
    }
}

impl fmt::Debug for KeyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyLog(..)")
    }
}

pub(crate) const CLIENT_EARLY: &str = "CLIENT_EARLY_TRAFFIC_SECRET";
pub(crate) const EARLY_EXPORTER: &str = "EARLY_EXPORTER_SECRET";
pub(crate) const CLIENT_HANDSHAKE: &str = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
pub(crate) const SERVER_HANDSHAKE: &str = "SERVER_HANDSHAKE_TRAFFIC_SECRET";
pub(crate) const CLIENT_APPLICATION: &str = "CLIENT_TRAFFIC_SECRET_0";
pub(crate) const SERVER_APPLICATION: &str = "SERVER_TRAFFIC_SECRET_0";
pub(crate) const EXPORTER: &str = "EXPORTER_SECRET";
pub(crate) const TLS12_MAIN: &str = "CLIENT_RANDOM";

/// Gives `secrets` to the sink, if there is one.
pub(crate) fn emit(
    log: Option<&KeyLog>,
    client_random: &[u8; 32],
    secrets: &[(&'static str, &[u8])],
) {
    if let Some(log) = log {
        for (label, secret) in secrets {
            log.log(label, client_random, secret);
        }
    }
}
