//! TLS 1.3 session resumption and the exporter for the client engine: the pieces of [`crate::tls13::Handshake`] that
//! deal with tickets (RFC 9846 sections 4.3.11, 4.7.1 and 7.1) and with `export_keying_material` (section 7.5).
//!
//! The engine keeps one [`ResumeState`]. It does nothing until the caller opts in with a [`ResumeConfig`]: without
//! one, no `pre_shared_key` is offered and a `NewSessionTicket` is checked and dropped. With one:
//!
//! * a ticket the caller took out of a [`SessionStore`] is offered as the only PSK, with `psk_dhe_ke` as the only
//!   mode (`psk_ke` is never offered, so the server must send a `key_share` too), the obfuscated ticket age and the
//!   binder over the truncated ClientHello; `early_data` is never sent (decision D5);
//! * after a HelloRetryRequest the binder is recomputed over
//!   `ClientHello1 (as message_hash), HelloRetryRequest, Truncate(ClientHello2)` (section 4.3.11.2), the ticket age is
//!   recomputed and a PSK whose hash differs from the one the server chose is dropped (section 4.2.2);
//! * a ServerHello without `pre_shared_key` is an ordinary full handshake (the ticket is spent either way);
//! * received `NewSessionTicket` messages become [`Ticket13`] values the caller moves into its store.
#![allow(clippy::doc_markdown)]

use alloc::vec::Vec;

use crate::error::{Alert, Error, Result};
use crate::exporter::Tls13Exporter;
use crate::resume::{
    KdfHash, NewSessionTicket, OfferedPsks, PskIdentity, SessionStore, Ticket13, psk_binder,
};
use crate::sha2::{Sha256, Sha384};
use crate::tls13::{CipherSuite, ClientExtension, Config};
use crate::tls13_keys::HashAlg;
use crate::tls13_msg::ht;

/// How many received tickets one connection keeps; the server may send many and a hostile one must not grow memory.
const MAX_KEPT_TICKETS: usize = 8;

/// What the caller decides about resumption for one connection (off unless this is given).
#[derive(Debug)]
pub struct ResumeConfig {
    /// The ticket to offer, moved out of a [`SessionStore`] (a TLS 1.3 ticket is single use). Its server name must
    /// equal [`Config::server_name`].
    pub ticket: Option<Ticket13>,
    /// The caller's clock in milliseconds: the ticket age is measured against it, and received tickets are stamped
    /// with it (see `Handshake::set_time_ms`).
    pub now_ms: u64,
    /// Keep the `NewSessionTicket` messages the server sends, for [`Handshake::take_tickets`].
    ///
    /// [`Handshake::take_tickets`]: crate::tls13::Handshake::take_tickets
    pub store_tickets: bool,
}

impl ResumeConfig {
    /// Resumption off: no ticket offered, none kept.
    #[must_use]
    pub const fn off() -> Self {
        Self {
            ticket: None,
            now_ms: 0,
            store_tickets: false,
        }
    }

    /// Offers the ticket `store` holds for `server_name` (if any, unexpired at `now_ms`; it is removed from the
    /// store) and keeps the tickets this connection receives.
    pub fn from_store(store: &mut dyn SessionStore, server_name: &str, now_ms: u64) -> Self {
        Self {
            ticket: store.take(server_name, now_ms),
            now_ms,
            store_tickets: true,
        }
    }
}

/// The resumption state of one client connection.
#[derive(Default)]
pub(crate) struct ResumeState {
    store_tickets: bool,
    now_ms: u64,
    /// The ticket still available to offer (spent when the ServerHello arrives).
    offer: Option<Ticket13>,
    /// `message_hash(ClientHello1) || HelloRetryRequest`, the binder transcript prefix of ClientHello2.
    prefix: Vec<u8>,
    /// The latest ClientHello carries a `pre_shared_key`.
    sent: bool,
    /// The server accepted the PSK.
    resumed: bool,
    tickets: Vec<Ticket13>,
}

const fn kdf(alg: HashAlg) -> KdfHash {
    match alg {
        HashAlg::Sha256 => KdfHash::Sha256,
        HashAlg::Sha384 => KdfHash::Sha384,
    }
}

const fn alg_of(h: KdfHash) -> HashAlg {
    match h {
        KdfHash::Sha256 => HashAlg::Sha256,
        KdfHash::Sha384 => HashAlg::Sha384,
    }
}

impl ResumeState {
    /// Validates `rc` against the configuration and keeps what the engine needs.
    ///
    /// A ticket whose KDF hash no offered cipher suite has is dropped (nothing could be negotiated with it).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the ticket is for another server name, when the configuration lists `psk_ke`, or when
    /// `psk_key_exchange_modes` is listed without `psk_dhe_ke`.
    pub(crate) fn new(rc: ResumeConfig, cfg: &Config) -> Result<Self> {
        let mut st = Self {
            store_tickets: rc.store_tickets,
            now_ms: rc.now_ms,
            ..Self::default()
        };
        let Some(ticket) = rc.ticket else {
            return Ok(st);
        };
        let name = cfg
            .server_name
            .as_deref()
            .ok_or(Error::Invalid("resumption needs a server name"))?;
        if !ticket.server_name().eq_ignore_ascii_case(name) {
            return Err(Error::Invalid("ticket is for another server name"));
        }
        for e in &cfg.extensions {
            if matches!(e, ClientExtension::PskKeyExchangeModes(m) if m.contains(&0) || !m.contains(&1))
            {
                return Err(Error::Invalid(
                    "only psk_dhe_ke may be offered with a resumption ticket",
                ));
            }
        }
        let usable = cfg
            .cipher_suites
            .iter()
            .filter_map(|s| s.hash())
            .any(|h| kdf(h) == ticket.hash());
        if usable {
            st.offer = Some(ticket);
        }
        Ok(st)
    }

    /// True when the configuration needs a `psk_key_exchange_modes` entry added (a ticket is offered and the caller
    /// listed none).
    pub(crate) fn wants_modes(&self, cfg: &Config) -> bool {
        self.offer.is_some()
            && !cfg
                .extensions
                .iter()
                .any(|e| matches!(e, ClientExtension::PskKeyExchangeModes(_)))
    }

    pub(crate) fn set_time_ms(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    pub(crate) const fn resumed(&self) -> bool {
        self.resumed
    }

    pub(crate) fn take_tickets(&mut self) -> Vec<Ticket13> {
        core::mem::take(&mut self.tickets)
    }

    /// The binder transcript prefix after a HelloRetryRequest: the `message_hash` message built from the digest of
    /// ClientHello1 under the hash the server chose, then the HelloRetryRequest (section 4.1, 4.3.11.2).
    pub(crate) fn set_retry_prefix(&mut self, h1: &[u8], hrr: &[u8]) -> Result<()> {
        let len = u8::try_from(h1.len()).map_err(|_| Error::TooLong("hash"))?;
        let mut p = Vec::with_capacity(4 + h1.len() + hrr.len());
        p.extend_from_slice(&[ht::MESSAGE_HASH, 0, 0, len]);
        p.extend_from_slice(h1);
        p.extend_from_slice(hrr);
        self.prefix = p;
        Ok(())
    }

    /// The `pre_shared_key` extension for the ClientHello being built, with zeroed binders, or `None` when no PSK is
    /// offered (none given, spent, expired, or incompatible with the hash a HelloRetryRequest chose).
    pub(crate) fn offered_psks(&mut self, retry_hash: Option<HashAlg>) -> Option<OfferedPsks> {
        self.sent = false;
        let t = self.offer.as_ref()?;
        if retry_hash.is_some_and(|h| kdf(h) != t.hash()) {
            // Section 4.2.2: remove PSKs that are incompatible with the server's cipher suite.
            return None;
        }
        // A ticket that expired between the two ClientHellos cannot be offered (section 4.3.11.1).
        let age = t.obfuscated_age(self.now_ms).ok()?;
        let id = PskIdentity {
            identity: t.identity(),
            obfuscated_age: age,
        };
        let offer = OfferedPsks::encode(&[id], &[alg_of(t.hash()).len()]).ok()?;
        self.sent = true;
        Some(offer)
    }

    /// Computes the binder over the truncated ClientHello and writes it into the tail of `msg` (the whole ClientHello
    /// message, `offer` as its last extension).
    pub(crate) fn finish_binder(&self, msg: &mut [u8], mut offer: OfferedPsks) -> Result<()> {
        let t = self.offer.as_ref().ok_or(Error::Invalid("no ticket"))?;
        let cut = msg
            .len()
            .checked_sub(offer.binders_wire_len())
            .ok_or(Error::Invalid("binders longer than the message"))?;
        let truncated = &msg[..cut];
        let binder = match t.hash() {
            KdfHash::Sha256 => psk_binder::<Sha256>(t.psk(), &self.prefix, truncated)?,
            KdfHash::Sha384 => psk_binder::<Sha384>(t.psk(), &self.prefix, truncated)?,
        };
        offer.set_binders(&[binder.as_bytes()])?;
        let tail = &offer.as_bytes()[offer.binders_offset()..];
        msg[cut..].copy_from_slice(tail);
        Ok(())
    }

    /// Processes the ServerHello `pre_shared_key` (`selected_identity`, or `None` when absent) once the suite hash is
    /// known. Returns the PSK to put in the Early Secret when the server accepted it.
    ///
    /// The ticket is spent here whatever the outcome.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` for a selection when no PSK was offered in the latest ClientHello, an out-of-range
    /// identity, a suite with another hash, or a missing `key_share` (RFC 9846 section 4.3.11).
    pub(crate) fn on_server_hello(
        &mut self,
        selected: Option<u16>,
        suite_alg: HashAlg,
        key_share_present: bool,
    ) -> Result<Option<Ticket13>> {
        let offered = self.sent;
        self.sent = false;
        let ticket = self.offer.take();
        let Some(sel) = selected else {
            return Ok(None);
        };
        let Some(ticket) = ticket.filter(|_| offered) else {
            return Err(Error::Alert(Alert::IllegalParameter));
        };
        // Only psk_dhe_ke is offered, so a key_share is required.
        crate::resume::check_selected_identity(
            sel,
            &[ticket.hash()],
            kdf(suite_alg),
            true,
            key_share_present,
        )?;
        self.resumed = true;
        Ok(Some(ticket))
    }

    /// Handles a `NewSessionTicket` received on an established connection.
    ///
    /// The message is always decoded (malformed is `decode_error`); the ticket is kept only when the caller asked for
    /// that and the connection knows its server name.
    pub(crate) fn on_new_session_ticket(
        &mut self,
        body: &[u8],
        resumption_secret: Option<&[u8]>,
        alg: Option<HashAlg>,
        suite: Option<CipherSuite>,
        server_name: Option<&str>,
    ) -> Result<()> {
        let nst = NewSessionTicket::decode(body)?;
        let (true, Some(secret), Some(alg), Some(suite), Some(name)) = (
            self.store_tickets,
            resumption_secret,
            alg,
            suite,
            server_name,
        ) else {
            return Ok(());
        };
        if let Some(t) = Ticket13::new(&nst, secret, kdf(alg), suite.0, name, self.now_ms)? {
            if self.tickets.len() >= MAX_KEPT_TICKETS {
                self.tickets.remove(0);
            }
            self.tickets.push(t);
        }
        Ok(())
    }
}

/// `export_keying_material` over the exporter secret of the handshake hash (RFC 9846 section 7.5).
pub(crate) fn export(
    alg: HashAlg,
    exporter_secret: Option<&[u8]>,
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>> {
    let secret = exporter_secret.ok_or(Error::Invalid("the handshake is not complete"))?;
    match alg {
        HashAlg::Sha256 => Tls13Exporter::<Sha256>::new(secret)?.export(label, context, length),
        HashAlg::Sha384 => Tls13Exporter::<Sha384>::new(secret)?.export(label, context, length),
    }
}
