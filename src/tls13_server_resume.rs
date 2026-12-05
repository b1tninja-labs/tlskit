//! Server-side TLS 1.3 session resumption for the test-peer server of [`crate::tls13_server`]: stateless tickets
//! sealed under a caller-supplied key, PSK acceptance with `psk_dhe_ke`, and `NewSessionTicket` issuing.
//!
//! Like the server it serves, this is a **test peer** (decision D3): it exists so the loopback tests can drive the
//! crate's own resuming client against a real implementation of the other role. Nothing here is reviewed for hostile
//! networks beyond what is stated below.
//!
//! # Design (RFC 9846 sections 4.3.11, 4.3.9, 4.7.1 and 7.1, read through `rfc_read`; `docs/notes/loopback.md`)
//!
//! * The ticket is self-encrypted and self-authenticated (4.7.1: "a self-encrypted and self-authenticated value"): a
//!   12-octet random nonce, then ChaCha20-Poly1305 over a small record holding the PSK itself, the suite, the issue
//!   time, the lifetime and the `ticket_age_add`, under a [`TicketKey`] the caller supplies. The nonce doubles as the
//!   ticket's identity for the optional single-use [`TicketLedger`]. The server keeps no per-ticket state.
//! * Only `psk_dhe_ke` is accepted (the client's `psk_key_exchange_modes` must list it, otherwise the offer is
//!   ignored and a full handshake is done; a `pre_shared_key` without `psk_key_exchange_modes` aborts, 4.3.9). The
//!   server selects the first identity that opens, belongs to the negotiated KDF hash, is within its lifetime and
//!   its age window and is not spent, and validates only that identity's binder (4.3.11: "SHOULD NOT attempt to
//!   validate multiple binders"), in constant time ([`crate::resume::verify_psk_binder`]). A bad binder aborts the
//!   handshake with `decrypt_error`; every other reason to refuse a ticket is a quiet fall back to a full handshake
//!   (4.3.11: "If no acceptable PSKs are found, the server SHOULD perform a non-PSK handshake").
//! * `early_data` is never accepted (decision D5), so ticket ages are checked here by policy and not as the 0-RTT
//!   anti-replay window of RFC 9846 section 8 (not built).
//! * After the client's Finished the server sends [`Resumption13::tickets`] `NewSessionTicket` messages, each with a
//!   fresh `ticket_age_add`, a distinct one-octet `ticket_nonce` and the PSK derived from the resumption secret and
//!   that nonce (4.7.1), and no extensions.
//!
//! The caller supplies the clock ([`Resumption13::now_ms`], set with `set_time` on the server) and the randomness.
#![allow(clippy::doc_markdown)]

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::aead::Aead;
use crate::chacha::ChaCha20Poly1305;
use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::resume::{
    KdfHash, MAX_TICKET_LIFETIME_SECS, Secret, decode_offered_psks, deobfuscate_age,
    resumption_psk, verify_psk_binder,
};
use crate::sha2::{Sha256, Sha384};
use crate::tls12::Random;
use crate::tls13::CipherSuite;
use crate::tls13_keys::HashAlg;
use crate::tls13_msg::{frame, ht};
use crate::wire::Writer;

/// The context string bound into every TLS 1.3 ticket (the AEAD's additional data), so that a TLS 1.2 ticket of
/// [`crate::tls12_server_resume`] sealed under the same key is not a TLS 1.3 ticket.
const CONTEXT13: &[u8] = b"tlskit tls13 ticket v1";
/// The version octet of the sealed record.
const RECORD_VERSION: u8 = 1;
/// Length of the AEAD nonce, which leads the ticket.
pub(crate) const NONCE_LEN: usize = 12;
/// Length of the AEAD tag.
const TAG_LEN: usize = 16;

/// The key that seals tickets: 32 random octets from the caller, shared by the connections that should accept each
/// other's tickets. Its `Debug` is redacted and it is wiped on drop.
pub struct TicketKey([u8; 32]);

impl TicketKey {
    /// Wraps `key`, which must come from a cryptographically secure source.
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// `nonce || ChaCha20-Poly1305(plaintext)` with `context` as the additional data.
    pub(crate) fn seal(
        &self,
        context: &[u8],
        nonce: [u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let aead = ChaCha20Poly1305::new(&self.0)?;
        let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
        buf.extend_from_slice(&nonce);
        buf.extend_from_slice(plaintext);
        buf.extend_from_slice(&[0u8; TAG_LEN]);
        aead.seal(&nonce, context, &mut buf[NONCE_LEN..])?;
        Ok(buf)
    }

    /// The plaintext of a ticket made by [`TicketKey::seal`] with the same `context`, or `None` for anything else
    /// (wrong key, wrong context, altered or truncated: the causes are not told apart).
    pub(crate) fn open(&self, context: &[u8], ticket: &[u8]) -> Option<Vec<u8>> {
        if ticket.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let aead = ChaCha20Poly1305::new(&self.0).ok()?;
        let mut buf = ticket[NONCE_LEN..].to_vec();
        if let Ok(n) = aead.open(&ticket[..NONCE_LEN], context, &mut buf) {
            buf.truncate(n);
            Some(buf)
        } else {
            ct::zeroize(&mut buf);
            None
        }
    }
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TicketKey(<redacted>)")
    }
}

impl Drop for TicketKey {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

/// The spent ticket identities of a [`TicketLedger`]: a bounded queue the caller's lock protects. Build one with
/// [`LedgerState::new`], put it behind a lock and implement [`SharedLedger`] over that lock (`tlskit-io` has
/// `LockedLedger`).
pub struct LedgerState {
    spent: VecDeque<[u8; NONCE_LEN]>,
    capacity: usize,
}

impl LedgerState {
    /// An empty state remembering up to `capacity` tickets (at least one), forgetting the oldest first.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            spent: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// How many tickets are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.spent.len()
    }

    /// True when no ticket was spent yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }

    fn is_spent(&self, id: &[u8; NONCE_LEN]) -> bool {
        self.spent.contains(id)
    }

    /// Records `id` as spent unless it already is; true when this call spent it. One step under the lock, so of two
    /// connections presenting the same ticket at once exactly one gets `true`.
    fn spend(&mut self, id: [u8; NONCE_LEN]) -> bool {
        if self.is_spent(&id) {
            return false;
        }
        if self.spent.len() >= self.capacity {
            self.spent.pop_front();
        }
        self.spent.push_back(id);
        true
    }
}

/// The lock around a [`LedgerState`], supplied by the caller.
///
/// The crate is `no_std` and holds no lock, so a server that is `Send` reaches the ledger its connections share through
/// this trait: implement it over a `Mutex` (`tlskit-io` has `LockedLedger`) or over any other exclusive access. A call
/// of [`SharedLedger::with`] runs `f` **exactly once** with the state, waiting for the lock if need be. An
/// implementation that cannot run `f` makes the ledger refuse every ticket (nothing is reported unspent that was not
/// seen to be), which is a full handshake: the ledger fails closed.
pub trait SharedLedger: Send + Sync {
    /// Runs `f` once with exclusive access to the state.
    fn with(&self, f: &mut dyn FnMut(&mut LedgerState));
}

/// The tickets already spent, shared between connections (a cheap-to-clone, `Send + Sync` handle over a
/// [`SharedLedger`] the caller supplies): with it a ticket is accepted once, even when the connections run on
/// different threads. Without one, a ticket may be replayed until it expires (the client side of this crate spends a
/// ticket once all the same). It keeps at most the capacity of its [`LedgerState`], forgetting the oldest first.
#[derive(Clone)]
pub struct TicketLedger(Arc<dyn SharedLedger>);

impl TicketLedger {
    /// A ledger over the caller's lock, which the handle then owns. Use [`TicketLedger::shared`] to keep access to
    /// it. The capacity is the one the [`LedgerState`] inside the lock was built with.
    #[must_use]
    pub fn new(lock: impl SharedLedger + 'static) -> Self {
        Self(Arc::new(lock))
    }

    /// A ledger over a lock the caller also holds (a clone of the same `Arc`), say to look inside it.
    #[must_use]
    pub fn shared(lock: Arc<dyn SharedLedger>) -> Self {
        Self(lock)
    }

    /// Runs `f` on the state, or `None` when the lock implementation did not run it.
    fn run<R>(&self, f: impl FnOnce(&mut LedgerState) -> R) -> Option<R> {
        let mut f = Some(f);
        let mut out = None;
        self.0.with(&mut |state| {
            if let Some(f) = f.take() {
                out = Some(f(state));
            }
        });
        out
    }

    /// How many tickets are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.run(|s| s.len()).unwrap_or(0)
    }

    /// True when no ticket was spent yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.run(|s| s.is_empty()).unwrap_or(true)
    }

    /// True when the ticket was spent, or when the lock did not run (fail closed).
    fn is_spent(&self, id: &[u8; NONCE_LEN]) -> bool {
        self.run(|s| s.is_spent(id)).unwrap_or(true)
    }

    /// Spends the ticket; false when it already was, or when the lock did not run (fail closed).
    fn spend(&self, id: [u8; NONCE_LEN]) -> bool {
        self.run(|s| s.spend(id)).unwrap_or(false)
    }
}

impl fmt::Debug for LedgerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LedgerState({} spent)", self.spent.len())
    }
}

impl fmt::Debug for TicketLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TicketLedger({} spent)", self.len())
    }
}

/// What the caller decides about resumption on the server side; pass it to
/// [`ServerHandshake::with_resumption`](crate::tls13_server::ServerHandshake::with_resumption) or
/// [`Server::with_resumption`](crate::tls13_server::Server::with_resumption). Without it a `pre_shared_key` offer is
/// ignored and no `NewSessionTicket` is sent.
pub struct Resumption13 {
    /// The key tickets are sealed under.
    pub key: TicketKey,
    /// `ticket_lifetime` in seconds (1 to 604800; RFC 9846 section 4.7.1: servers MUST NOT send more than 7 days).
    pub lifetime_secs: u32,
    /// How many `NewSessionTicket` messages follow the client's Finished (0 issues none).
    pub tickets: u8,
    /// How far the age the client reports (`obfuscated_ticket_age` minus `ticket_age_add`) may be from the age the
    /// server computes from its own clock before the ticket is refused, in milliseconds.
    pub age_window_ms: u64,
    /// The caller's clock in milliseconds: the issue time of tickets and the reference for their age.
    pub now_ms: u64,
    /// When set, a ticket resumes at most once across every connection sharing the ledger.
    pub ledger: Option<TicketLedger>,
    rng: Box<dyn Random + Send>,
}

impl Resumption13 {
    /// Resumption with one ticket per connection, a lifetime of one hour, an age window of ten seconds and no
    /// ledger. `rng` supplies the nonces and `ticket_age_add` values.
    #[must_use]
    pub fn new(key: TicketKey, rng: Box<dyn Random + Send>) -> Self {
        Self {
            key,
            lifetime_secs: 3600,
            tickets: 1,
            age_window_ms: 10_000,
            now_ms: 0,
            ledger: None,
            rng,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.lifetime_secs == 0 || self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {
            return Err(Error::Invalid(
                "ticket lifetime outside 1 to 604800 seconds",
            ));
        }
        Ok(())
    }

    /// Chooses the PSK to resume with from a `pre_shared_key` `extension_data`, or `None` for a full handshake.
    ///
    /// `ch` is the whole ClientHello message whose last extension is that `pre_shared_key`, `prefix` is the binder
    /// transcript prefix (empty, or `message_hash(ClientHello1) || HelloRetryRequest` after a retry) and `hash` the
    /// KDF hash of the negotiated suite.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed extension; `decrypt_error` when the chosen identity's binder does not verify.
    pub(crate) fn accept(
        &mut self,
        ext: &[u8],
        ch: &[u8],
        prefix: &[u8],
        hash: KdfHash,
    ) -> Result<Option<Accepted>> {
        let offer = decode_offered_psks(ext).map_err(|_| Error::Alert(Alert::DecodeError))?;
        // The extension is the last in the message, so its binders list ends the message (4.3.11).
        let cut = ch
            .len()
            .checked_sub(ext.len() - offer.binders_offset)
            .ok_or(Error::Alert(Alert::DecodeError))?;
        for (i, (identity, obfuscated)) in offer.identities.iter().enumerate() {
            let Some(psk) = self.open_ticket(identity, *obfuscated, hash) else {
                continue;
            };
            let id = ticket_id(identity);
            let binder = &offer.binders[i];
            match hash {
                KdfHash::Sha256 => {
                    verify_psk_binder::<Sha256>(psk.as_bytes(), prefix, &ch[..cut], binder)?;
                }
                KdfHash::Sha384 => {
                    verify_psk_binder::<Sha384>(psk.as_bytes(), prefix, &ch[..cut], binder)?;
                }
            }
            // The check in `open_ticket` and this spend are two steps; the spend is the one that decides, so a
            // ticket presented on two connections at once resumes on only one of them.
            if let (Some(ledger), Some(id)) = (&self.ledger, id) {
                if !ledger.spend(id) {
                    continue;
                }
            }
            let index = u16::try_from(i).map_err(|_| Error::Alert(Alert::IllegalParameter))?;
            return Ok(Some(Accepted { index, psk }));
        }
        Ok(None)
    }

    /// The PSK inside `identity` when it is one of ours and acceptable now, else `None`.
    fn open_ticket(&self, identity: &[u8], obfuscated: u32, hash: KdfHash) -> Option<Secret> {
        let mut plain = self.key.open(CONTEXT13, identity)?;
        let rec = Record::decode(&plain);
        ct::zeroize(&mut plain);
        let mut rec = rec?;
        // Any ticket resumes only with a suite of the same KDF hash (4.7.1).
        if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) || rec.psk.len() != hash.len() {
            return None;
        }
        let age_ms = self.now_ms.checked_sub(rec.issued_ms)?;
        if age_ms >= u64::from(rec.lifetime_secs) * 1000 {
            return None;
        }
        let reported = u64::from(deobfuscate_age(obfuscated, rec.age_add));
        if reported.abs_diff(age_ms) > self.age_window_ms {
            return None;
        }
        if let (Some(ledger), Some(id)) = (&self.ledger, ticket_id(identity)) {
            if ledger.is_spent(&id) {
                return None;
            }
        }
        Some(Secret::new(core::mem::take(&mut rec.psk)))
    }

    /// The `NewSessionTicket` messages (handshake messages with their header) to send after the client's Finished:
    /// [`Resumption13::tickets`] of them, from `resumption_secret`.
    pub(crate) fn issue(
        &mut self,
        resumption_secret: &[u8],
        alg: HashAlg,
        suite: CipherSuite,
    ) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for n in 0..self.tickets {
            let nonce = [n];
            let psk = match alg {
                HashAlg::Sha256 => resumption_psk::<Sha256>(resumption_secret, &nonce)?,
                HashAlg::Sha384 => resumption_psk::<Sha384>(resumption_secret, &nonce)?,
            };
            let mut age_add = [0u8; 4];
            self.rng.fill(&mut age_add);
            let age_add = u32::from_be_bytes(age_add);
            let mut seal_nonce = [0u8; NONCE_LEN];
            self.rng.fill(&mut seal_nonce);
            let rec = Record {
                suite: suite.0,
                issued_ms: self.now_ms,
                lifetime_secs: self.lifetime_secs,
                age_add,
                psk: psk.as_bytes().to_vec(),
            };
            let mut plain = rec.encode()?;
            let ticket = self.key.seal(CONTEXT13, seal_nonce, &plain);
            ct::zeroize(&mut plain);
            let ticket = ticket?;
            let mut w = Writer::new();
            w.u32(self.lifetime_secs);
            w.u32(age_add);
            w.vec8(|w| {
                w.bytes(&nonce);
                Ok(())
            })?;
            w.vec16(|w| {
                w.bytes(&ticket);
                Ok(())
            })?;
            w.vec16(|_| Ok(()))?;
            out.push(frame(ht::NEW_SESSION_TICKET, w.as_slice())?);
        }
        Ok(out)
    }
}

impl fmt::Debug for Resumption13 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resumption13")
            .field("lifetime_secs", &self.lifetime_secs)
            .field("tickets", &self.tickets)
            .field("age_window_ms", &self.age_window_ms)
            .field("ledger", &self.ledger)
            .finish_non_exhaustive()
    }
}

const fn kdf_of(alg: HashAlg) -> KdfHash {
    match alg {
        HashAlg::Sha256 => KdfHash::Sha256,
        HashAlg::Sha384 => KdfHash::Sha384,
    }
}

/// The identity a ledger remembers: the nonce that leads the ticket.
fn ticket_id(identity: &[u8]) -> Option<[u8; NONCE_LEN]> {
    identity.get(..NONCE_LEN)?.try_into().ok()
}

/// A PSK the server selected.
pub(crate) struct Accepted {
    /// `selected_identity`.
    pub(crate) index: u16,
    /// The PSK that goes into the Early Secret.
    pub(crate) psk: Secret,
}

/// What a ticket holds (the plaintext that is sealed).
struct Record {
    suite: u16,
    issued_ms: u64,
    lifetime_secs: u32,
    age_add: u32,
    psk: Vec<u8>,
}

impl Record {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(RECORD_VERSION);
        w.u16(self.suite);
        w.bytes(&self.issued_ms.to_be_bytes());
        w.u32(self.lifetime_secs);
        w.u32(self.age_add);
        w.vec8(|w| {
            w.bytes(&self.psk);
            Ok(())
        })?;
        Ok(w.into_vec())
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = crate::wire::Reader::new(b);
        if r.u8().ok()? != RECORD_VERSION {
            return None;
        }
        let suite = r.u16().ok()?;
        let hi = r.u32().ok()?;
        let lo = r.u32().ok()?;
        let lifetime_secs = r.u32().ok()?;
        let age_add = r.u32().ok()?;
        let psk = r.vec8().ok()?.rest().to_vec();
        r.finish().ok()?;
        Some(Self {
            suite,
            issued_ms: (u64::from(hi) << 32) | u64::from(lo),
            lifetime_secs,
            age_add,
            psk,
        })
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        ct::zeroize(&mut self.psk);
    }
}

/// Whether a `psk_key_exchange_modes` `extension_data` lists `psk_dhe_ke` (RFC 9846 section 4.3.9).
///
/// # Errors
///
/// `decode_error` for a body that is not `ke_modes<1..255>`.
pub(crate) fn modes_include_dhe(data: &[u8]) -> Result<bool> {
    let mut r = crate::wire::Reader::new(data);
    let modes = r
        .vec8()
        .map_err(|_| Error::Alert(Alert::DecodeError))?
        .rest();
    r.finish().map_err(|_| Error::Alert(Alert::DecodeError))?;
    if modes.is_empty() {
        return Err(Error::Alert(Alert::DecodeError));
    }
    Ok(modes.contains(&crate::resume::PskKeyExchangeMode::PskDheKe.to_u8()))
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;

    /// The caller's lock, as a test supplies it.
    struct Locked(std::sync::Mutex<LedgerState>);

    impl SharedLedger for Locked {
        fn with(&self, f: &mut dyn FnMut(&mut LedgerState)) {
            f(&mut self.0.lock().unwrap());
        }
    }

    fn ledger(capacity: usize) -> TicketLedger {
        TicketLedger::new(Locked(std::sync::Mutex::new(LedgerState::new(capacity))))
    }

    #[test]
    fn a_ticket_opens_only_under_its_key_and_context() {
        let key = TicketKey::new([7; 32]);
        let nonce = [9u8; NONCE_LEN];
        let ticket = key.seal(CONTEXT13, nonce, b"state").unwrap();
        assert_eq!(&ticket[..NONCE_LEN], &nonce, "the nonce leads the ticket");
        assert_eq!(ticket.len(), NONCE_LEN + 5 + TAG_LEN);
        assert_eq!(key.open(CONTEXT13, &ticket).as_deref(), Some(&b"state"[..]));
        // Another key, another context, a flipped bit anywhere and every truncation are the same refusal.
        assert!(TicketKey::new([8; 32]).open(CONTEXT13, &ticket).is_none());
        assert!(key.open(b"tlskit tls12 ticket v1", &ticket).is_none());
        assert!(key.open(b"", &ticket).is_none());
        for i in 0..ticket.len() {
            let mut t = ticket.clone();
            t[i] ^= 1;
            assert!(key.open(CONTEXT13, &t).is_none(), "bit flip at {i}");
        }
        for n in 0..ticket.len() {
            assert!(key.open(CONTEXT13, &ticket[..n]).is_none(), "cut at {n}");
        }
    }

    #[test]
    fn the_ledger_remembers_in_order_and_forgets_the_oldest() {
        let l = ledger(2);
        assert!(l.is_empty());
        assert!(l.spend([1; NONCE_LEN]));
        assert!(l.spend([2; NONCE_LEN]));
        assert!(!l.spend([2; NONCE_LEN]), "a second spend is refused");
        assert!(l.is_spent(&[1; NONCE_LEN]) && l.is_spent(&[2; NONCE_LEN]));
        assert!(l.spend([3; NONCE_LEN]));
        assert_eq!(l.len(), 2);
        assert!(!l.is_spent(&[1; NONCE_LEN]), "the oldest is forgotten");
        assert!(l.is_spent(&[3; NONCE_LEN]));
        // A handle shares the state.
        let h = l.clone();
        assert!(h.spend([4; NONCE_LEN]));
        assert!(l.is_spent(&[4; NONCE_LEN]));
    }

    #[test]
    fn psk_key_exchange_modes_are_decoded_strictly() {
        assert!(modes_include_dhe(&[1, 1]).unwrap());
        assert!(modes_include_dhe(&[2, 0, 1]).unwrap());
        assert!(!modes_include_dhe(&[1, 0]).unwrap());
        for bad in [&[0u8][..], &[], &[1], &[2, 1], &[1, 1, 9]] {
            assert_eq!(
                modes_include_dhe(bad).unwrap_err(),
                Error::Alert(Alert::DecodeError),
                "{bad:?}"
            );
        }
    }
}
