//! Server-side TLS 1.2 session resumption for the server of [`crate::tls12_server`]: a session id cache
//! (RFC 5246 section 7.3) and stateless session tickets (RFC 5077), both with the extended main secret rules of
//! RFC 7627 section 5.3.
//!
//! Like the server it serves, this is a supported API (owner decision D32), not fully hardened. RFC 5077 and RFC 7627 are obsolete by status
//! (RFC 9846 restates no TLS 1.2 resumption text; see `docs/sources.md`), so the wire facts are the ones read from them.
//!
//! # Design (see `docs/notes/loopback.md`)
//!
//! * By session id: a full handshake picks a fresh 32-octet id from the caller's randomness and, when the client's
//!   `Finished` verifies, stores `(id, main secret, suite, extended main secret flag, creation time)` in the
//!   [`SessionCache12`] the caller shares between connections. An abbreviated handshake looks the client's non-empty
//!   id up (not when the client presented a non-empty ticket: RFC 5077 section 3.4). A connection that ends with a
//!   fatal alert makes the server forget the id (RFC 5246 section 7.2.2 says the identifiers of failed connections are
//!   forgotten; section not read in full, one search hit).
//! * By ticket: when the client sent a `session_ticket` extension (empty, or holding a ticket the server could not or
//!   would not use) and [`TicketKeys`] are configured, the full handshake's `ServerHello` carries an empty
//!   `session_ticket` extension and an empty session id (RFC 5077 section 3.4, SHOULD), and a `NewSessionTicket` follows
//!   the client's `Finished` (it is part of the hash of the server's `Finished`, RFC 5077 section 3.3). The ticket is the
//!   [`TicketKeys`] ChaCha20-Poly1305 seal of `(suite, extended main secret flag, main secret, creation time of the
//!   session)`; RFC 5077
//!   section 4 allows other constructions ("the ticket is opaque to the client"), and this one uses the crate's AEAD
//!   instead of its AES-CBC and HMAC-SHA-256 recommendation. A valid ticket resumes; the `ServerHello` echoes the
//!   client's session id as sent (RFC 5077 section 3.4) and may renew the ticket ([`Resumption12::renew_tickets`]).
//! * Extended main secret (RFC 7627 section 5.3): a session that had the extension is never resumed by a hello without
//!   it (handshake_failure, the RFC says "abort"); a session that did not have it is not resumed by a hello with it (a
//!   full handshake is done instead); a session without it and a hello without it are an abbreviated handshake only
//!   when [`Resumption12::allow_legacy_without_ems`] is set (otherwise handshake_failure: the RFC says SHOULD abort).
//!   An accepted hello with the extension gets it echoed.
//! * Anything else the server does not like about a ticket or an id (unknown, expired, cipher suite no longer offered)
//!   is a full handshake, never an alert.
#![allow(clippy::doc_markdown)]

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::ct;
use crate::error::{Error, Result};
use crate::tls::{Random, fill};
use crate::tls12_msg::MaxFragmentLength;
use crate::tls13_server_resume::{ClientHash, ClientMode, SALT_LEN, TicketKeys};
use crate::wire::{Reader, Writer};

/// The additional data bound into a TLS 1.2 ticket (with the server's client-authentication mode and the key id),
/// distinct from the TLS 1.3 one.
const CONTEXT12: &[u8] = b"tlskit tls12 ticket v2";
const RECORD_VERSION: u8 = 4;

/// What a session says about client authentication (decision D29).
#[derive(Clone, Copy, Default)]
pub(crate) struct ClientBinding {
    /// What the server that made the session asked of clients.
    pub(crate) mode: ClientMode,
    /// The client that authenticated.
    pub(crate) leaf: Option<ClientHash>,
}

fn context_of(mode: ClientMode) -> Vec<u8> {
    [CONTEXT12, &[mode.code()]].concat()
}

/// The sessions of a [`SessionCache12`]: a bounded queue the caller's lock protects. Build one with
/// [`CacheState12::new`], put it behind a lock and implement [`SharedCache12`] over that lock (`tlskit-io` has
/// `LockedCache12`).
pub struct CacheState12 {
    entries: VecDeque<Entry>,
    capacity: usize,
}

/// The lock around a [`CacheState12`], supplied by the caller.
///
/// The crate is `no_std` and holds no lock, so a server that is `Send` reaches the cache its connections share through
/// this trait: implement it over a `Mutex` (`tlskit-io` has `LockedCache12`) or over any other exclusive access. A
/// call of [`SharedCache12::with`] runs `f` **exactly once** with the state, waiting for the lock if need be (the
/// critical section is a few comparisons and no call into the caller's code). An implementation that cannot run `f`
/// makes lookups find nothing and inserts do nothing, which is a full handshake: never a wrong resumption.
pub trait SharedCache12: Send + Sync {
    /// Runs `f` once with exclusive access to the state.
    fn with(&self, f: &mut dyn FnMut(&mut CacheState12));
}

/// The session id cache shared by the connections of one server: a cheap-to-clone, `Send + Sync` handle over a
/// [`SharedCache12`] the caller supplies. Every connection of one server is given a clone.
#[derive(Clone)]
pub struct SessionCache12(Arc<dyn SharedCache12>);

struct Entry {
    id: Vec<u8>,
    master: [u8; 48],
    suite: u16,
    ems: bool,
    created_ms: u64,
    server_name: Option<String>,
    max_fragment: Option<MaxFragmentLength>,
    client: ClientBinding,
}

impl Drop for Entry {
    fn drop(&mut self) {
        ct::zeroize(&mut self.master);
    }
}

impl CacheState12 {
    /// An empty state holding up to `capacity` sessions (at least one); the oldest is evicted first.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// How many sessions are cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when a session with this id is cached.
    #[must_use]
    pub fn contains(&self, id: &[u8]) -> bool {
        self.entries.iter().any(|e| e.id == id)
    }

    fn insert(&mut self, entry: Entry) {
        self.entries.retain(|e| e.id != entry.id);
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    fn get(&self, id: &[u8]) -> Option<Found> {
        let e = self.entries.iter().find(|e| e.id == id)?;
        Some(Found {
            master: e.master,
            suite: e.suite,
            ems: e.ems,
            created_ms: e.created_ms,
            by_ticket: false,
            server_name: e.server_name.clone(),
            max_fragment: e.max_fragment,
            client: e.client,
        })
    }

    fn remove(&mut self, id: &[u8]) {
        self.entries.retain(|e| e.id != id);
    }
}

impl SessionCache12 {
    /// A cache over the caller's lock, which the handle then owns. Use [`SessionCache12::shared`] to keep access to
    /// it. The capacity is the one the [`CacheState12`] inside the lock was built with.
    #[must_use]
    pub fn new(lock: impl SharedCache12 + 'static) -> Self {
        Self(Arc::new(lock))
    }

    /// A cache over a lock the caller also holds (a clone of the same `Arc`), say to look inside it.
    #[must_use]
    pub fn shared(lock: Arc<dyn SharedCache12>) -> Self {
        Self(lock)
    }

    /// Runs `f` on the state, or `None` when the lock implementation did not run it.
    fn run<R>(&self, f: impl FnOnce(&mut CacheState12) -> R) -> Option<R> {
        let mut f = Some(f);
        let mut out = None;
        self.0.with(&mut |state| {
            if let Some(f) = f.take() {
                out = Some(f(state));
            }
        });
        out
    }

    /// How many sessions are cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.run(|s| s.len()).unwrap_or(0)
    }

    /// True when nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.run(|s| s.is_empty()).unwrap_or(true)
    }

    /// True when a session with this id is cached.
    #[must_use]
    pub fn contains(&self, id: &[u8]) -> bool {
        self.run(|s| s.contains(id)).unwrap_or(false)
    }

    /// Adds a session, replacing one with the same id and evicting the oldest when full. The engine calls this
    /// when a full handshake completes; a caller may also use it to restore sessions it persisted.
    ///
    /// `server_name` is the host name the session was created for (`None` when the `ClientHello` carried no
    /// `server_name`). A later `ClientHello` resumes the session only with the same name (RFC 6066 section 3, MUST
    /// NOT otherwise); see [`server_names_match`]. This parameter was added after the first release of the cache:
    /// a caller that restores sessions it persisted without a name passes `None`, and those sessions are then
    /// resumed only by hellos without a `server_name`.
    ///
    /// A session added here records no client authentication: only a server that asks for no client certificate
    /// resumes it.
    pub fn insert(
        &self,
        id: &[u8],
        master: &[u8; 48],
        suite: u16,
        ems: bool,
        now_ms: u64,
        server_name: Option<&str>,
    ) {
        let client = ClientBinding::default();
        self.insert_limited(id, master, suite, ems, now_ms, server_name, None, client);
    }

    /// As [`SessionCache12::insert`] for a session that negotiated `max_fragment_length`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_limited(
        &self,
        id: &[u8],
        master: &[u8; 48],
        suite: u16,
        ems: bool,
        now_ms: u64,
        server_name: Option<&str>,
        max_fragment: Option<MaxFragmentLength>,
        client: ClientBinding,
    ) {
        let entry = Entry {
            id: id.to_vec(),
            master: *master,
            suite,
            ems,
            created_ms: now_ms,
            server_name: server_name.map(String::from),
            max_fragment,
            client,
        };
        self.run(|s| s.insert(entry));
    }

    pub(crate) fn get(&self, id: &[u8]) -> Option<Found> {
        self.run(|s| s.get(id)).flatten()
    }

    pub(crate) fn remove(&self, id: &[u8]) {
        self.run(|s| s.remove(id));
    }
}

impl fmt::Debug for CacheState12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CacheState12({} sessions, secrets redacted)",
            self.entries.len()
        )
    }
}

impl fmt::Debug for SessionCache12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SessionCache12({} sessions, secrets redacted)",
            self.len()
        )
    }
}

/// A session found by id or by ticket. The main secret is wiped on drop.
pub(crate) struct Found {
    pub(crate) master: [u8; 48],
    pub(crate) suite: u16,
    pub(crate) ems: bool,
    pub(crate) created_ms: u64,
    pub(crate) by_ticket: bool,
    /// The `server_name` host name the session was created for, if the original hello had one.
    pub(crate) server_name: Option<String>,
    /// The negotiated `max_fragment_length`, which the resumed connection keeps (RFC 6066 section 4).
    pub(crate) max_fragment: Option<MaxFragmentLength>,
    /// The client authentication of the session.
    pub(crate) client: ClientBinding,
}

/// Whether a session created for `stored` may be resumed by a hello carrying `offered` (RFC 6066 section 3: the
/// server "MUST NOT accept the request to resume the session if the server_name extension contains a different
/// name"; it "proceeds with a full handshake" instead).
///
/// Host names are compared as ASCII case-insensitive strings, because RFC 6066 section 3 says "DNS hostnames are
/// case-insensitive" and that names are ASCII with internationalized names as A-labels. The comparison algorithm
/// the RFC points to (RFC 5890 section 2.3.2.4) was NOT read; for A-labels already in ASCII a case-insensitive
/// comparison is what is implemented here (unverified against that section). A session with a name and a hello
/// without one (or the reverse) is treated as different: the RFC text read does not decide that case, and the
/// safe answer is a full handshake.
#[must_use]
pub fn server_names_match(stored: Option<&str>, offered: Option<&str>) -> bool {
    match (stored, offered) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

impl Drop for Found {
    fn drop(&mut self) {
        ct::zeroize(&mut self.master);
    }
}

/// What the caller decides about resumption on the server side; pass it to
/// [`ServerHandshake::with_resumption`](crate::tls12_server::ServerHandshake::with_resumption) or
/// [`Server::with_resumption`](crate::tls12_server::Server::with_resumption). Without it the server assigns no
/// session id, sends no ticket and refuses nothing: a client's offer is simply a full handshake.
#[derive(Debug)]
#[non_exhaustive]
pub struct Resumption12 {
    /// The session id cache; `None` switches resumption by id off.
    pub cache: Option<SessionCache12>,
    /// The keys tickets are sealed and opened under; `None` switches resumption by ticket off. See
    /// [`crate::tls13_server_resume`] for sealing and rotation.
    pub ticket_keys: Option<TicketKeys>,
    /// The `ticket_lifetime_hint` in seconds (0 means unspecified, RFC 5077 section 3.3).
    pub ticket_lifetime_hint_secs: u32,
    /// How long a session may be resumed, in seconds, counted from the full handshake that made it. A renewed
    /// ticket ([`Resumption12::renew_tickets`]) does not start the count again.
    pub max_age_secs: u32,
    /// Send a fresh ticket in an abbreviated handshake that resumed by ticket (RFC 5077 section 3.3, MAY). The new
    /// ticket seals the same main secret and the same creation time, and its `ticket_lifetime_hint` is no longer than
    /// what is left of [`Resumption12::max_age_secs`].
    pub renew_tickets: bool,
    /// Resume a session that did not use the extended main secret for a hello that does not offer it either
    /// (RFC 7627 section 5.3: SHOULD abort; the connection is then not protected by that RFC). Off by default.
    pub allow_legacy_without_ems: bool,
    /// The caller's clock in milliseconds.
    pub now_ms: u64,
}

impl Resumption12 {
    crate::setters! {
        with_cache => cache: Option<SessionCache12>,
        with_ticket_keys => ticket_keys: Option<TicketKeys>,
        with_ticket_lifetime_hint_secs => ticket_lifetime_hint_secs: u32,
        with_max_age_secs => max_age_secs: u32,
        with_renew_tickets => renew_tickets: bool,
        with_allow_legacy_without_ems => allow_legacy_without_ems: bool,
        with_now_ms => now_ms: u64,
    }
}

impl Default for Resumption12 {
    /// Everything off: no cache, no ticket key, a one-hour age limit, no renewal.
    fn default() -> Self {
        Self {
            cache: None,
            ticket_keys: None,
            ticket_lifetime_hint_secs: 3600,
            max_age_secs: 3600,
            renew_tickets: false,
            allow_legacy_without_ems: false,
            now_ms: 0,
        }
    }
}

impl Resumption12 {
    fn fresh(&self, created_ms: u64) -> bool {
        self.now_ms
            .checked_sub(created_ms)
            .is_some_and(|age| age < u64::from(self.max_age_secs) * 1000)
    }

    /// The session the hello's ticket or session id refers to, if the server knows it and it is fresh.
    ///
    /// A non-empty ticket decides: the session id is then not used for stateful resumption (RFC 5077 section 3.4).
    /// A session made under another client-authentication mode, or without a client where `mode` requires one, is not
    /// found: the handshake is a full one.
    pub(crate) fn find(
        &self,
        ticket: Option<&[u8]>,
        session_id: &[u8],
        mode: ClientMode,
    ) -> Option<Found> {
        let found = match ticket {
            Some(t) if !t.is_empty() => {
                let mut plain = self.ticket_keys.as_ref()?.open(&context_of(mode), t)?;
                let f = Found::decode(&plain);
                // `plain` holds the main secret.
                ct::zeroize(&mut plain);
                let mut f = f?;
                f.by_ticket = true;
                // The additional data it opened under is the mode it was sealed under.
                f.client.mode = mode;
                f
            }
            _ if !session_id.is_empty() => self.cache.as_ref()?.get(session_id)?,
            _ => return None,
        };
        let allowed = found.client.mode == mode && mode.admits(found.client.leaf.as_ref());
        (allowed && self.fresh(found.created_ms)).then_some(found)
    }

    /// The `NewSessionTicket` body for the session a full handshake just made: `ticket_lifetime_hint` and the sealed
    /// ticket. The session is as old as the caller's clock says now.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue(
        &self,
        rng: &mut dyn Random,
        master: &[u8; 48],
        suite: u16,
        ems: bool,
        server_name: Option<&str>,
        max_fragment: Option<MaxFragmentLength>,
        client: ClientBinding,
    ) -> Result<Vec<u8>> {
        self.seal_ticket(
            rng,
            self.ticket_lifetime_hint_secs,
            &TicketState {
                master,
                suite,
                ems,
                created_ms: self.now_ms,
                server_name,
                max_fragment,
                client,
            },
        )
    }

    /// The `NewSessionTicket` body that renews the ticket of a resumed session (RFC 5077 section 3.3). The new
    /// ticket holds the same main secret, so it keeps the session's creation time: [`Resumption12::max_age_secs`]
    /// bounds how long one main secret can be resumed, and a ticket stamped with the time of its renewal would let a
    /// client that resumes often enough keep the same secret for ever.
    ///
    /// For the same reason the `ticket_lifetime_hint` of a renewed ticket is the smaller of
    /// [`Resumption12::ticket_lifetime_hint_secs`] and what is left of the age limit, in whole seconds rounded up: a
    /// client that follows the hint does not keep a ticket this server will refuse. A configured hint of 0 stays 0,
    /// which says nothing (RFC 5077 section 3.3), and a hint that was not 0 never becomes 0.
    pub(crate) fn renew(&self, rng: &mut dyn Random, found: &Found) -> Result<Vec<u8>> {
        self.seal_ticket(
            rng,
            self.renewal_hint(found.created_ms),
            &TicketState {
                master: &found.master,
                suite: found.suite,
                ems: found.ems,
                created_ms: found.created_ms,
                server_name: found.server_name.as_deref(),
                max_fragment: found.max_fragment,
                client: found.client,
            },
        )
    }

    /// The hint for a ticket that renews a session made at `created_ms`; see [`Resumption12::renew`].
    fn renewal_hint(&self, created_ms: u64) -> u32 {
        if self.ticket_lifetime_hint_secs == 0 {
            return 0;
        }
        let limit_ms = u64::from(self.max_age_secs) * 1000;
        let left_ms = limit_ms.saturating_sub(self.now_ms.saturating_sub(created_ms));
        // At most `max_age_secs`, so it fits; at least 1, because 0 would mean "unspecified".
        let left_secs = u32::try_from(left_ms.div_ceil(1000))
            .unwrap_or(u32::MAX)
            .max(1);
        self.ticket_lifetime_hint_secs.min(left_secs)
    }

    fn seal_ticket(
        &self,
        rng: &mut dyn Random,
        hint_secs: u32,
        state: &TicketState<'_>,
    ) -> Result<Vec<u8>> {
        let TicketState {
            master,
            suite,
            ems,
            created_ms,
            server_name,
            max_fragment,
            client,
        } = *state;
        let keys = self
            .ticket_keys
            .as_ref()
            .ok_or(Error::Invalid("no ticket key"))?;
        let mut salt = [0u8; SALT_LEN];
        fill(rng, &mut salt)?;
        let mut w = Writer::new();
        w.u8(RECORD_VERSION);
        w.u16(suite);
        w.u8(u8::from(ems));
        w.bytes(master);
        w.bytes(&created_ms.to_be_bytes());
        match server_name {
            None => w.u8(0),
            Some(n) => {
                w.u8(1);
                w.vec16(|b| {
                    b.bytes(n.as_bytes());
                    Ok(())
                })?;
            }
        }
        w.u8(max_fragment.map_or(0, MaxFragmentLength::code));
        match client.leaf {
            None => w.u8(0),
            Some(leaf) => {
                w.u8(1);
                w.bytes(&leaf);
            }
        }
        let ticket = keys.seal(&context_of(client.mode), salt, w.as_slice());
        let mut plain = w.into_vec();
        ct::zeroize(&mut plain);
        let ticket = ticket?;
        let mut body = Writer::new();
        body.u32(hint_secs);
        body.vec16(|b| {
            b.bytes(&ticket);
            Ok(())
        })?;
        Ok(body.into_vec())
    }
}

/// What a ticket says about its session; borrowed, so the main secret is not copied.
#[derive(Clone, Copy)]
struct TicketState<'a> {
    master: &'a [u8; 48],
    suite: u16,
    ems: bool,
    /// When the full handshake that made the session finished, in the caller's clock.
    created_ms: u64,
    server_name: Option<&'a str>,
    max_fragment: Option<MaxFragmentLength>,
    client: ClientBinding,
}

impl Found {
    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        if r.u8().ok()? != RECORD_VERSION {
            return None;
        }
        let suite = r.u16().ok()?;
        let ems = match r.u8().ok()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        // Borrowed until nothing can fail any more, so that no early return leaves a copy behind.
        let master = r.take(48).ok()?;
        let hi = r.u32().ok()?;
        let lo = r.u32().ok()?;
        let server_name = match r.u8().ok()? {
            0 => None,
            1 => Some(String::from_utf8(r.vec16().ok()?.peek_rest().to_vec()).ok()?),
            _ => return None,
        };
        let max_fragment = match r.u8().ok()? {
            0 => None,
            code => Some(MaxFragmentLength::from_code(code)?),
        };
        let leaf = match r.u8().ok()? {
            0 => None,
            1 => Some(r.take(32).ok()?.try_into().ok()?),
            _ => return None,
        };
        r.finish().ok()?;
        Some(Self {
            master: master.try_into().ok()?,
            suite,
            ems,
            created_ms: (u64::from(hi) << 32) | u64::from(lo),
            by_ticket: false,
            server_name,
            max_fragment,
            client: ClientBinding {
                mode: ClientMode::NotAsked,
                leaf,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls13_server_resume::{TicketKey, TicketKeys};

    extern crate std;

    /// The caller's lock, as a test supplies it.
    struct Locked(std::sync::Mutex<CacheState12>);

    impl SharedCache12 for Locked {
        fn with(&self, f: &mut dyn FnMut(&mut CacheState12)) {
            f(&mut self.0.lock().unwrap());
        }
    }

    fn cache(capacity: usize) -> SessionCache12 {
        SessionCache12::new(Locked(std::sync::Mutex::new(CacheState12::new(capacity))))
    }

    struct Counter(u8);

    impl Random for Counter {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), crate::tls::RandomError> {
            for b in out {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
            Ok(())
        }
    }

    #[test]
    fn the_cache_replaces_by_id_and_evicts_the_oldest() {
        let c = cache(3);
        c.insert(b"a", &[1; 48], 0xc02b, true, 10, None);
        c.insert(b"b", &[2; 48], 0xc02b, false, 20, None);
        c.insert(b"a", &[3; 48], 0xc02c, true, 30, None);
        assert_eq!(c.len(), 2, "the same id replaces");
        assert_eq!(c.get(b"a").unwrap().master, [3; 48]);
        c.insert(b"c", &[4; 48], 0xc02b, true, 40, Some("c.example"));
        c.insert(b"d", &[5; 48], 0xc02b, true, 50, None);
        assert!(!c.contains(b"b"), "the oldest went");
        assert!(c.contains(b"a") && c.contains(b"c"));
        let f = c.get(b"c").unwrap();
        assert_eq!(
            (
                f.suite,
                f.ems,
                f.created_ms,
                f.by_ticket,
                f.server_name.clone()
            ),
            (0xc02b, true, 40, false, Some("c.example".into()))
        );
        c.remove(b"a");
        assert!(c.get(b"a").is_none());
        // Handles share the state.
        let d = c.clone();
        d.remove(b"c");
        d.remove(b"d");
        assert!(c.is_empty());
    }

    fn settings(now_ms: u64) -> Resumption12 {
        Resumption12 {
            ticket_keys: Some(TicketKey::new([5; 32]).into()),
            now_ms,
            max_age_secs: 100,
            ..Resumption12::default()
        }
    }

    /// Two tickets of one random source draw two salts, and so are sealed under two keys.
    #[test]
    fn each_ticket_draws_its_own_salt() {
        let r = settings(1_000);
        let mut rng = Counter(0);
        let salts = [0, 1].map(|_| {
            let binding = ClientBinding::default();
            let body = r
                .issue(&mut rng, &[7; 48], 0xcca9, true, None, None, binding)
                .unwrap();
            body[6 + crate::tls13_server_resume::KEY_ID_LEN..][..SALT_LEN].to_vec()
        });
        assert_ne!(salts[0], salts[1]);
    }

    #[test]
    fn a_ticket_round_trips_and_expires() {
        let r = settings(1_000);
        let body = r
            .issue(
                &mut Counter(0),
                &[7; 48],
                0xcca9,
                true,
                Some("t.example"),
                Some(MaxFragmentLength::Octets1024),
                ClientBinding::default(),
            )
            .unwrap();
        // lifetime_hint, then the ticket as a vector.
        let ticket = &body[6..];
        assert_eq!(&body[..4], &3600u32.to_be_bytes());
        assert_eq!(
            usize::from(u16::from_be_bytes([body[4], body[5]])),
            ticket.len()
        );
        let f = r.find(Some(ticket), b"", ClientMode::NotAsked).unwrap();
        assert_eq!(
            (f.master, f.suite, f.ems, f.created_ms, f.by_ticket),
            ([7; 48], 0xcca9, true, 1_000, true)
        );
        assert_eq!(f.server_name.as_deref(), Some("t.example"));
        assert_eq!(f.max_fragment, Some(MaxFragmentLength::Octets1024));
        let none = r
            .issue(
                &mut Counter(0),
                &[7; 48],
                0xcca9,
                true,
                None,
                None,
                ClientBinding::default(),
            )
            .unwrap();
        let none = r.find(Some(&none[6..]), b"", ClientMode::NotAsked).unwrap();
        assert_eq!(
            (none.server_name.as_deref(), none.max_fragment),
            (None, None)
        );
        // Fresh strictly inside the age limit, in the caller's clock, and never from the future.
        assert!(
            settings(1_000 + 99_999)
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_some()
        );
        assert!(
            settings(1_000 + 100_000)
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_none()
        );
        assert!(
            settings(999)
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_none()
        );
        // Another key, a TLS 1.3 sealed record under the same key, a flipped bit and no ticket key at all.
        let other = Resumption12 {
            ticket_keys: Some(TicketKey::new([6; 32]).into()),
            ..settings(1_000)
        };
        assert!(
            other
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_none()
        );
        // A well-formed TLS 1.2 record, sealed with the TLS 1.3 context: only the context says it is not ours.
        let mut sealed_record = alloc::vec![RECORD_VERSION, 0xc0, 0x2b, 1];
        sealed_record.extend_from_slice(&[1; 48]);
        sealed_record.extend_from_slice(&1_000u64.to_be_bytes());
        sealed_record.extend_from_slice(&[0, 0]);
        let sealed13 = TicketKeys::new(TicketKey::new([5; 32]))
            .seal(b"tlskit tls13 ticket v2\0", [1; SALT_LEN], &sealed_record)
            .unwrap();
        assert!(r.find(Some(&sealed13), b"", ClientMode::NotAsked).is_none());
        let mut bad = ticket.to_vec();
        // In the salt, so the key id still names the key.
        bad[crate::tls13_server_resume::KEY_ID_LEN + 3] ^= 1;
        assert!(r.find(Some(&bad), b"", ClientMode::NotAsked).is_none());
        assert!(
            Resumption12::default()
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_none()
        );
        // A presented ticket decides: a valid id in the cache is not used behind a ticket that does not open.
        let cache = cache(2);
        cache.insert(b"id", &[9; 48], 0xc02b, true, 1_000, None);
        let with_cache = Resumption12 {
            cache: Some(cache),
            ..settings(1_000)
        };
        assert!(
            with_cache
                .find(Some(&bad), b"id", ClientMode::NotAsked)
                .is_none()
        );
        assert!(
            with_cache
                .find(Some(&[]), b"id", ClientMode::NotAsked)
                .is_some(),
            "an empty ticket asks for one and does not block the id"
        );
        assert!(with_cache.find(None, b"id", ClientMode::NotAsked).is_some());
        assert!(with_cache.find(None, b"", ClientMode::NotAsked).is_none());
    }

    #[test]
    fn a_renewed_ticket_keeps_the_creation_time_of_the_session() {
        // Issued at 1 s, renewed at 91 s under a limit of 100 s: the renewed ticket is a different ticket for the same
        // session, as old as the first.
        let first = settings(1_000)
            .issue(
                &mut Counter(0),
                &[7; 48],
                0xcca9,
                true,
                Some("t.example"),
                Some(MaxFragmentLength::Octets1024),
                ClientBinding::default(),
            )
            .unwrap();
        let at_renewal = settings(91_000);
        let found = at_renewal
            .find(Some(&first[6..]), b"", ClientMode::NotAsked)
            .unwrap();
        let renewed = at_renewal.renew(&mut Counter(9), &found).unwrap();
        assert_ne!(first, renewed);
        // The hint of the renewed ticket is what is left of the limit, not the configured hour: 100 s - 90 s.
        assert_eq!(&first[..4], &3600u32.to_be_bytes());
        assert_eq!(&renewed[..4], &10u32.to_be_bytes());
        // Rounded up to whole seconds and never 0 while the session is alive; the configured hint when that is
        // shorter; 0 ("unspecified") stays 0.
        let hint = |now_ms: u64, configured: u32| {
            let r = Resumption12 {
                ticket_lifetime_hint_secs: configured,
                ..settings(now_ms)
            };
            let body = r.renew(&mut Counter(9), &found).unwrap();
            u32::from_be_bytes([body[0], body[1], body[2], body[3]])
        };
        assert_eq!(hint(91_001, 3600), 10);
        assert_eq!(hint(100_000, 3600), 1);
        assert_eq!(hint(100_999, 3600), 1);
        assert_eq!(hint(1_000, 3600), 100);
        assert_eq!(hint(91_000, 5), 5);
        assert_eq!(hint(91_000, 0), 0);
        let f = at_renewal
            .find(Some(&renewed[6..]), b"", ClientMode::NotAsked)
            .unwrap();
        assert_eq!(
            (f.master, f.suite, f.ems, f.created_ms, f.by_ticket),
            ([7; 48], 0xcca9, true, 1_000, true)
        );
        assert_eq!(f.server_name.as_deref(), Some("t.example"));
        assert_eq!(f.max_fragment, Some(MaxFragmentLength::Octets1024));
        // The limit counts from the first handshake: 10 s after the renewal the session is over.
        let ticket = &renewed[6..];
        assert!(
            settings(1_000 + 99_999)
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_some()
        );
        assert!(
            settings(1_000 + 100_000)
                .find(Some(ticket), b"", ClientMode::NotAsked)
                .is_none()
        );
        // A ticket issued (not renewed) at the same moment starts a new session and its own age.
        let fresh = at_renewal
            .issue(
                &mut Counter(0),
                &[7; 48],
                0xcca9,
                true,
                None,
                None,
                ClientBinding::default(),
            )
            .unwrap();
        assert!(
            settings(1_000 + 100_000)
                .find(Some(&fresh[6..]), b"", ClientMode::NotAsked)
                .is_some()
        );
    }
}

#[cfg(test)]
mod name_tests {
    use super::server_names_match as m;

    #[test]
    fn names_match_only_when_equal_ignoring_ascii_case() {
        assert!(m(None, None));
        assert!(m(Some("a.example"), Some("A.Example")));
        assert!(!m(Some("a.example"), Some("b.example")));
        assert!(!m(Some("a.example"), None));
        assert!(!m(None, Some("a.example")));
        assert!(!m(Some("a.example"), Some("a.example.")));
    }
}
