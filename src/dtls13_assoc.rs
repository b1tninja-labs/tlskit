//! The caller-side rules of DTLS 1.3 that involve peer addresses: a server's association table ([`AssociationTable`],
//! RFC 9147 section 5.11) and the peer address update of an association with a Connection ID ([`PeerAddress`], below).
//!
//! # Establishing new associations with existing parameters (RFC 9147 section 5.11)
//!
//! The engines of this crate serve one association each and never see a socket. A server that listens on one port keeps
//! one engine per peer address; [`AssociationTable`] is that map, with the one rule section 5.11 adds: an epoch-0
//! ClientHello that arrives from an address that already has an association starts a **second** engine, and the old
//! association is **not destroyed** until the newcomer has shown that its address is reachable by completing a
//! handshake (a verifiable Finished); then, and only then, the old association is abandoned.
//!
//! * A forged ClientHello from a spoofed source address cannot end an association, and costs the table nothing
//!   (section 5.1 paragraph 2 names the attack: initiations that make the server allocate state): the engine made for
//!   it answers with a HelloRetryRequest, keeps no state and is dropped at once ([`Delivery::Stateless`]). An address
//!   has a place in the table only from the ClientHello whose cookie verifies, or while part of a fragmented
//!   ClientHello is buffered for it, and such a place is given up first when the table is full.
//! * A full table that can give no place up refuses, before any engine is made, every ClientHello except a first one
//!   that is whole and carries no cookie: a ClientHello whose cookie verifies makes an engine run the key exchange,
//!   sign and spend a ticket, and the cookie is no defence against an address that receives (section 5.1 paragraph
//!   3), so that work is not done for a result the table would throw away. The first ClientHello is still answered
//!   with a HelloRetryRequest (a place may be free when its answer comes back). An engine that accepts a first
//!   ClientHello without a cookie exchange (the caller turned it off, or lets a PSK skip it) does its work before the
//!   table can refuse: the table cannot tell, and such a server has chosen to trust its path.
//! * A datagram without a ClientHello from an address the table does not know is ignored ([`Delivery::Ignored`]): no
//!   engine is made for it.
//! * While two engines share an address, a record cannot always be attributed to one of them (section 5.11 paragraph 2:
//!   "trial decryption may be necessary"). Every datagram that is not a ClientHello is offered to both engines; an
//!   engine drops what does not authenticate under its keys, silently, so exactly the one it belongs to acts on it.
//!   (A Connection ID would make the choice exact; the table does not read one.)
//! * A ClientHello goes to the engine that is still handshaking (its own retransmission or its second ClientHello after
//!   a HelloRetryRequest), else, when every engine at that address is established, it starts a new one.
//!
//! The table is generic over [`Peer`], which [`crate::dtls13_server::Server`] implements, and keeps no clock and no
//! socket: the caller passes the time and the address key (anything `Ord`) with each datagram, and sends what
//! [`AssociationTable::poll_transmit`] yields to the address it names. Its memory is bounded: the engines of at most
//! `max_addresses` addresses, and at most [`UNSENT_LIMIT`] datagrams of engines it no longer holds (more are dropped,
//! as a network may drop them). An established association has no idle timeout: the caller ends it with
//! [`AssociationTable::remove`].
//!
//! The closure that builds an engine must give every engine of one address the same cookie secret and the address as
//! [`Config::client_address`](crate::dtls13_server::Config::client_address): the engine that checks a cookie is not
//! the one that made it.
//!
//! # Peer address update (RFC 9146 section 6, RFC 9147 section 11)
//!
//! With a Connection ID a record can arrive from a new source address. The address the association sends to changes
//! only when the datagram authenticated, is newer by epoch and sequence number than any before it, and the new address
//! has been shown to receive. [`PeerAddress`] keeps the one address of one association and applies that rule to either
//! DTLS 1.3 engine, so the caller never chooses a destination itself:
//!
//! * [`PeerAddress::handle_datagram`] takes each datagram with its source address;
//! * [`PeerAddress::poll_transmit`] yields each datagram with its destination: the current address for everything the
//!   engine sends, the new address for a `path_challenge`, the source of a challenge for its answer;
//! * with `rrc` negotiated (RFC 9853) the proof is the return routability check, basic or
//!   [`enhanced`](PeerAddress::with_enhanced_check); without it the application tests the address its own way and calls
//!   [`PeerAddress::confirm`].
//!
//! The engine's timers stay the engine's: call [`PeerAddress::handle_timeout`] instead of the engine's own. Do not call
//! `begin_path_validation` or `poll_path_probe` on an engine a `PeerAddress` drives.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::auth::Authenticator;
use crate::dtls_frag::Fragment;
use crate::dtls13::{ContentType13, Record13, split_datagram};
use crate::dtls13_handshake::PathOutcome;
use crate::error::{Error, Result};

/// How many datagrams of engines that are no longer held (HelloRetryRequests, the alert that answers a bad cookie) wait
/// for [`AssociationTable::poll_transmit`].
pub const UNSENT_LIMIT: usize = 64;

/// A DTLS server engine the table can hold: the calls of [`crate::dtls13_server::Server`].
pub trait Peer {
    /// What the engine reports.
    type Event;

    /// Consumes one received datagram.
    ///
    /// # Errors
    ///
    /// The engine's own: fatal for that engine only.
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()>;
    /// The next datagram to send.
    fn poll_transmit(&mut self) -> Option<Vec<u8>>;
    /// The next event.
    fn poll_event(&mut self) -> Option<Self::Event>;
    /// When [`Peer::handle_timeout`] is next due.
    fn next_deadline(&self) -> Option<u64>;
    /// The clock reached [`Peer::next_deadline`].
    ///
    /// # Errors
    ///
    /// The engine's own.
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()>;
    /// The handshake is complete (the peer's Finished verified).
    fn is_established(&self) -> bool;
    /// The association is over.
    fn is_closed(&self) -> bool;
    /// No ClientHello has been accepted: the engine holds no handshake state (it may have answered with a
    /// HelloRetryRequest, which it does not remember). The table keeps no place for such an engine. The default,
    /// `false`, is for an engine that cannot tell: the table then keeps it, as it would a handshake in progress.
    fn is_stateless(&self) -> bool {
        false
    }
    /// Part of a ClientHello that no cookie has vouched for is buffered. The table keeps an engine that
    /// [`is_stateless`](Peer::is_stateless) while this is true, and gives its place up first when it is full.
    fn holds_partial_hello(&self) -> bool {
        false
    }
}

/// Where a datagram went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// To the engine or engines held for the address, or to one that was just given a place there.
    Existing,
    /// An epoch-0 ClientHello arrived from an address whose association is established: a second engine was started
    /// and the old association is kept until the new one completes its handshake (RFC 9147 section 5.11).
    Challenger,
    /// A ClientHello was answered, or refused, without keeping anything (the cookie exchange).
    Stateless,
    /// Nothing is at the address and the datagram holds no ClientHello: no engine was made.
    Ignored,
}

struct Slot<P> {
    /// The association in service.
    active: P,
    /// A newcomer that has not completed its handshake.
    pending: Option<P>,
    /// Associations abandoned or ended whose last datagrams (alerts) are still to be sent.
    retired: Vec<P>,
}

/// A map from peer address to DTLS 1.3 server engine with the rules of RFC 9147 section 5.11. See the module
/// documentation.
pub struct AssociationTable<K: Ord + Clone, P: Peer> {
    slots: BTreeMap<K, Slot<P>>,
    max_addresses: usize,
    unsent: VecDeque<(K, Vec<u8>)>,
}

/// True for an engine that holds nothing worth a place: it ended, or it has no handshake state and no part of a
/// ClientHello.
fn holds_nothing<P: Peer>(engine: &P) -> bool {
    engine.is_closed() || (engine.is_stateless() && !engine.holds_partial_hello())
}

/// Moves what an engine wants to send to the queue of the table.
fn drain<K: Clone, P: Peer>(unsent: &mut VecDeque<(K, Vec<u8>)>, key: &K, engine: &mut P) {
    while let Some(d) = engine.poll_transmit() {
        if unsent.len() < UNSENT_LIMIT {
            unsent.push_back((key.clone(), d));
        }
    }
}

impl<K: Ord + Clone, P: Peer> core::fmt::Debug for AssociationTable<K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AssociationTable({} addresses)", self.slots.len())
    }
}

/// The plaintext (epoch-0) ClientHello a datagram carries, as far as the table can tell without an engine.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hello {
    /// No ClientHello fragment.
    Absent,
    /// A first ClientHello, whole in one fragment, with no cookie in it (neither the `cookie` extension of DTLS 1.3
    /// nor the cookie field of DTLS 1.2): an engine that runs a cookie exchange answers it and keeps nothing.
    Unproven,
    /// Any other: a fragment, a second ClientHello, one with a cookie, one that does not parse.
    Other,
}

/// What `datagram` carries of a ClientHello.
fn client_hello_in(datagram: &[u8]) -> Hello {
    let mut seen = Hello::Absent;
    for rec in split_datagram(datagram, 0) {
        let Ok(Record13::Plaintext(p)) = rec else {
            break;
        };
        if p.content_type != ContentType13::Handshake {
            continue;
        }
        let Ok(fragments) = Fragment::parse_all(p.fragment) else {
            continue;
        };
        for f in fragments {
            if f.msg_type != crate::dtls13_flight::CLIENT_HELLO {
                continue;
            }
            let whole = f.fragment_offset == 0 && f.body.len() == f.length as usize;
            let unproven = f.message_seq == 0
                && whole
                && crate::dtls13_handshake::parse_client_hello(f.body).is_ok_and(|view| {
                    view.cookie.is_empty()
                        && crate::tls13_msg::find(&view.extensions, crate::tls13_msg::ext::COOKIE)
                            .is_none()
                });
            if !unproven {
                return Hello::Other;
            }
            seen = Hello::Unproven;
        }
    }
    seen
}

impl<K: Ord + Clone, P: Peer> AssociationTable<K, P> {
    /// An empty table that keeps state for at most `max_addresses` addresses. A ClientHello that needs a place beyond
    /// that is refused with `Error::Invalid` unless a place nothing depends on can be given up: the caller bounds its
    /// memory.
    #[must_use]
    pub const fn new(max_addresses: usize) -> Self {
        Self {
            slots: BTreeMap::new(),
            max_addresses,
            unsent: VecDeque::new(),
        }
    }

    /// How many addresses have an association.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True when no address has an association.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The association in service at `key`.
    #[must_use]
    pub fn active(&self, key: &K) -> Option<&P> {
        self.slots.get(key).map(|s| &s.active)
    }

    /// The association in service at `key`, mutably (to send application data, for instance).
    pub fn active_mut(&mut self, key: &K) -> Option<&mut P> {
        self.slots.get_mut(key).map(|s| &mut s.active)
    }

    /// True when `key` has a newcomer that has not completed its handshake.
    #[must_use]
    pub fn has_pending(&self, key: &K) -> bool {
        self.slots.get(key).is_some_and(|s| s.pending.is_some())
    }

    /// Forgets `key` and returns the association that was in service; a newcomer there is dropped.
    pub fn remove(&mut self, key: &K) -> Option<P> {
        self.slots.remove(key).map(|s| s.active)
    }

    /// Gives one received datagram from `key` to the engines. `make` builds a server engine (the caller's
    /// configuration, cookie secret and address) and runs only when a ClientHello needs a new one. Call
    /// [`AssociationTable::poll_transmit`] and [`AssociationTable::poll_event`] until both return `None` after every
    /// call.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when a new address needs state and the table is full (for a ClientHello that is not a whole
    /// first one without a cookie, before `make` runs); the error of `make`; the error of an engine that ended its
    /// association with this datagram (the other engine of the address is not affected).
    pub fn handle_datagram(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<P>,
    ) -> Result<Delivery> {
        let carried = client_hello_in(datagram);
        let hello = carried != Hello::Absent;
        if !self.slots.contains_key(key) {
            // Anyone can send anything from any address: only a ClientHello is worth an engine, and only an engine
            // that then holds something is worth a place (RFC 9147 section 5.1 paragraphs 2 and 3).
            return match carried {
                Hello::Absent => Ok(Delivery::Ignored),
                Hello::Unproven => self.first(key, now_ms, datagram, make),
                Hello::Other => {
                    // This one may make an engine do the work of a handshake (a cookie that verifies: the key
                    // exchange, a signature, a ticket spent), and section 5.1 paragraph 3 says the cookie is no
                    // defence against an address that receives. Without a place to keep the result, the work is
                    // not done.
                    if self.slots.len() >= self.max_addresses {
                        self.collect();
                    }
                    if self.slots.len() >= self.max_addresses && self.partial_place().is_none() {
                        return Err(Error::Invalid("association table is full"));
                    }
                    self.first(key, now_ms, datagram, make)
                }
            };
        }
        let Some(slot) = self.slots.get_mut(key) else {
            return Ok(Delivery::Ignored);
        };
        let mut delivery = Delivery::Existing;
        let mut result = Ok(());
        if hello {
            if let Some(p) = slot.pending.as_mut() {
                // Its own retransmission or second ClientHello.
                result = p.handle_datagram(now_ms, datagram);
            } else if slot.active.is_established() || slot.active.is_closed() {
                // A new association with the same parameters: the old one stays until the newcomer's Finished
                // verifies (section 5.11 paragraph 1).
                let mut fresh = make()?;
                result = fresh.handle_datagram(now_ms, datagram);
                // A newcomer still in its cookie exchange is dropped by `settle` below.
                delivery = if holds_nothing(&fresh) {
                    Delivery::Stateless
                } else {
                    Delivery::Challenger
                };
                slot.pending = Some(fresh);
            } else {
                result = slot.active.handle_datagram(now_ms, datagram);
            }
        } else {
            // Trial: each engine acts only on what authenticates under its own keys.
            if let Some(p) = slot.pending.as_mut() {
                result = p.handle_datagram(now_ms, datagram);
            }
            let old = slot.active.handle_datagram(now_ms, datagram);
            if result.is_ok() {
                result = old;
            }
        }
        Self::settle(&mut self.unsent, key, slot);
        if slot.pending.is_none()
            && slot.retired.is_empty()
            && slot.active.is_stateless()
            && !slot.active.is_closed()
            && !slot.active.holds_partial_hello()
        {
            // The engine in this place went back to holding nothing (its partial ClientHello completed and was
            // answered with a HelloRetryRequest, or was thrown away): the place is given up.
            if let Some(mut s) = self.slots.remove(key) {
                drain(&mut self.unsent, key, &mut s.active);
            }
            if hello {
                delivery = Delivery::Stateless;
            }
        }
        result.map(|()| delivery)
    }

    /// The first ClientHello of an address: state is kept only if the engine keeps any.
    fn first(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<P>,
    ) -> Result<Delivery> {
        let mut engine = make()?;
        let result = engine.handle_datagram(now_ms, datagram);
        if holds_nothing(&engine) {
            drain(&mut self.unsent, key, &mut engine);
            return result.map(|()| Delivery::Stateless);
        }
        if self.slots.len() >= self.max_addresses {
            self.make_room();
        }
        if self.slots.len() >= self.max_addresses {
            return Err(Error::Invalid("association table is full"));
        }
        self.slots.insert(
            key.clone(),
            Slot {
                active: engine,
                pending: None,
                retired: Vec::new(),
            },
        );
        result.map(|()| Delivery::Existing)
    }

    /// Frees places that nothing depends on: ended associations, else one address that has sent only part of a
    /// ClientHello, which anyone can send from any address.
    fn make_room(&mut self) {
        self.collect();
        if self.slots.len() < self.max_addresses {
            return;
        }
        if let Some(k) = self.partial_place() {
            self.slots.remove(&k);
        }
    }

    /// An address whose place holds only part of a ClientHello.
    fn partial_place(&self) -> Option<K> {
        self.slots
            .iter()
            .find(|(_, s)| {
                s.pending.is_none()
                    && s.retired.is_empty()
                    && s.active.is_stateless()
                    && !s.active.is_closed()
            })
            .map(|(k, _)| k.clone())
    }

    /// Promotes a newcomer whose handshake completed, retires one that failed and drops one that keeps nothing.
    fn settle(unsent: &mut VecDeque<(K, Vec<u8>)>, key: &K, slot: &mut Slot<P>) {
        let Some(mut p) = slot.pending.take() else {
            return;
        };
        if p.is_established() {
            // The Finished verified: the previous association is abandoned (section 5.11 paragraph 1).
            let old = core::mem::replace(&mut slot.active, p);
            slot.retired.push(old);
        } else if p.is_closed() {
            slot.retired.push(p);
        } else if holds_nothing(&p) {
            // Still in its cookie exchange: what it answered is kept, the engine is not.
            drain(unsent, key, &mut p);
        } else {
            slot.pending = Some(p);
        }
    }

    /// The next datagram any engine wants to send, and the address key it goes to.
    pub fn poll_transmit(&mut self) -> Option<(K, Vec<u8>)> {
        if let Some(d) = self.unsent.pop_front() {
            return Some(d);
        }
        for (k, s) in &mut self.slots {
            if let Some(d) = s.active.poll_transmit() {
                return Some((k.clone(), d));
            }
            if let Some(d) = s.pending.as_mut().and_then(Peer::poll_transmit) {
                return Some((k.clone(), d));
            }
            for r in &mut s.retired {
                if let Some(d) = r.poll_transmit() {
                    return Some((k.clone(), d));
                }
            }
        }
        None
    }

    /// The next event of the associations in service, with the address key.
    pub fn poll_event(&mut self) -> Option<(K, P::Event)> {
        for (k, s) in &mut self.slots {
            if let Some(e) = s.active.poll_event() {
                return Some((k.clone(), e));
            }
        }
        None
    }

    /// When [`AssociationTable::handle_timeout`] is next due.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.slots
            .values()
            .flat_map(|s| {
                core::iter::once(&s.active)
                    .chain(s.pending.as_ref())
                    .filter_map(Peer::next_deadline)
            })
            .min()
    }

    /// Runs the timers of every engine; an engine whose budget is spent ends and is forgotten (its error is dropped,
    /// the peer is not answering).
    pub fn handle_timeout(&mut self, now_ms: u64) {
        for (k, s) in &mut self.slots {
            let _ = s.active.handle_timeout(now_ms);
            if let Some(p) = s.pending.as_mut() {
                let _ = p.handle_timeout(now_ms);
            }
            Self::settle(&mut self.unsent, k, s);
        }
    }

    /// Forgets the addresses whose engines are all over and have nothing left to send.
    pub fn collect(&mut self) {
        self.slots.retain(|_, s| {
            s.retired
                .retain_mut(|r| !r.is_closed() || r.poll_transmit().is_some());
            !(s.active.is_closed() && s.pending.is_none() && s.retired.is_empty())
        });
    }
}

impl<S: crate::dtls13_server::Signer> Peer for crate::dtls13_server::Server<S> {
    type Event = crate::dtls13_server::Event;

    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        Self::handle_datagram(self, now_ms, datagram)
    }

    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        Self::poll_transmit(self)
    }

    fn poll_event(&mut self) -> Option<Self::Event> {
        Self::poll_event(self)
    }

    fn next_deadline(&self) -> Option<u64> {
        Self::next_deadline(self)
    }

    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        Self::handle_timeout(self, now_ms)
    }

    fn is_established(&self) -> bool {
        Self::is_established(self)
    }

    fn is_closed(&self) -> bool {
        Self::is_closed(self)
    }

    fn is_stateless(&self) -> bool {
        Self::is_stateless(self)
    }

    fn holds_partial_hello(&self) -> bool {
        Self::holds_partial_hello(self)
    }
}

/// What [`PeerAddress`] needs of an engine: implemented by [`crate::dtls13_client::Client`] and
/// [`crate::dtls13_server::Server`]. Each method is the engine's own of that name.
pub trait PathPeer {
    /// Consumes one received datagram.
    ///
    /// # Errors
    ///
    /// The engine's own.
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()>;
    /// The clock reached the engine's `next_deadline`.
    ///
    /// # Errors
    ///
    /// The engine's own.
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()>;
    /// The handshake is complete and the association has not ended.
    fn is_established(&self) -> bool;
    /// The last datagram carried an authentic record newer than every one before it.
    fn received_newest_record(&self) -> bool;
    /// Both sides exchanged `rrc`.
    fn rrc_negotiated(&self) -> bool;
    /// Starts a return routability check.
    ///
    /// # Errors
    ///
    /// The engine's own.
    fn begin_path_validation(&mut self, now_ms: u64, enhanced: bool) -> Result<()>;
    /// How the last check ended, once.
    fn take_path_outcome(&mut self) -> Option<PathOutcome>;
    /// The next datagram for the current path.
    fn poll_transmit(&mut self) -> Option<Vec<u8>>;
    /// The next datagram for the new address.
    fn poll_path_probe(&mut self) -> Option<Vec<u8>>;
    /// The next answer to a challenge.
    fn poll_path_response(&mut self) -> Option<Vec<u8>>;
}

macro_rules! path_peer {
    () => {
        fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
            Self::handle_datagram(self, now_ms, datagram)
        }
        fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
            Self::handle_timeout(self, now_ms)
        }
        fn is_established(&self) -> bool {
            Self::is_established(self)
        }
        fn received_newest_record(&self) -> bool {
            Self::received_newest_record(self)
        }
        fn rrc_negotiated(&self) -> bool {
            Self::rrc_negotiated(self)
        }
        fn begin_path_validation(&mut self, now_ms: u64, enhanced: bool) -> Result<()> {
            Self::begin_path_validation(self, now_ms, enhanced)
        }
        fn take_path_outcome(&mut self) -> Option<PathOutcome> {
            Self::take_path_outcome(self)
        }
        fn poll_transmit(&mut self) -> Option<Vec<u8>> {
            Self::poll_transmit(self)
        }
        fn poll_path_probe(&mut self) -> Option<Vec<u8>> {
            Self::poll_path_probe(self)
        }
        fn poll_path_response(&mut self) -> Option<Vec<u8>> {
            Self::poll_path_response(self)
        }
    };
}

impl<A: Authenticator> PathPeer for crate::dtls13_client::Client<A> {
    path_peer!();
}

impl<S: crate::dtls13_server::Signer> PathPeer for crate::dtls13_server::Server<S> {
    path_peer!();
}

/// An address that sent the newest record and has not yet been shown to receive.
struct Candidate<A> {
    address: A,
    /// Octets of the authentic datagrams from it, and of the probes sent to it (RFC 9853 section 5 paragraph 1: the
    /// anti-amplification limit).
    received: usize,
    sent: usize,
}

enum Check<A> {
    /// The challenge went to this address.
    Basic(A),
    /// The challenge went out on the current path.
    Enhanced,
}

/// The address one association sends to, and the rule that may change it. `A` is the caller's address type. See the
/// module documentation.
pub struct PeerAddress<A: Clone + PartialEq> {
    current: A,
    candidate: Option<Candidate<A>>,
    check: Option<Check<A>>,
    enhanced: bool,
    out: VecDeque<(A, Vec<u8>)>,
}

impl<A: Clone + PartialEq> core::fmt::Debug for PeerAddress<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "PeerAddress(candidate: {}, checking: {})",
            self.candidate.is_some(),
            self.check.is_some()
        )
    }
}

impl<A: Clone + PartialEq> PeerAddress<A> {
    /// Starts with the address the association was set up with (the one the cookie exchange proved).
    #[must_use]
    pub const fn new(current: A) -> Self {
        Self {
            current,
            candidate: None,
            check: None,
            enhanced: false,
            out: VecDeque::new(),
        }
    }

    /// Uses the enhanced check of RFC 9853 section 5.2, against off-path attackers: the old path is asked first, and
    /// the new address is checked only if it answers `path_drop` or nothing.
    #[must_use]
    pub const fn with_enhanced_check(mut self) -> Self {
        self.enhanced = true;
        self
    }

    /// The address to send to.
    #[must_use]
    pub const fn current(&self) -> &A {
        &self.current
    }

    /// The address that sent the newest record, while it is not the current one.
    #[must_use]
    pub fn candidate(&self) -> Option<&A> {
        self.candidate.as_ref().map(|c| &c.address)
    }

    /// Gives the engine one datagram received from `from`. The engine delivers its data whatever the address (RFC 9146
    /// section 6 paragraph 4); this decides only where to send.
    ///
    /// # Errors
    ///
    /// The engine's own; the address is then unchanged.
    pub fn handle_datagram<P: PathPeer>(
        &mut self,
        peer: &mut P,
        now_ms: u64,
        from: A,
        datagram: &[u8],
    ) -> Result<()> {
        let result = peer.handle_datagram(now_ms, datagram);
        // RFC 9853 section 5.4: an answer goes to the address its challenge came from.
        while let Some(d) = peer.poll_path_response() {
            self.out.push_back((from.clone(), d));
        }
        result?;
        match peer.take_path_outcome() {
            Some(outcome) => self.on_outcome(peer, now_ms, outcome, Some(&from)),
            None if peer.received_newest_record() && peer.is_established() => {
                self.on_newest(peer, now_ms, from, datagram.len());
            }
            None => {}
        }
        self.take_probes(peer);
        Ok(())
    }

    /// The clock reached the engine's `next_deadline`.
    ///
    /// # Errors
    ///
    /// The engine's own.
    pub fn handle_timeout<P: PathPeer>(&mut self, peer: &mut P, now_ms: u64) -> Result<()> {
        peer.handle_timeout(now_ms)?;
        if let Some(outcome) = peer.take_path_outcome() {
            self.on_outcome(peer, now_ms, outcome, None);
        }
        self.take_probes(peer);
        Ok(())
    }

    /// The next datagram and where to send it.
    pub fn poll_transmit<P: PathPeer>(&mut self, peer: &mut P) -> Option<(A, Vec<u8>)> {
        self.out
            .pop_front()
            .or_else(|| Some((self.current.clone(), peer.poll_transmit()?)))
    }

    /// The application tested `address` itself (RFC 9146 section 6, the third condition): when it is still the
    /// [`candidate`](Self::candidate), it becomes the current address. False otherwise, and nothing changes.
    pub fn confirm(&mut self, address: &A) -> bool {
        if self.candidate() != Some(address) {
            return false;
        }
        self.current = address.clone();
        self.candidate = None;
        true
    }

    fn on_newest<P: PathPeer>(&mut self, peer: &mut P, now_ms: u64, from: A, len: usize) {
        if from == self.current {
            // The peer is (still) here: an earlier claim of another address is older than this datagram.
            self.candidate = None;
            return;
        }
        match self.candidate.as_mut() {
            Some(c) if c.address == from => c.received = c.received.saturating_add(len),
            _ => {
                self.candidate = Some(Candidate {
                    address: from.clone(),
                    received: len,
                    sent: 0,
                });
            }
        }
        // Refused (no random octets, a check of the caller's own): the address stays as it is.
        if self.check.is_none()
            && peer.rrc_negotiated()
            && peer.begin_path_validation(now_ms, self.enhanced).is_ok()
        {
            self.check = Some(if self.enhanced {
                Check::Enhanced
            } else {
                Check::Basic(from)
            });
        }
    }

    fn on_outcome<P: PathPeer>(
        &mut self,
        peer: &mut P,
        now_ms: u64,
        outcome: PathOutcome,
        from: Option<&A>,
    ) {
        let Some(check) = self.check.take() else {
            return;
        };
        match (check, outcome) {
            // The answer must come from the address that was asked, and that must still be the newest one (RFC 9853
            // section 5 paragraph 5: a second rebinding during a check binds nothing).
            (Check::Basic(asked), PathOutcome::Validated) => {
                if from == Some(&asked) {
                    self.confirm(&asked);
                }
            }
            (Check::Enhanced, PathOutcome::OldPathDropped | PathOutcome::TimedOut) => {
                // RFC 9853 section 5.2 steps 4 and 5: now the basic check of the new address.
                if let Some(address) = self.candidate().cloned() {
                    if peer.begin_path_validation(now_ms, false).is_ok() {
                        self.check = Some(Check::Basic(address));
                    }
                }
            }
            // Timed out, or the old path is still the preferred one: a new check starts with new data.
            _ => self.candidate = None,
        }
    }

    /// The `path_challenge` of a basic check goes to the address under test, within three times what came from it.
    fn take_probes<P: PathPeer>(&mut self, peer: &mut P) {
        if !matches!(self.check, Some(Check::Basic(_))) {
            return;
        }
        while let Some(d) = peer.poll_path_probe() {
            let Some(c) = self.candidate.as_mut() else {
                continue;
            };
            let sent = c.sent.saturating_add(d.len());
            if sent <= c.received.saturating_mul(3) {
                c.sent = sent;
                self.out.push_back((c.address.clone(), d));
            }
        }
    }
}
