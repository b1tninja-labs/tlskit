//! A caller-side association table for DTLS 1.3 servers (RFC 9147 section 5.11, "Establishing New Associations with
//! Existing Parameters").
//!
//! The engines of this crate serve one association each and never see a socket. A server that listens on one port keeps
//! one engine per peer address; [`AssociationTable`] is that map, with the one rule section 5.11 adds: an epoch-0
//! ClientHello that arrives from an address that already has an association starts a **second** engine, and the old
//! association is **not destroyed** until the newcomer has shown that its address is reachable by completing a
//! handshake (a verifiable Finished); then, and only then, the old association is abandoned.
//!
//! * A forged ClientHello from a spoofed source address cannot end an association: the engine of the newcomer stays
//!   in its stateless cookie exchange (or fails its handshake) and the established one goes on serving.
//! * While two engines share an address, a record cannot always be attributed to one of them (section 5.11 paragraph 2:
//!   "trial decryption may be necessary"). Every datagram that is not a ClientHello is offered to both engines; an
//!   engine drops what does not authenticate under its keys, silently, so exactly the one it belongs to acts on it.
//!   (A Connection ID would make the choice exact; the table does not read one.)
//! * A ClientHello goes to the engine that is still handshaking (its own retransmission or its second ClientHello after
//!   a HelloRetryRequest), else, when every engine at that address is established, it starts a new one.
//!
//! The table is generic over [`Peer`], which [`crate::dtls13_server::Server`] implements, and keeps no clock and no
//! socket: the caller passes the time and the address key (anything `Ord`) with each datagram, and sends what
//! [`AssociationTable::poll_transmit`] yields to the address it names.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::dtls_frag::Fragment;
use crate::dtls13::{ContentType13, Record13, split_datagram};
use crate::error::{Error, Result};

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
}

/// Where a datagram went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// To the engine of an association that exists or was just started for a first ClientHello.
    Existing,
    /// An epoch-0 ClientHello arrived from an address whose association is established: a second engine was started
    /// and the old association is kept until the new one completes its handshake (RFC 9147 section 5.11).
    Challenger,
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
}

impl<K: Ord + Clone, P: Peer> core::fmt::Debug for AssociationTable<K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AssociationTable({} addresses)", self.slots.len())
    }
}

/// Whether `datagram` carries a plaintext (epoch-0) ClientHello fragment.
fn has_client_hello(datagram: &[u8]) -> bool {
    for rec in split_datagram(datagram, 0) {
        let Ok(Record13::Plaintext(p)) = rec else {
            return false;
        };
        if p.content_type != ContentType13::Handshake {
            continue;
        }
        if Fragment::parse_all(p.fragment).is_ok_and(|fs| {
            fs.iter()
                .any(|f| f.msg_type == crate::dtls13_flight::CLIENT_HELLO)
        }) {
            return true;
        }
    }
    false
}

impl<K: Ord + Clone, P: Peer> AssociationTable<K, P> {
    /// An empty table that holds at most `max_addresses` addresses (a datagram from a new address beyond that is
    /// refused with `Error::Invalid`: the caller bounds its memory).
    #[must_use]
    pub const fn new(max_addresses: usize) -> Self {
        Self {
            slots: BTreeMap::new(),
            max_addresses,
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

    /// Gives one received datagram from `key` to the engines. `make` builds a server engine (the caller's
    /// configuration, cookie secret and address) and runs only when a new engine is needed.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a new address when the table is full; the error of `make`; the error of an engine that
    /// ended its association with this datagram (the other engine of the address is not affected).
    pub fn handle_datagram(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<P>,
    ) -> Result<Delivery> {
        let hello = has_client_hello(datagram);
        if !self.slots.contains_key(key) {
            if self.slots.len() >= self.max_addresses {
                return Err(Error::Invalid("association table is full"));
            }
            let mut active = make()?;
            let r = active.handle_datagram(now_ms, datagram);
            self.slots.insert(
                key.clone(),
                Slot {
                    active,
                    pending: None,
                    retired: Vec::new(),
                },
            );
            return r.map(|()| Delivery::Existing);
        }
        let slot = self.slots.get_mut(key).ok_or(Error::Invalid("slot"))?;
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
                slot.pending = Some(fresh);
                delivery = Delivery::Challenger;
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
        Self::settle(slot);
        result.map(|()| delivery)
    }

    /// Promotes a newcomer whose handshake completed, and drops one that failed.
    fn settle(slot: &mut Slot<P>) {
        let Some(p) = slot.pending.as_ref() else {
            return;
        };
        if p.is_established() {
            if let Some(newcomer) = slot.pending.take() {
                // The Finished verified: the previous association is abandoned (section 5.11 paragraph 1).
                let old = core::mem::replace(&mut slot.active, newcomer);
                slot.retired.push(old);
            }
        } else if p.is_closed() {
            if let Some(failed) = slot.pending.take() {
                slot.retired.push(failed);
            }
        }
    }

    /// The next datagram any engine wants to send, and the address key it goes to.
    pub fn poll_transmit(&mut self) -> Option<(K, Vec<u8>)> {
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
        for s in self.slots.values_mut() {
            let _ = s.active.handle_timeout(now_ms);
            if let Some(p) = s.pending.as_mut() {
                let _ = p.handle_timeout(now_ms);
            }
            Self::settle(s);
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
}
