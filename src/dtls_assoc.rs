//! A caller-side association table for DTLS 1.2 servers (RFC 6347 section 4.2.8, "Establishing New Associations with
//! Existing Parameters").
//!
//! [`crate::dtls_server::Server`] serves one association and never sees a socket. A server that listens on one port
//! keeps one engine per peer address; [`AssociationTable`] is that map, with the rule of section 4.2.8: an epoch-0
//! `ClientHello` from an address that already has an association starts a **second** engine, the old association is
//! **not destroyed**, and it is abandoned when, and only when, the newcomer's `Finished` verifies. The section also
//! allows giving the old one up after the cookie exchange alone; this table waits for the `Finished`. The DTLS 1.3
//! counterpart is [`crate::dtls13_assoc`].
//!
//! * A forged `ClientHello` from a spoofed source address cannot end an association: without a valid cookie the engine
//!   made for it keeps no state, answers with a `HelloVerifyRequest` and is dropped at once (RFC 6347 section 4.2.1).
//! * While two engines share an address, the newcomer is given every datagram. The association in service, once its
//!   handshake is complete, is given only the records of epoch 1 and later: what it can still need from its peer (a
//!   repeated `Finished`, data, alerts) is protected, so an unauthenticated plaintext record, such as a forged alert
//!   or the newcomer's own handshake, never reaches it. An engine drops what does not authenticate under its keys.
//! * A `ClientHello` goes to the engine that is still handshaking (its own retransmission, or its second hello with the
//!   cookie), else, when the association in service has completed its handshake, to a new one. A newcomer that stops
//!   half way holds that place until its retransmission budget is spent ([`AssociationTable::handle_timeout`]).
//!
//! The table keeps no clock and no socket: the caller passes the time and the address key, any `Ord` value of its
//! choosing, with each datagram, and sends what [`AssociationTable::poll_transmit`] yields to the address it names.
//! Without [`AssociationTable::with_connection_id_len`] it reads no Connection ID. Its memory is bounded: at most two engines for each of `max_addresses` addresses, and at
//! most [`UNSENT_LIMIT`] datagrams of engines it no longer holds (more are dropped, as a network may drop them). An
//! established association has no idle timeout: the caller ends it with [`AssociationTable::remove`].
//!
//! The closure that builds an engine must give every engine of one address the same cookie secret and the address as
//! [`Config::client_address`](crate::dtls_server::Config::client_address): the engine that checks a cookie is not the
//! one that made it.
//!
//! # Connection IDs (RFC 9146)
//!
//! With [`AssociationTable::with_connection_id_len`] the table serves engines whose
//! [`Config::connection_id`](crate::dtls_server::Config::connection_id) is a value of that length, and does what
//! RFC 9146 sections 3 and 6 ask of the receiver:
//!
//! * a datagram whose first record is of type `tls12_cid` is routed by the CID, not by the source address (section 3
//!   paragraph 11: "the CID is used to look up the connection and the security association"); a CID no association
//!   issued is ignored, since a record with a CID cannot start one. A record without the CID type is looked up by
//!   the source address, and the engine discards it when it is protected and a CID is expected.
//! * a CID record that comes from another address than the association's is **delivered** to the engine, which
//!   authenticates it like any other and passes its data on (section 6 paragraph 4), but the table **keeps sending to
//!   the old address**. The new address becomes a [`candidate`](AssociationTable::candidates) only when the record
//!   authenticated and is newer, by epoch and sequence number, than every one before it (section 6, conditions one and
//!   two: a replayed or reordered datagram changes nothing), and the association moves to it only after that address is
//!   shown to receive (condition three). Until then every datagram the engine sends still goes to the old address;
//! * with `rrc` negotiated ([`Config::rrc`](crate::dtls_server::Config::rrc)) the table proves the address itself with
//!   the basic return routability check of RFC 9853 section 5.1: [`AssociationTable::poll_transmit`] yields a
//!   `path_challenge` for the candidate, within three times the octets received from it, and the association moves when
//!   the `path_response` with its cookie comes back from there. Without `rrc`, or beside it, the application may show
//!   the same its own way and call [`AssociationTable::confirm_address`] (section 6 paragraph 5). An address that
//!   another association is held at is not taken over. A `path_challenge` of the peer is answered to the address it
//!   came from. The enhanced check (section 5.2) is not offered by the table. A newcomer's handshake beside a moved
//!   association stays at the address it came from.
//!
//! CIDs must differ between the associations of one table: two live associations with the same CID would be
//! indistinguishable, and the second is not reachable through its CID.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::dtls::Event;
use crate::dtls_frag::Fragment;
use crate::dtls_server::Server;
use crate::dtls13_assoc::PeerAddress;
use crate::error::{Error, Result};
use crate::record::{ContentType, DTLS_HEADER_LEN, split_datagram};
use crate::record_tls12::RETURN_ROUTABILITY_CHECK;

/// The content type of a record carrying a Connection ID, `tls12_cid` (RFC 9146 section 4).
const TLS12_CID: u8 = 25;
use crate::tls12_msg::handshake_type;

/// How many datagrams of engines that are no longer held (`HelloVerifyRequest`s, the alert of a failed newcomer) wait
/// for [`AssociationTable::poll_transmit`].
pub const UNSENT_LIMIT: usize = 64;

/// What the table did with a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// It went to the engine or engines held for the address.
    Existing,
    /// A `ClientHello` from an address whose association is established started a second engine; the association in
    /// service is kept.
    Challenger,
    /// The newcomer's `Finished` verified with this datagram: the previous association was abandoned and the one now at
    /// the address is new. Its events follow from [`AssociationTable::poll_event`].
    Replaced,
    /// A `ClientHello` was answered, or refused, without keeping anything (the cookie exchange).
    Stateless,
    /// Nothing is at the address and the datagram holds no `ClientHello`, or it holds nothing the association in
    /// service may read.
    Ignored,
}

struct Slot<K: Clone + PartialEq> {
    /// The association in service.
    active: Server,
    /// A newcomer that has not completed its handshake.
    pending: Option<Server>,
    /// The address of the association in service (the key of its slot) and the one that sent its newest authentic
    /// record and has not been shown to receive (RFC 9146 section 6).
    path: PeerAddress<K>,
}

/// A map from peer address to DTLS 1.2 server engine with the rules of RFC 6347 section 4.2.8. See the module
/// documentation.
pub struct AssociationTable<K: Ord + Clone> {
    slots: BTreeMap<K, Slot<K>>,
    max_addresses: usize,
    unsent: VecDeque<(K, Vec<u8>)>,
    /// The length of the Connection IDs the engines issue (0: none are used, the default).
    cid_len: usize,
    /// The CID an association receives with, to the address key it is held at.
    cids: BTreeMap<Vec<u8>, K>,
}

impl<K: Ord + Clone> core::fmt::Debug for AssociationTable<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AssociationTable({} addresses)", self.slots.len())
    }
}

/// Whether `datagram` carries a plaintext (epoch-0) `ClientHello` fragment.
fn has_client_hello(datagram: &[u8]) -> bool {
    split_datagram(datagram)
        .map_while(core::result::Result::ok)
        .any(|(header, payload)| {
            header.epoch == 0
                && header.content_type == ContentType::Handshake
                && Fragment::parse_all(payload).is_ok_and(|fragments| {
                    fragments
                        .iter()
                        .any(|f| f.msg_type == handshake_type::CLIENT_HELLO)
                })
        })
}

/// The records of `datagram` whose epoch is not 0, in order, when the engines issue CIDs of `cid_len` octets (0: none):
/// a `tls12_cid` record (RFC 9146 section 4) has the CID between the sequence number and the length.
fn protected_records(datagram: &[u8], cid_len: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut rest = datagram;
    while let Some(&first) = rest.first() {
        let is_cid = cid_len != 0 && first == TLS12_CID;
        let head = DTLS_HEADER_LEN + if is_cid { cid_len } else { 0 };
        let Some(h) = rest.get(..head) else { break };
        let known = first == RETURN_ROUTABILITY_CHECK || ContentType::from_u8(first).is_some();
        if !(is_cid || known) || h[1] != 0xFE {
            break;
        }
        let end = head + usize::from(u16::from_be_bytes([h[head - 2], h[head - 1]]));
        let Some(record) = rest.get(..end) else { break };
        if u16::from_be_bytes([h[3], h[4]]) != 0 {
            kept.extend_from_slice(record);
        }
        rest = &rest[end..];
    }
    kept
}

/// The Connection ID of the first record of `datagram`, when it is a `tls12_cid` record and `cid_len` octets of CID fit.
fn peek_cid(datagram: &[u8], cid_len: usize) -> Option<&[u8]> {
    if cid_len == 0 || datagram.first() != Some(&TLS12_CID) {
        return None;
    }
    datagram.get(11..11 + cid_len)
}

/// True for an engine that holds nothing worth keeping: no handshake state and no part of a `ClientHello`.
fn holds_nothing(engine: &Server) -> bool {
    engine.is_closed() || (engine.is_stateless() && !engine.holds_partial_hello())
}

/// Moves what an engine wants to send to the queue of the table.
fn drain<K: Clone>(unsent: &mut VecDeque<(K, Vec<u8>)>, key: &K, engine: &mut Server) {
    while let Some(d) = engine.poll_transmit() {
        if unsent.len() < UNSENT_LIMIT {
            unsent.push_back((key.clone(), d));
        }
    }
}

impl<K: Ord + Clone> AssociationTable<K> {
    /// An empty table that keeps state for at most `max_addresses` addresses.
    #[must_use]
    pub const fn new(max_addresses: usize) -> Self {
        Self {
            slots: BTreeMap::new(),
            max_addresses,
            unsent: VecDeque::new(),
            cid_len: 0,
            cids: BTreeMap::new(),
        }
    }

    /// Serves engines that issue Connection IDs of exactly `len` octets (their
    /// [`Config::connection_id`](crate::dtls_server::Config::connection_id)); see the module documentation. The length
    /// is what frames a record with a CID (RFC 9146 section 4: nothing in the record says how long the CID is). 0, the
    /// default, reads none.
    #[must_use]
    pub const fn with_connection_id_len(mut self, len: usize) -> Self {
        self.cid_len = len;
        self
    }

    /// Every association with an address waiting for its proof: `(current address, candidate address)`. The candidate
    /// sent the newest authentic record with the association's CID; show that it can receive (a datagram it has to
    /// answer, the application's own challenge, or a return routability check) and call
    /// [`AssociationTable::confirm_address`].
    pub fn candidates(&self) -> impl Iterator<Item = (&K, &K)> {
        self.slots
            .iter()
            .filter_map(|(k, s)| s.path.candidate().map(|c| (k, c)))
    }

    /// The caller has shown that `candidate` can receive: the association whose candidate it is now sends there
    /// (RFC 9146 section 6, the third condition). False, and nothing changes, when no association has `candidate` as
    /// its candidate (it was superseded by a newer record from the old address or another one, or never was one) or
    /// when another association is already held at that address.
    pub fn confirm_address(&mut self, candidate: &K) -> bool {
        if self.slots.contains_key(candidate) {
            return false;
        }
        let Some(from) = self
            .slots
            .iter()
            .find(|(_, s)| s.path.candidate() == Some(candidate))
            .map(|(k, _)| k.clone())
        else {
            return false;
        };
        let moved = self
            .slots
            .get_mut(&from)
            .is_some_and(|s| s.path.confirm(candidate));
        self.rekey(&from);
        moved
    }

    /// Moves the slot held at `home` to the address its path now sends to, if that changed. An address another
    /// association is held at is not taken over: the path goes back to `home`. A newcomer's handshake does not move: it
    /// belongs to the address its `ClientHello` came from, and is dropped when the table has no place for it there.
    fn rekey(&mut self, home: &K) {
        let Some(to) = self.slots.get(home).map(|s| s.path.current().clone()) else {
            return;
        };
        if to == *home {
            return;
        }
        if self.slots.contains_key(&to) {
            if let Some(slot) = self.slots.get_mut(home) {
                slot.path = PeerAddress::new(home.clone());
            }
            return;
        }
        let Some(mut slot) = self.slots.remove(home) else {
            return;
        };
        let newcomer = slot.pending.take();
        for k in self.cids.values_mut().filter(|k| *k == home) {
            k.clone_from(&to);
        }
        self.slots.insert(to, slot);
        if let Some(engine) = newcomer {
            if self.slots.len() < self.max_addresses {
                self.slots.insert(
                    home.clone(),
                    Slot {
                        active: engine,
                        pending: None,
                        path: PeerAddress::new(home.clone()),
                    },
                );
            }
            // The newcomer's CID is found at `home` again, and a dropped one's is forgotten.
            self.purge_cids();
            self.reindex(home);
        }
    }

    /// The address key the association (in service or a newcomer) with CID `cid` is held at.
    fn lookup_cid(&self, cid: &[u8]) -> Option<K> {
        let key = self.cids.get(cid)?;
        let slot = self.slots.get(key)?;
        core::iter::once(&slot.active)
            .chain(slot.pending.as_ref())
            .any(|e| e.connection_ids().is_some_and(|(own, _)| own == cid))
            .then(|| key.clone())
    }

    /// Records the CIDs the engines at `key` receive with, so that their datagrams can be found by them. A CID that
    /// another live association already holds is not taken over.
    fn reindex(&mut self, key: &K) {
        if self.cid_len == 0 {
            return;
        }
        let Some(slot) = self.slots.get(key) else {
            return;
        };
        let own: Vec<Vec<u8>> = core::iter::once(&slot.active)
            .chain(slot.pending.as_ref())
            .filter_map(|e| e.connection_ids().map(|(own, _)| own.to_vec()))
            .filter(|own| !own.is_empty())
            .collect();
        for cid in own {
            if self.lookup_cid(&cid).is_none() {
                self.cids.insert(cid, key.clone());
            }
        }
    }

    /// A record with CID `cid` from `from`, which is not the address the association is held at (`home`): RFC 9146
    /// section 6. The association in service reads it (its data is delivered whatever the address, paragraph 4); the
    /// address it sends to stays `home` until `from` is proven, by the return routability check or
    /// [`AssociationTable::confirm_address`].
    fn handle_moved(
        &mut self,
        home: &K,
        from: &K,
        now_ms: u64,
        datagram: &[u8],
    ) -> Result<Delivery> {
        let Some(slot) = self.slots.get_mut(home) else {
            return Ok(Delivery::Ignored);
        };
        // A newcomer's handshake is not moved between addresses: only the association in service takes this.
        if !slot.active.finished_verified() {
            return Ok(Delivery::Ignored);
        }
        let result = slot
            .path
            .handle_datagram(&mut slot.active, now_ms, from.clone(), datagram);
        self.rekey(home);
        result.map(|()| Delivery::Existing)
    }

    /// How many addresses the table keeps state for.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True when the table keeps no state.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The association in service at `key`.
    #[must_use]
    pub fn active(&self, key: &K) -> Option<&Server> {
        self.slots.get(key).map(|s| &s.active)
    }

    /// The association in service at `key`, mutably (to send application data or to close it).
    pub fn active_mut(&mut self, key: &K) -> Option<&mut Server> {
        self.slots.get_mut(key).map(|s| &mut s.active)
    }

    /// True when `key` has a newcomer that has not completed its handshake.
    #[must_use]
    pub fn has_pending(&self, key: &K) -> bool {
        self.slots.get(key).is_some_and(|s| s.pending.is_some())
    }

    /// Forgets `key` and returns the association that was in service; a newcomer there is dropped.
    pub fn remove(&mut self, key: &K) -> Option<Server> {
        let removed = self.slots.remove(key).map(|s| s.active);
        self.purge_cids();
        removed
    }

    /// Forgets the CIDs of associations that are no longer held.
    fn purge_cids(&mut self) {
        let slots = &self.slots;
        self.cids.retain(|cid, k| {
            slots.get(k).is_some_and(|s| {
                core::iter::once(&s.active)
                    .chain(s.pending.as_ref())
                    .any(|e| {
                        e.connection_ids()
                            .is_some_and(|(own, _)| own == cid.as_slice())
                    })
            })
        });
    }

    /// Gives one received datagram from `key` to the engines. `make` builds a server engine for that address and runs
    /// only when a `ClientHello` needs a new one. Call [`AssociationTable::poll_transmit`] and
    /// [`AssociationTable::poll_event`] until both return `None` after every call.
    ///
    /// # Errors
    ///
    /// The error of `make`; the error of an engine that ended its association with this datagram (the other engine of
    /// the address is not affected: [`AssociationTable::active`] tells which one is over); [`Error::Invalid`] when a
    /// new address needs state and the table is full.
    pub fn handle_datagram(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<Server>,
    ) -> Result<Delivery> {
        // RFC 9146 section 3 paragraph 11: a record with a CID is looked up by the CID, not by the 5-tuple.
        if let Some(cid) = peek_cid(datagram, self.cid_len) {
            return match self.lookup_cid(cid) {
                Some(home) if home != *key => self.handle_moved(&home, key, now_ms, datagram),
                Some(_) => self.handle_here(key, now_ms, datagram, make),
                None => Ok(Delivery::Ignored),
            };
        }
        self.handle_here(key, now_ms, datagram, make)
    }

    /// The datagram of the address `key` holds an association for (or may start one).
    fn handle_here(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<Server>,
    ) -> Result<Delivery> {
        let hello = has_client_hello(datagram);
        let over = self
            .slots
            .get(key)
            .is_some_and(|s| s.active.is_closed() && s.pending.is_none());
        if hello && over {
            // Nothing is in service: there is nothing to protect.
            if let Some(mut s) = self.slots.remove(key) {
                drain(&mut self.unsent, key, &mut s.active);
            }
        }
        let cid_len = self.cid_len;
        let Some(slot) = self.slots.get_mut(key) else {
            return if hello {
                self.first(key, now_ms, datagram, make)
            } else {
                Ok(Delivery::Ignored)
            };
        };

        let mut result = Ok(());
        let mut delivery = Delivery::Existing;
        if hello {
            if let Some(p) = slot.pending.as_mut() {
                result = p.handle_datagram(now_ms, datagram);
            } else if slot.active.finished_verified() {
                // A new handshake beside the association, which stays until the newcomer's Finished verifies
                // (section 4.2.8).
                let mut fresh = make()?;
                result = fresh.handle_datagram(now_ms, datagram);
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
            if let Some(p) = slot.pending.as_mut() {
                result = p.handle_datagram(now_ms, datagram);
            }
            if slot.pending.as_ref().is_some_and(Server::finished_verified) {
                // The datagram was the newcomer's: the old association is abandoned below.
            } else if slot.active.finished_verified() {
                let records = protected_records(datagram, cid_len);
                if !records.is_empty() {
                    result = result.and(slot.path.handle_datagram(
                        &mut slot.active,
                        now_ms,
                        key.clone(),
                        &records,
                    ));
                } else if slot.pending.is_none() {
                    delivery = Delivery::Ignored;
                }
            } else {
                result = result.and(slot.path.handle_datagram(
                    &mut slot.active,
                    now_ms,
                    key.clone(),
                    datagram,
                ));
            }
        }
        if Self::settle(&mut self.unsent, key, slot) {
            delivery = Delivery::Replaced;
        }
        if slot.pending.is_none()
            && !slot.active.finished_verified()
            && holds_nothing(&slot.active)
            && !slot.active.has_events()
        {
            drain(&mut self.unsent, key, &mut slot.active);
            self.slots.remove(key);
            if hello {
                delivery = Delivery::Stateless;
            }
        }
        self.reindex(key);
        result.map(|()| delivery)
    }

    /// The first `ClientHello` of an address: state is kept only if the engine keeps any.
    fn first(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<Server>,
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
                path: PeerAddress::new(key.clone()),
            },
        );
        self.reindex(key);
        result.map(|()| Delivery::Existing)
    }

    /// Frees places that nothing depends on: ended associations, else one address that has sent only part of a
    /// `ClientHello`, which anyone can send from any address.
    fn make_room(&mut self) {
        self.collect();
        if self.slots.len() < self.max_addresses {
            return;
        }
        let partial = self
            .slots
            .iter()
            .find(|(_, s)| s.pending.is_none() && s.active.is_stateless())
            .map(|(k, _)| k.clone());
        if let Some(k) = partial {
            self.slots.remove(&k);
            self.purge_cids();
        }
    }

    /// Promotes a newcomer whose `Finished` verified (true), and drops one that keeps nothing.
    fn settle(unsent: &mut VecDeque<(K, Vec<u8>)>, key: &K, slot: &mut Slot<K>) -> bool {
        let Some(mut p) = slot.pending.take() else {
            return false;
        };
        if p.finished_verified() {
            // The previous association is abandoned (section 4.2.8), with whatever it had still to send.
            slot.active = p;
            slot.path = PeerAddress::new(key.clone());
            true
        } else {
            if holds_nothing(&p) {
                drain(unsent, key, &mut p);
            } else {
                slot.pending = Some(p);
            }
            false
        }
    }

    /// The next datagram to send and the address key it goes to.
    pub fn poll_transmit(&mut self) -> Option<(K, Vec<u8>)> {
        if let Some(d) = self.unsent.pop_front() {
            return Some(d);
        }
        for (k, s) in &mut self.slots {
            // A challenge goes to the address under test and an answer to where its challenge came from.
            if let Some(out) = s.path.poll_transmit(&mut s.active) {
                return Some(out);
            }
            if let Some(d) = s.pending.as_mut().and_then(Server::poll_transmit) {
                return Some((k.clone(), d));
            }
        }
        None
    }

    /// The next event of the associations in service, with the address key.
    pub fn poll_event(&mut self) -> Option<(K, Event)> {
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
                    .filter_map(Server::next_deadline)
            })
            .min()
    }

    /// Runs the timers of every engine. A handshake whose retransmission budget is spent ends; its error is dropped
    /// (the peer is not answering).
    pub fn handle_timeout(&mut self, now_ms: u64) {
        for (k, s) in &mut self.slots {
            // The only error is the spent budget, which `is_closed` then shows.
            let _ = s.path.handle_timeout(&mut s.active, now_ms);
            if let Some(p) = s.pending.as_mut() {
                let _ = p.handle_timeout(now_ms);
            }
            Self::settle(&mut self.unsent, k, s);
        }
    }

    /// Forgets the addresses whose association is over, with no newcomer and no event left to read; what they had still
    /// to send is kept for [`AssociationTable::poll_transmit`].
    pub fn collect(&mut self) {
        let unsent = &mut self.unsent;
        self.slots.retain(|k, s| {
            let over = s.active.is_closed() && s.pending.is_none() && !s.active.has_events();
            if over {
                drain(unsent, k, &mut s.active);
            }
            !over
        });
        self.purge_cids();
    }
}
