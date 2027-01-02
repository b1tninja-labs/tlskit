//! DTLS 1.3 beyond the 1-RTT handshake of `tests/dtls13.rs`: pre-shared keys, resumption and 0-RTT early data (RFC 9147
//! sections 5.1, 5.6, 5.9 and 6.1 with RFC 9846 sections 4.3.9 to 4.3.11, 4.7.1, 7.1 and 8), client certificates and
//! post-handshake authentication, the dual-stack DTLS 1.2/1.3 client and server, the caller-side association table,
//! Connection IDs (RFC 9146) and the return routability check (RFC 9853).
//!
//! Evidence, stated plainly: there is no third-party DTLS 1.3 peer (Git's OpenSSL 3.5.6 has no DTLS 1.3), so the
//! evidence is the crate's own client and server over the simulated network of `tests/dtls13_support` (loss, duplication,
//! reordering, small datagrams), an independent computation of the PSK binder and the early traffic keys written in this
//! file from the RFC text, and hostile-datagram sweeps under `catch_unwind`. Notes: `docs/notes/dtls13-rest.md`;
//! mutation record: `docs/notes/mutations-dtls13-rest.md`.
#![allow(missing_docs, dead_code)]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::field_reassign_with_default,
    clippy::collapsible_if,
    clippy::needless_range_loop,
    clippy::cloned_ref_to_slice_refs,
    clippy::too_many_arguments
)]

mod common;
mod dtls13_support;
mod keylog_support;

use keylog_support::{Recorder, labels};
use std::sync::{Arc, Mutex};

use dtls13_support::*;
use tlskit::dtls13::ContentType13;
use tlskit::dtls13_client::{Client, EarlyState, Event};
use tlskit::dtls13_psk::{PskOffer, ServerPsk};
use tlskit::error::{Alert, Error};
use tlskit::hash::Hash;
use tlskit::resume::{EarlyDataParams, ExternalPsk, KdfHash, MemoryPskStore, Ticket13};
use tlskit::sha2::Sha256;
use tlskit::tls13_server_resume::{
    AntiReplay, EarlyDataPolicy, ExternalPskConfig, ReplayDefence, ReplayQuery, ReplayState,
    Resumption13, TicketKey,
};

// ---------------------------------------------------------------------------------------------------------------
// Helpers.

fn lossless() -> Net {
    Net {
        latency_ms: 5,
        ..Net::default()
    }
}

/// A shared handle on one anti-replay store: two server instances of one deployment.
#[derive(Clone)]
struct Shared(Arc<Mutex<ReplayState>>);

impl AntiReplay for Shared {
    fn record(&mut self, q: &ReplayQuery<'_>) -> bool {
        self.0.lock().unwrap().record(q)
    }
}

/// The infallible randomness the ticket issuer takes.
struct IssuerRandom(common::Rng);

impl tlskit::tls12::Random for IssuerRandom {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
        Ok(())
    }
}

fn resumption(seed: u64) -> Resumption13 {
    resumption_with_key(0x77, seed)
}

fn resumption_with_key(key: u8, seed: u64) -> Resumption13 {
    Resumption13::new(
        TicketKey::new([key; 32]),
        Box::new(IssuerRandom(common::Rng(seed))),
    )
}

fn early_policy(store: &Shared, max: u32) -> EarlyDataPolicy {
    EarlyDataPolicy::new(
        max,
        ReplayDefence::ClientHelloRecording(Box::new(store.clone())),
    )
}

fn store() -> Shared {
    // Retention 20 s (twice the freshness window), started at 0: early data is accepted from t = 20 s on.
    Shared(Arc::new(Mutex::new(ReplayState::new(20_000, 64, 0))))
}

fn sim_with(
    pmtu: usize,
    offer: PskOffer,
    psk: Option<ServerPsk>,
    ccfg: impl FnOnce(&mut tlskit::dtls13_client::Config),
    scfg: impl FnOnce(&mut tlskit::dtls13_server::Config),
    net: Net,
    seed: u64,
    start_ms: u64,
) -> Sim {
    let mut c = client_cfg(pmtu);
    ccfg(&mut c);
    let mut s = server_cfg(pmtu);
    scfg(&mut s);
    let client = Client::new_with_psks(c, random(seed), Auth::default(), start_ms, offer).unwrap();
    let mut server = new_server(s, seed + 100);
    if let Some(p) = psk {
        server = server.with_psks(p);
    }
    let mut sim = Sim::new(client, server, net, seed + 1000);
    sim.now = start_ms;
    sim
}

/// A first, full handshake that ends with a ticket in the client's hands. Returns the tickets and the time.
fn first_handshake(
    pmtu: usize,
    net: Net,
    seed: u64,
    early: Option<&Shared>,
) -> (Vec<Ticket13>, Sim) {
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(seed + 5));
    if let Some(s) = early {
        psk.early_data = Some(early_policy(s, 1000));
    }
    let mut offer = PskOffer::default();
    offer.request_tickets = true;
    let mut sim = sim_with(pmtu, offer, Some(psk), |_| {}, |_| {}, net, seed, 0);
    sim.run(60_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    let tickets = sim.client.take_tickets();
    (tickets, sim)
}

fn has_early_event(events: &[Event], data: &[u8]) -> bool {
    events
        .iter()
        .any(|e| matches!(e, Event::EarlyData(d) if d == data))
}

// ---------------------------------------------------------------------------------------------------------------
// PSK and resumption.

#[test]
fn psk_resumption_external_psks_and_the_label_prefix() {
    use tlskit::dtls13_psk::PskOffer;
    // A full handshake sends a ticket; the client turns it into a PSK under the dtls13 labels.
    let (mut tickets, first) = first_handshake(1200, lossless(), 1, None);
    assert_eq!(
        tickets.len(),
        1,
        "one NewSessionTicket per connection by default"
    );
    assert!(
        first
            .cevents
            .iter()
            .any(|e| matches!(e, Event::NewSessionTicket(_)))
    );
    assert!(!first.client.psk_accepted() && !first.server.psk_used());
    assert_eq!(first.client.authenticator().calls.len(), 1);
    let ticket = tickets.remove(0);
    assert_eq!(ticket.server_name(), "example.test");

    // Resumption over several network conditions and datagram sizes: no certificate, same suite, data flows.
    for (pmtu, net, seed) in [
        (1200, lossless(), 10u64),
        (
            200,
            Net {
                latency_ms: 10,
                jitter_ms: 6,
                loss_permille: 150,
                dup_permille: 100,
                ..Net::default()
            },
            11,
        ),
        (
            120,
            Net {
                latency_ms: 4,
                jitter_ms: 3,
                loss_permille: 250,
                dup_permille: 50,
                ..Net::default()
            },
            12,
        ),
    ] {
        let (mut ts, _) = first_handshake(1200, lossless(), seed, None);
        let t = ts.remove(0);
        let mut psk = ServerPsk::default();
        psk.resumption = Some(resumption(seed + 5));
        let mut offer = PskOffer::default();
        offer.ticket = Some(t);
        let mut sim = sim_with(pmtu, offer, Some(psk), |_| {}, |_| {}, net, seed, 100_000);
        sim.run(100_000 + 200_000);
        assert!(
            sim.handshake_done(),
            "pmtu {pmtu}: {:?} {:?}",
            sim.cerr,
            sim.serr
        );
        assert!(
            sim.client.psk_accepted() && sim.server.psk_used(),
            "pmtu {pmtu}"
        );
        assert!(
            sim.client.authenticator().calls.is_empty(),
            "a resumed handshake has no certificate to judge"
        );
        assert!(sim.client.peer_certificates().is_empty());
        assert_eq!(sim.client.named_group(), sim.server.named_group());
        for i in 0..30u8 {
            sim.send_client(&[b'c', i]);
            sim.send_server(&[b's', i]);
            let t = sim.now + 40;
            sim.run(t);
        }
        let t = sim.now + 30_000;
        sim.run(t);
        assert!(!app_data(&sim.sevents).is_empty() && !app_data(&sim.cevents).is_empty());
    }

    // The same ticket does not resume twice on the client: the offer consumed it (one use), and a server that does not
    // know the key answers with a full handshake that the Authenticator judges.
    let (mut ts, _) = first_handshake(1200, lossless(), 20, None);
    let mut offer = PskOffer::default();
    offer.ticket = Some(ts.remove(0));
    let mut other = ServerPsk::default();
    other.resumption = Some(resumption_with_key(0x78, 1));
    let mut sim = sim_with(
        1200,
        offer,
        Some(other),
        |_| {},
        |_| {},
        lossless(),
        20,
        100_000,
    );
    sim.run(200_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(!sim.client.psk_accepted() && !sim.server.psk_used());
    assert_eq!(sim.client.authenticator().calls.len(), 1, "full handshake");

    // A ticket altered in one octet is not recognised either (the server falls back to a full handshake)...
    let (mut ts, _) = first_handshake(1200, lossless(), 21, None);
    let t = ts.remove(0);
    let mut id = t.identity().to_vec();
    id[20] ^= 1;
    let bent = Ticket13::from_parts(
        &id,
        t.psk(),
        t.lifetime_secs(),
        t.age_add(),
        t.received_at_ms(),
        t.suite(),
        t.hash(),
        t.server_name(),
    )
    .unwrap();
    let mut offer = PskOffer::default();
    offer.ticket = Some(bent);
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(26));
    let mut sim = sim_with(
        1200,
        offer,
        Some(psk),
        |_| {},
        |_| {},
        lossless(),
        21,
        100_000,
    );
    sim.run(200_000);
    assert!(sim.handshake_done() && !sim.server.psk_used());

    // ...and a right ticket with a wrong PSK fails the binder: decrypt_error, and the server ends.
    let (mut ts, _) = first_handshake(1200, lossless(), 22, None);
    let t = ts.remove(0);
    let mut wrong = t.psk().to_vec();
    wrong[0] ^= 1;
    let bent = Ticket13::from_parts(
        t.identity(),
        &wrong,
        t.lifetime_secs(),
        t.age_add(),
        t.received_at_ms(),
        t.suite(),
        t.hash(),
        t.server_name(),
    )
    .unwrap();
    let mut offer = PskOffer::default();
    offer.ticket = Some(bent);
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(27));
    let mut sim = sim_with(
        1200,
        offer,
        Some(psk),
        |_| {},
        |_| {},
        lossless(),
        22,
        100_000,
    );
    sim.run(200_000);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::DecryptError)));
    assert!(!sim.server.is_established());

    // External PSKs: found by identity, no certificate, the binder label is `ext binder`.
    let ext = || ExternalPsk::new(b"device-17", &[0x42; 32], KdfHash::Sha256).unwrap();
    let mut store = MemoryPskStore::default();
    store.insert(ext());
    let mut psk = ServerPsk::default();
    psk.external = Some(ExternalPskConfig::new(Box::new(store)));
    let mut offer = PskOffer::default();
    offer.external = vec![ext()];
    let mut sim = sim_with(1200, offer, Some(psk), |_| {}, |_| {}, lossless(), 30, 0);
    sim.run(60_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(sim.client.psk_accepted() && sim.server.psk_used());
    assert!(sim.client.authenticator().calls.is_empty());
    // An unknown identity is ignored: the handshake falls back to a certificate.
    let mut store = MemoryPskStore::default();
    store.insert(ExternalPsk::new(b"someone-else", &[0x42; 32], KdfHash::Sha256).unwrap());
    let mut psk = ServerPsk::default();
    psk.external = Some(ExternalPskConfig::new(Box::new(store)));
    let mut offer = PskOffer::default();
    offer.external = vec![ext()];
    let mut sim = sim_with(1200, offer, Some(psk), |_| {}, |_| {}, lossless(), 31, 0);
    sim.run(60_000);
    assert!(sim.handshake_done() && !sim.server.psk_used());
    // A wrong secret under a known identity: decrypt_error.
    let mut store = MemoryPskStore::default();
    store.insert(ExternalPsk::new(b"device-17", &[0x43; 32], KdfHash::Sha256).unwrap());
    let mut psk = ServerPsk::default();
    psk.external = Some(ExternalPskConfig::new(Box::new(store)));
    let mut offer = PskOffer::default();
    offer.external = vec![ext()];
    let mut sim = sim_with(1200, offer, Some(psk), |_| {}, |_| {}, lossless(), 32, 0);
    sim.run(60_000);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::DecryptError)));
}

#[test]
fn a_resumption_after_a_hello_retry_request_binds_the_binder_to_the_retry_transcript() {
    // Default server: the cookie exchange runs, so the second ClientHello carries binders over
    // `message_hash(ClientHello1) || HelloRetryRequest || Truncate(ClientHello2)` (RFC 9846 section 4.3.11.2).
    let (mut ts, _) = first_handshake(1200, lossless(), 40, None);
    let mut offer = PskOffer::default();
    offer.ticket = Some(ts.remove(0));
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(45));
    let mut sim = sim_with(
        1200,
        offer,
        Some(psk),
        |_| {},
        |_| {},
        lossless(),
        40,
        100_000,
    );
    sim.run(200_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(sim.client.psk_accepted() && sim.server.psk_used());
    // Two ClientHello datagrams on the wire (the cookie exchange happened).
    let hellos = sim
        .datagrams(Dir::ClientToServer)
        .iter()
        .filter(|d| d[0] == 22)
        .count();
    assert!(hellos >= 2, "the cookie exchange ran: {hellos}");
}

// ---------------------------------------------------------------------------------------------------------------
// 0-RTT early data.

fn resumed_sim(
    ticket: Ticket13,
    early: bool,
    server_early: Option<&Shared>,
    skip_cookie: bool,
    pmtu: usize,
    net: Net,
    seed: u64,
    start_ms: u64,
) -> Sim {
    let mut offer = PskOffer::default();
    offer.ticket = Some(ticket);
    offer.early_data = early;
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(seed + 5));
    psk.skip_cookie_for_psk = skip_cookie;
    if let Some(s) = server_early {
        psk.early_data = Some(early_policy(s, 1000));
    }
    sim_with(pmtu, offer, Some(psk), |_| {}, |_| {}, net, seed, start_ms)
}

#[test]
fn zero_rtt_early_data_is_opt_in_bounded_and_accepted_only_by_a_server_that_defends_it() {
    let defence = store();
    let (mut ts, first) = first_handshake(1200, lossless(), 50, Some(&defence));
    let ticket = ts.remove(0);
    // The ticket carries the early_data extension because the server's policy allows it.
    assert!(
        ticket
            .early_data()
            .is_some_and(|p| p.max_early_data_size == 1000)
    );
    assert!(!first.client.is_closed());

    // Off by default: a client that was not asked to offer early data neither offers nor can send it.
    let (mut ts2, _) = first_handshake(1200, lossless(), 51, Some(&defence));
    let mut sim = resumed_sim(
        ts2.remove(0),
        false,
        Some(&defence),
        true,
        1200,
        lossless(),
        51,
        100_000,
    );
    assert_eq!(sim.client.early_data_state(), EarlyState::NotOffered);
    assert!(sim.client.send_early_data(b"x").is_err());
    sim.run(200_000);
    assert!(sim.handshake_done() && sim.server.psk_used() && !sim.server.early_data_accepted());

    // Accepted: the server skips the cookie exchange for a verified PSK (RFC 9147 section 5.1 paragraph 14), the
    // client's epoch-1 record is delivered as EarlyData before the handshake completes, and the client learns it.
    let mut sim = resumed_sim(
        ticket,
        true,
        Some(&defence),
        true,
        1200,
        lossless(),
        50,
        100_000,
    );
    assert_eq!(sim.client.early_data_state(), EarlyState::Offered);
    sim.client.send_early_data(b"hello 0-rtt").unwrap();
    // More than the PSK allows is refused and nothing is sent.
    assert!(matches!(
        sim.client.send_early_data(&[0u8; 1000]),
        Err(Error::TooLong(_))
    ));
    sim.run(200_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(sim.server.early_data_accepted());
    assert_eq!(sim.client.early_data_state(), EarlyState::Accepted);
    assert!(has_early_event(&sim.sevents, b"hello 0-rtt"));
    assert!(events_have(&sim.cevents, |e| matches!(
        e,
        Event::EarlyDataAccepted
    )));
    // The early record travelled in epoch 1 (unified header epoch bits 01).
    let early_records = sim
        .datagrams(Dir::ClientToServer)
        .iter()
        .filter(|d| d[0] & 0xE0 == 0x20 && d[0] & 3 == 1)
        .count();
    assert_eq!(early_records, 1);
    // After the handshake the client cannot send early data any more.
    assert!(sim.client.send_early_data(b"late").is_err());

    // Without the opt-in on the server (no early policy) the offer is rejected and the handshake goes on as 1-RTT.
    let (mut ts3, _) = first_handshake(1200, lossless(), 52, Some(&defence));
    let mut sim = resumed_sim(
        ts3.remove(0),
        true,
        None,
        true,
        1200,
        lossless(),
        52,
        100_000,
    );
    sim.client.send_early_data(b"unwanted").unwrap();
    sim.run(200_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(!sim.server.early_data_accepted());
    assert!(!sim.sevents.iter().any(|e| matches!(e, Event::EarlyData(_))));
    assert_eq!(sim.client.early_data_state(), EarlyState::Rejected);
    assert!(events_have(&sim.cevents, |e| matches!(
        e,
        Event::EarlyDataRejected
    )));
    assert!(sim.server.psk_used(), "the PSK itself is still accepted");
}

#[test]
fn a_hello_retry_request_ends_early_data_and_a_replayed_client_hello_gets_none() {
    let defence = store();
    // With the cookie exchange (the default) there is no 0-RTT: the HelloRetryRequest makes the early data moot
    // (RFC 9846 section 4.2.10), the client is told, and the resumption itself still works.
    let (mut ts, _) = first_handshake(1200, lossless(), 60, Some(&defence));
    let mut sim = resumed_sim(
        ts.remove(0),
        true,
        Some(&defence),
        false,
        1200,
        lossless(),
        60,
        100_000,
    );
    sim.client.send_early_data(b"cookie first").unwrap();
    sim.run(200_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(sim.server.psk_used() && !sim.server.early_data_accepted());
    assert_eq!(sim.client.early_data_state(), EarlyState::Rejected);
    assert!(events_have(&sim.cevents, |e| matches!(
        e,
        Event::EarlyDataRejected
    )));
    assert!(!sim.sevents.iter().any(|e| matches!(e, Event::EarlyData(_))));

    // Replay: the same ClientHello and early record, captured on the wire, sent to a second server instance that
    // shares the anti-replay store. The first server recorded the binder, so the replay gets no early data
    // (RFC 9846 section 8.2); the handshake would continue as 1-RTT.
    let (mut ts, _) = first_handshake(1200, lossless(), 61, Some(&defence));
    let mut sim = resumed_sim(
        ts.remove(0),
        true,
        Some(&defence),
        true,
        1200,
        lossless(),
        61,
        100_000,
    );
    sim.client.send_early_data(b"once only").unwrap();
    sim.run(200_000);
    assert!(sim.server.early_data_accepted());
    let captured: Vec<Vec<u8>> = sim
        .log
        .iter()
        .filter(|l| l.0 == Dir::ClientToServer)
        .take(2)
        .map(|l| l.1.clone())
        .collect();
    assert_eq!(captured.len(), 2, "the ClientHello and the early record");
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(66));
    psk.skip_cookie_for_psk = true;
    psk.early_data = Some(early_policy(&defence, 1000));
    let mut replayed = new_server(server_cfg(1200), 160).with_psks(psk);
    for d in &captured {
        replayed.handle_datagram(100_500, d).unwrap();
    }
    assert!(
        !replayed.early_data_accepted(),
        "a replayed ClientHello is refused its 0-RTT"
    );
    assert!(replayed.psk_used(), "but the resumption is not refused");
    let mut got = Vec::new();
    while let Some(e) = replayed.poll_event() {
        got.push(e);
    }
    assert!(!got.iter().any(|e| matches!(e, Event::EarlyData(_))));

    // A server that has just started rejects 0-RTT until the recording window has passed (RFC 9846 section 8.2).
    let fresh = Shared(Arc::new(Mutex::new(ReplayState::new(20_000, 64, 100_000))));
    let (mut ts, _) = first_handshake(1200, lossless(), 62, Some(&defence));
    let mut sim = resumed_sim(
        ts.remove(0),
        true,
        Some(&fresh),
        true,
        1200,
        lossless(),
        62,
        100_000,
    );
    sim.client.send_early_data(b"too soon").unwrap();
    sim.run(200_000);
    assert!(sim.handshake_done() && !sim.server.early_data_accepted());
}

/// The ClientHello message (TLS form, no DTLS fields) of the first plaintext handshake record of a datagram.
fn client_hello_of(d: &[u8]) -> Vec<u8> {
    assert_eq!(d[0], 22, "a plaintext handshake record");
    let rec_len = u16::from_be_bytes([d[11], d[12]]) as usize;
    let frags = parse_frags(&d[13..13 + rec_len]);
    assert_eq!(frags.len(), 1);
    let f = &frags[0];
    assert_eq!((f.typ, f.off), (1, 0));
    assert_eq!(f.len, f.body.len(), "one unfragmented ClientHello");
    tls_msg(1, &f.body)
}

#[test]
fn the_binder_and_the_early_traffic_keys_agree_with_an_independent_computation() {
    use tlskit::dtls13::Dtls13Receiver;
    use tlskit::record::Tls13Suite;
    // An external PSK that allows early data: the binder (label `ext binder`) and `client_early_traffic_secret` are
    // recomputed here from RFC 9846 section 7.1 with the `dtls13` prefix, with nothing from the crate but HKDF/HMAC.
    let secret = [0x5C; 32];
    let psk = ExternalPsk::new(b"ident", &secret, KdfHash::Sha256)
        .unwrap()
        .with_early_data(EarlyDataParams::new(100, 0x1301))
        .unwrap();
    let mut offer = PskOffer::default();
    offer.external = vec![psk];
    offer.early_data = true;
    let mut client =
        Client::new_with_psks(client_cfg(1200), random(7), Auth::default(), 0, offer).unwrap();
    client.send_early_data(b"early bytes").unwrap();
    let first = client.poll_transmit().unwrap();
    let early = client.poll_transmit().unwrap();
    let ch = client_hello_of(&first);

    // pre_shared_key is the last extension; the binders list ends the message.
    let binders_len = 2 + 1 + 32;
    let truncated = &ch[..ch.len() - binders_len];
    let binder = &ch[ch.len() - 32..];
    let zeros = vec![0u8; 32];
    let early_secret = tlskit::hkdf::extract::<Sha256>(&zeros, &secret)
        .as_bytes()
        .to_vec();
    let empty = sha256(b"");
    let binder_key = xl::<Sha256>(DTLS, &early_secret, "ext binder", &empty, 32);
    let expected = finished_mac::<Sha256>(DTLS, &binder_key, &sha256(truncated));
    assert_eq!(
        binder,
        expected.as_slice(),
        "the binder of the first ClientHello"
    );
    // The same computation with the TLS 1.3 prefix would differ: the prefix is what separates the protocols.
    let tls_key = xl::<Sha256>(TLS, &early_secret, "ext binder", &empty, 32);
    assert_ne!(
        binder,
        finished_mac::<Sha256>(TLS, &tls_key, &sha256(truncated)).as_slice()
    );

    // The early record opens under keys from `c e traffic` over the whole ClientHello, epoch 1.
    let c_e = xl::<Sha256>(DTLS, &early_secret, "c e traffic", &sha256(&ch), 32);
    let mut rx = Dtls13Receiver::new();
    rx.install_epoch(1, Tls13Suite::Aes128GcmSha256, &c_e)
        .unwrap();
    let records = open(&mut rx, &early);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, 1, "epoch 1");
    assert_eq!(records[0].2, tlskit::dtls13::ContentType13::ApplicationData);
    assert_eq!(records[0].3, b"early bytes");
    // The ClientHello carries the extensions in the order the RFC wants: early_data and psk_key_exchange_modes
    // before pre_shared_key, which is last.
    let pos = |t: u16| {
        let n = ch.len();
        (0..n - 1)
            .rev()
            .find(|&i| u16::from_be_bytes([ch[i], ch[i + 1]]) == t)
    };
    let (modes, ed, psk_at) = (pos(45).unwrap(), pos(42).unwrap(), pos(41).unwrap());
    assert!(modes < psk_at && ed < psk_at);
}

#[test]
fn zero_rtt_under_loss_reordering_duplication_and_small_datagrams() {
    // 0-RTT is best effort: the early record can be lost, or arrive before the ClientHello and be dropped for want
    // of keys. What must hold in every run: the handshake completes, every EarlyData the server delivers is exactly
    // what the client sent, and none is delivered twice.
    let defence = store();
    let mut delivered = 0;
    for seed in 0..12u64 {
        let (mut ts, _) = first_handshake(1200, lossless(), 100 + seed, Some(&defence));
        let pmtu = [1200, 300, 160][(seed % 3) as usize];
        let net = Net {
            latency_ms: 8,
            jitter_ms: 5,
            loss_permille: 120,
            dup_permille: 150,
            ..Net::default()
        };
        let start = 100_000 + seed * 100_000;
        let mut sim = resumed_sim(
            ts.remove(0),
            true,
            Some(&defence),
            true,
            pmtu,
            net,
            100 + seed,
            start,
        );
        sim.client.send_early_data(b"zero-rtt payload").unwrap();
        sim.flush();
        sim.run(start + 300_000);
        assert!(
            sim.handshake_done(),
            "seed {seed}: {:?} {:?}",
            sim.cerr,
            sim.serr
        );
        let early: Vec<&Vec<u8>> = sim
            .sevents
            .iter()
            .filter_map(|e| match e {
                Event::EarlyData(d) => Some(d),
                _ => None,
            })
            .collect();
        assert!(
            early.len() <= 1,
            "seed {seed}: a duplicated datagram is not delivered twice"
        );
        assert!(early.iter().all(|d| d.as_slice() == b"zero-rtt payload"));
        delivered += early.len();
    }
    assert!(delivered > 0, "some runs delivered early data");
}

#[test]
fn hostile_psk_and_early_data_datagrams_never_panic_and_never_deliver_altered_data() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let defence = store();
    let (mut ts, _) = first_handshake(1200, lossless(), 70, Some(&defence));
    let mut sim = resumed_sim(
        ts.remove(0),
        true,
        Some(&defence),
        true,
        1200,
        lossless(),
        70,
        100_000,
    );
    sim.client.send_early_data(b"genuine early data").unwrap();
    sim.run(200_000);
    assert!(sim.server.early_data_accepted());
    let c2s: Vec<Vec<u8>> = sim
        .log
        .iter()
        .filter(|l| l.0 == Dir::ClientToServer)
        .map(|l| l.1.clone())
        .collect();
    let s2c: Vec<Vec<u8>> = sim
        .log
        .iter()
        .filter(|l| l.0 == Dir::ServerToClient)
        .map(|l| l.1.clone())
        .collect();
    let mut checked = 0usize;
    // Every octet of the first two client datagrams (ClientHello and early record) damaged three ways, fed to a fresh
    // server; and the same for the server's datagrams fed to a fresh client after the genuine ClientHello went out.
    for (n, genuine) in c2s.iter().take(2).enumerate() {
        for at in 0..genuine.len() {
            for x in [0x01u8, 0x80, 0xFF] {
                let mut psk = ServerPsk::default();
                psk.resumption = Some(resumption(75));
                psk.skip_cookie_for_psk = true;
                psk.early_data = Some(early_policy(&store(), 1000));
                let mut server = new_server(server_cfg(1200), 170).with_psks(psk);
                let mut bad = genuine.clone();
                bad[at] ^= x;
                let r = catch_unwind(AssertUnwindSafe(|| {
                    if n == 1 {
                        server.handle_datagram(100_500, &c2s[0]).ok();
                    }
                    let _ = server.handle_datagram(100_500, &bad);
                    server.handle_datagram(100_501, genuine).ok();
                    let mut events = Vec::new();
                    while let Some(e) = server.poll_event() {
                        events.push(e);
                    }
                    events
                }));
                let events = r.expect("no panic on a damaged datagram");
                for e in events {
                    if let Event::EarlyData(d) = e {
                        assert_eq!(d, b"genuine early data");
                    }
                }
                checked += 1;
            }
        }
    }
    let (mut spare, _) = first_handshake(1200, lossless(), 70, Some(&defence));
    let spare = spare.remove(0);
    for genuine in s2c.iter().take(3) {
        for at in 0..genuine.len() {
            for x in [0x01u8, 0x80, 0xFF] {
                // A ticket is single use: rebuild it from its parts for every run.
                let t = Ticket13::from_parts(
                    spare.identity(),
                    spare.psk(),
                    spare.lifetime_secs(),
                    spare.age_add(),
                    spare.received_at_ms(),
                    spare.suite(),
                    spare.hash(),
                    spare.server_name(),
                )
                .unwrap()
                .with_early_data(1000, None);
                let mut offer = PskOffer::default();
                offer.ticket = Some(t);
                offer.early_data = true;
                let mut client = Client::new_with_psks(
                    client_cfg(1200),
                    random(70),
                    Auth::default(),
                    100_000,
                    offer,
                )
                .unwrap();
                while client.poll_transmit().is_some() {}
                let mut bad = genuine.clone();
                bad[at] ^= x;
                let r = catch_unwind(AssertUnwindSafe(|| {
                    let _ = client.handle_datagram(100_010, &bad);
                    let _ = client.handle_datagram(100_020, genuine);
                    client.is_established()
                }));
                assert!(r.is_ok(), "no panic on a damaged server datagram");
                checked += 1;
            }
        }
    }
    assert!(checked > 1000);
}

#[test]
fn the_resumption_psk_of_a_received_ticket_agrees_with_an_independent_derivation() {
    // A scripted server (own key schedule and transcript, `tests/dtls13_support`) completes a handshake with the real
    // client and sends a NewSessionTicket. The PSK the client derives from it must equal
    // HKDF-Expand-Label(res master, "resumption", ticket_nonce) computed here with the `dtls13` prefix over the
    // independent transcript, and it must differ from the same derivation with the `tls13 ` prefix.
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let mut now = 0;
    let mut flights = Vec::new();
    while let Some(d) = c.poll_transmit() {
        flights.extend(sv.on_client_hello(&d));
    }
    for d in flights.drain(..) {
        now += 1;
        c.handle_datagram(now, &d).unwrap();
    }
    while let Some(d) = c.poll_transmit() {
        sv.on_client_datagram(&d);
    }
    assert!(c.is_established());
    assert_eq!(sv.client_finished_ok, Some(true));
    // The transcript through the client's Finished, from the independent side.
    let hs = sv.hs.as_ref().unwrap();
    let client_finished = finished_mac::<Sha256>(DTLS, &hs.c_hs, &sv.th_sf);
    let mut full = sv.transcript.clone();
    full.extend_from_slice(&tls_msg(20, &client_finished));
    let th_cf = sha256(&full);
    let zeros = vec![0u8; 32];
    let empty = sha256(b"");
    let derive = |prefix: &[u8]| {
        let derived = xl::<Sha256>(prefix, &hs.handshake_secret, "derived", &empty, 32);
        let master = tlskit::hkdf::extract::<Sha256>(&derived, &zeros)
            .as_bytes()
            .to_vec();
        let res = xl::<Sha256>(prefix, &master, "res master", &th_cf, 32);
        xl::<Sha256>(prefix, &res, "resumption", &[7, 7], 32)
    };
    let expected = derive(DTLS);
    assert_ne!(expected, derive(TLS), "the prefix separates the PSKs");

    // NewSessionTicket: lifetime, age_add, nonce<0..255>, ticket<1..2^16-1>, extensions.
    let mut body = Vec::new();
    body.extend_from_slice(&3600u32.to_be_bytes());
    body.extend_from_slice(&0x0102_0304u32.to_be_bytes());
    body.extend_from_slice(&[2, 7, 7]);
    body.extend_from_slice(&[0, 6]);
    body.extend_from_slice(b"ticket");
    body.extend_from_slice(&[0, 0]);
    let seq = sv.next_seq;
    for d in sv.send(3, 4, seq, &body) {
        now += 1;
        c.handle_datagram(now, &d).unwrap();
    }
    let mut tickets = c.take_tickets();
    assert_eq!(tickets.len(), 1);
    let t = tickets.remove(0);
    assert_eq!(t.identity(), b"ticket");
    assert_eq!(t.psk(), expected.as_slice());
    assert_eq!(t.age_add(), 0x0102_0304);
    assert_eq!(t.server_name(), "example.test");
    // A ticket with lifetime zero is discarded at once (RFC 9846 section 4.7.1).
    let mut body0 = body.clone();
    body0[..4].copy_from_slice(&0u32.to_be_bytes());
    let seq = sv.next_seq + 1;
    for d in sv.send(3, 4, seq, &body0) {
        now += 1;
        c.handle_datagram(now, &d).unwrap();
    }
    assert!(c.take_tickets().is_empty());
}

/// Delivers every queued datagram of one engine to the other, until both are quiet, at `now`.
fn pump(
    client: &mut Client<Auth>,
    server: &mut tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
    now: u64,
) -> (Option<Error>, Option<Error>) {
    let (mut ce, mut se) = (None, None);
    for _ in 0..50 {
        let mut moved = false;
        while let Some(d) = client.poll_transmit() {
            moved = true;
            if let Err(e) = server.handle_datagram(now, &d) {
                se = Some(e);
            }
        }
        while let Some(d) = server.poll_transmit() {
            moved = true;
            if let Err(e) = client.handle_datagram(now, &d) {
                ce = Some(e);
            }
        }
        if !moved {
            break;
        }
    }
    (ce, se)
}

fn early_pair(
    server_max: u32,
    seed: u64,
) -> (
    Client<Auth>,
    tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
) {
    // The ticket is issued under a policy of 1000 octets; the server that resumes it enforces `server_max`.
    let defence = store();
    let (mut ts, _) = first_handshake(1200, lossless(), seed, Some(&defence));
    let mut offer = PskOffer::default();
    offer.ticket = Some(ts.remove(0));
    offer.early_data = true;
    let client = Client::new_with_psks(
        client_cfg(1200),
        random(seed),
        Auth::default(),
        100_000,
        offer,
    )
    .unwrap();
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(seed + 5));
    psk.skip_cookie_for_psk = true;
    psk.early_data = Some(early_policy(&store(), server_max));
    let server = new_server(server_cfg(1200), seed + 100).with_psks(psk);
    (client, server)
}

#[test]
fn the_server_enforces_max_early_data_size_and_retires_epoch_1() {
    // The client believes 1000 octets are allowed (the ticket said so); this server allows 10 and ends the
    // association with unexpected_message when more arrive (RFC 9846 section 4.7.1).
    let (mut client, mut server) = early_pair(10, 80);
    client.send_early_data(&[1u8; 11]).unwrap();
    let (_, se) = pump(&mut client, &mut server, 100_500);
    assert_eq!(se, Some(Error::Alert(Alert::UnexpectedMessage)));
    assert!(server.is_closed());
    // Exactly the allowance is delivered, in two records.
    let (mut client, mut server) = early_pair(10, 81);
    client.send_early_data(&[1u8; 4]).unwrap();
    client.send_early_data(&[2u8; 6]).unwrap();
    let (ce, se) = pump(&mut client, &mut server, 100_500);
    assert!(ce.is_none() && se.is_none(), "{ce:?} {se:?}");
    let mut got = 0;
    while let Some(e) = server.poll_event() {
        if let Event::EarlyData(d) = e {
            got += d.len();
        }
    }
    assert_eq!(got, 10);
    // The client side stops at the ticket's own bound: exactly 1000 octets are allowed, one more is not.
    let (mut client, _) = early_pair(1000, 82);
    client.send_early_data(&[0u8; 1000 - 40]).unwrap();
    client.send_early_data(&[0u8; 40]).unwrap();
    assert!(matches!(
        client.send_early_data(&[0]),
        Err(Error::TooLong(_))
    ));

    // Epoch 1 is not accepted indefinitely (RFC 9147 section 5.6): a second early record that was held back until
    // after the hold time is dropped, one that arrives in time is delivered.
    for late in [false, true] {
        let (mut client, mut server) = early_pair(1000, 83);
        client.send_early_data(b"first").unwrap();
        let first_flight: Vec<Vec<u8>> = std::iter::from_fn(|| client.poll_transmit()).collect();
        client.send_early_data(b"second").unwrap();
        let second = client.poll_transmit().unwrap();
        for d in &first_flight {
            server.handle_datagram(100_500, d).unwrap();
        }
        let (ce, se) = pump(&mut client, &mut server, 100_500);
        assert!(ce.is_none() && se.is_none());
        assert!(client.is_established() && server.is_established());
        let t = if late { 100_500 + 600_000 } else { 100_600 };
        if late {
            // The hold time passes: the server retires the keys of the handshake epochs, epoch 1 with them.
            let deadline = server.next_deadline().expect("the hold timer runs");
            assert!(deadline < t);
            server.handle_timeout(t).unwrap();
        }
        server.handle_datagram(t, &second).unwrap();
        let mut seconds = 0;
        while let Some(e) = server.poll_event() {
            if matches!(&e, Event::EarlyData(d) if d == b"second") {
                seconds += 1;
            }
        }
        assert_eq!(seconds, usize::from(!late), "late {late}");
    }
}

#[test]
fn a_bad_binder_is_refused_before_any_state_when_the_cookie_exchange_is_skipped() {
    // With `skip_cookie_for_psk` the server verifies the binder of the first ClientHello itself. A wrong one earns no
    // shortcut: the source address of that ClientHello is unproven, so the server neither ends nor answers with an
    // alert (RFC 9147 section 4.5.2 paragraph 1). It runs the cookie exchange, keeps nothing, and refuses the binder
    // with decrypt_error in the second ClientHello, whose cookie shows that the address receives. Nothing larger than
    // the ClientHello goes back at any point, so the shortcut is no amplifier.
    let (mut ts, _) = first_handshake(1200, lossless(), 90, None);
    let t = ts.remove(0);
    let mut wrong = t.psk().to_vec();
    wrong[3] ^= 0x10;
    let bent = Ticket13::from_parts(
        t.identity(),
        &wrong,
        t.lifetime_secs(),
        t.age_add(),
        t.received_at_ms(),
        t.suite(),
        t.hash(),
        t.server_name(),
    )
    .unwrap();
    let mut offer = PskOffer::default();
    offer.ticket = Some(bent);
    let mut client = Client::new_with_psks(
        client_cfg(1200),
        random(90),
        Auth::default(),
        100_000,
        offer,
    )
    .unwrap();
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(95));
    psk.skip_cookie_for_psk = true;
    let mut server = new_server(server_cfg(1200), 190).with_psks(psk);
    let hello = client.poll_transmit().unwrap();
    assert_eq!(server.handle_datagram(100_010, &hello), Ok(()));
    let retry = server.poll_transmit().expect("a HelloRetryRequest");
    assert!(retry.len() < hello.len() && server.poll_transmit().is_none());
    assert_eq!(retry[0], 22, "a handshake record, not an alert");
    assert!(server.is_stateless() && !server.is_closed());
    client.handle_datagram(100_020, &retry).unwrap();
    let second = client.poll_transmit().expect("a second ClientHello");
    let r = server.handle_datagram(100_030, &second);
    assert_eq!(r, Err(Error::Alert(Alert::DecryptError)));
    assert!(server.is_closed());
    let mut out = 0;
    while let Some(d) = server.poll_transmit() {
        out += d.len();
        assert!(d.len() < second.len(), "an alert, not a handshake flight");
    }
    assert!(out > 0 && out < second.len());
}

struct Locked(Mutex<tlskit::tls13_server_resume::LedgerState>);

impl tlskit::tls13_server_resume::SharedLedger for Locked {
    fn with(&self, f: &mut dyn FnMut(&mut tlskit::tls13_server_resume::LedgerState)) {
        f(&mut self.0.lock().unwrap());
    }
}

fn clone_ticket(t: &Ticket13) -> Ticket13 {
    Ticket13::from_parts(
        t.identity(),
        t.psk(),
        t.lifetime_secs(),
        t.age_add(),
        t.received_at_ms(),
        t.suite(),
        t.hash(),
        t.server_name(),
    )
    .unwrap()
    .with_early_data(1000, None)
}

#[test]
fn single_use_tickets_defend_early_data_and_psk_ke_needs_both_sides_to_allow_it() {
    use tlskit::tls13_server_resume::{LedgerState, TicketLedger};
    // 8.1: a ledger shared by the server instances makes a ticket good for one resumption; the second use is a full
    // handshake (a certificate), and early data is accepted only on the first.
    let ledger = TicketLedger::shared(Arc::new(Locked(Mutex::new(LedgerState::new(16)))));
    let make_psk = |seed: u64| {
        let mut r = resumption(seed);
        r.ledger = Some(ledger.clone());
        let mut psk = ServerPsk::default();
        psk.resumption = Some(r);
        psk.skip_cookie_for_psk = true;
        psk.early_data = Some(EarlyDataPolicy::new(1000, ReplayDefence::SingleUseTickets));
        psk
    };
    let mut offer = PskOffer::default();
    offer.request_tickets = true;
    let mut first = sim_with(
        1200,
        offer,
        Some(make_psk(115)),
        |_| {},
        |_| {},
        lossless(),
        110,
        0,
    );
    first.run(60_000);
    assert!(first.handshake_done());
    let t = first.client.take_tickets().remove(0);
    assert!(
        t.early_data().is_some(),
        "single-use tickets announce early data"
    );
    let mut results = Vec::new();
    for n in 0..2u64 {
        let mut offer = PskOffer::default();
        offer.ticket = Some(clone_ticket(&t));
        offer.early_data = true;
        let mut sim = sim_with(
            1200,
            offer,
            Some(make_psk(115)),
            |_| {},
            |_| {},
            lossless(),
            110 + n,
            100_000,
        );
        sim.client.send_early_data(b"once").unwrap();
        sim.run(200_000);
        assert!(
            sim.handshake_done(),
            "run {n}: {:?} {:?}",
            sim.cerr,
            sim.serr
        );
        results.push((sim.server.psk_used(), sim.server.early_data_accepted()));
    }
    assert_eq!(
        results[0],
        (true, true),
        "the first use resumes, with early data"
    );
    assert_eq!(
        results[1],
        (false, false),
        "the second use of the same ticket is a full handshake, without early data"
    );

    // psk_ke: no key exchange. The client lists it only when asked, the server accepts it only when allowed.
    let (mut ts, _) = first_handshake(1200, lossless(), 120, None);
    let t = ts.remove(0);
    // The server prefers psk_dhe_ke whenever a usable key share came; it falls to psk_ke only when it has none (here
    // the server speaks only secp256r1 and the client's one share is X25519), and otherwise asks for a share with a
    // HelloRetryRequest.
    for (client_ke, server_ke, expect_psk, expect_group) in [
        (true, true, true, false),
        (true, false, true, true),
        (false, true, true, true),
        (false, false, true, true),
    ] {
        let mut offer = PskOffer::default();
        offer.ticket = Some(clone_ticket(&t));
        offer.allow_psk_ke = client_ke;
        let mut psk = ServerPsk::default();
        let mut r = resumption(125);
        r.allow_psk_ke = server_ke;
        psk.resumption = Some(r);
        psk.skip_cookie_for_psk = true;
        let mut sim = sim_with(
            1200,
            offer,
            Some(psk),
            |_| {},
            |s| s.groups = vec![tlskit::tls13::NamedGroup::SECP256R1],
            lossless(),
            120,
            100_000,
        );
        sim.run(200_000);
        assert!(
            sim.handshake_done(),
            "{client_ke} {server_ke}: {:?} {:?}",
            sim.cerr,
            sim.serr
        );
        assert_eq!(sim.server.psk_used(), expect_psk);
        assert_eq!(
            sim.client.named_group().is_some(),
            expect_group,
            "psk_ke has no key exchange, so no group ({client_ke} {server_ke})"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Client certificates and post-handshake authentication.

const CLIENT_KEY: [u8; 32] = [0x24; 32];

type Seen = Arc<Mutex<Vec<(Vec<Vec<u8>>, u16)>>>;

/// The server-side trust decision of the tests: verifies the client's CertificateVerify with the known key.
struct ClientJudge {
    seen: Seen,
    reject: Option<Alert>,
}

impl tlskit::auth::Authenticator for ClientJudge {
    fn authenticate_server(&mut self, _: &tlskit::auth::ServerAuth<'_>) -> tlskit::auth::Verdict {
        tlskit::auth::Verdict::Reject(Alert::InternalError)
    }

    fn authenticate_client(&mut self, a: &tlskit::auth::ClientAuth<'_>) -> tlskit::auth::Verdict {
        use tlskit::auth::Verdict;
        self.seen.lock().unwrap().push((
            a.certificates.iter().map(|c| c.to_vec()).collect(),
            a.scheme.0,
        ));
        if let Some(r) = self.reject {
            return Verdict::Reject(r);
        }
        let pk = tlskit::p256::SecretKey::from_bytes(&CLIENT_KEY)
            .unwrap()
            .public_key();
        let digest = Sha256::digest(a.signed_content);
        if a.scheme.0 == 0x0403
            && tlskit::ecdsa::p256::verify_der(&pk, digest.as_bytes(), a.signature).is_ok()
        {
            Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

fn client_credential() -> tlskit::auth::ClientCredential {
    tlskit::auth::ClientCredential::new(
        vec![b"client leaf".to_vec(), b"client issuer".to_vec()],
        Box::new(tlskit::signer::EcdsaSigner::p256(
            tlskit::p256::SecretKey::from_bytes(&CLIENT_KEY).unwrap(),
        )),
    )
}

/// A client and a test-peer server that asks for client certificates; `pha` makes the client offer
/// `post_handshake_auth` and the server ask only after the handshake.
fn auth_sim(
    mode: tlskit::auth::ClientAuthMode,
    pha: bool,
    credential: bool,
    reject: Option<Alert>,
    pmtu: usize,
    net: Net,
    seed: u64,
) -> (Sim, Seen) {
    let seen: Seen = Arc::default();
    let mut config = tlskit::auth::ClientAuthConfig::required();
    config.mode = mode;
    config.post_handshake_only = pha;
    let mut c = client_cfg(pmtu);
    c.post_handshake_auth = pha;
    let mut client = new_client(c, seed);
    if credential {
        client.set_client_credentials(vec![client_credential()]);
    }
    let server = new_server(server_cfg(pmtu), seed + 100).with_client_auth(
        config,
        Box::new(ClientJudge {
            seen: seen.clone(),
            reject,
        }),
    );
    (Sim::new(client, server, net, seed + 1000), seen)
}

#[test]
fn client_certificates_in_the_main_handshake() {
    use tlskit::auth::ClientAuthMode::{Optional, Required};
    // Required, with a credential, over a clean network and over lossy, reordering, duplicating ones at small sizes.
    for (pmtu, net, seed) in [
        (1200, lossless(), 1u64),
        (
            200,
            Net {
                latency_ms: 9,
                jitter_ms: 6,
                loss_permille: 120,
                dup_permille: 100,
                ..Net::default()
            },
            2,
        ),
        (
            120,
            Net {
                latency_ms: 4,
                jitter_ms: 3,
                loss_permille: 200,
                dup_permille: 50,
                ..Net::default()
            },
            3,
        ),
    ] {
        let (mut sim, seen) = auth_sim(Required, false, true, None, pmtu, net, seed);
        sim.run(300_000);
        assert!(
            sim.handshake_done(),
            "pmtu {pmtu}: {:?} {:?}",
            sim.cerr,
            sim.serr
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "judged once");
        assert_eq!(
            seen[0].0,
            vec![b"client leaf".to_vec(), b"client issuer".to_vec()]
        );
        assert_eq!(seen[0].1, 0x0403);
        assert_eq!(sim.server.client_certificates(), seen[0].0.as_slice());
        assert_eq!(sim.server.client_signature_scheme(), Some(0x0403));
    }
    // Required, nothing to send: the empty Certificate ends the handshake with certificate_required.
    let (mut sim, seen) = auth_sim(Required, false, false, None, 1200, lossless(), 4);
    sim.run(60_000);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::CertificateRequired)));
    assert!(seen.lock().unwrap().is_empty());
    // Optional: the handshake completes unauthenticated.
    let (mut sim, seen) = auth_sim(Optional, false, false, None, 1200, lossless(), 5);
    sim.run(60_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(seen.lock().unwrap().is_empty());
    assert!(sim.server.client_certificates().is_empty());
    assert_eq!(sim.server.client_signature_scheme(), None);
    // The Authenticator's refusal (a bad signature, say) is its alert, and nothing counts as authenticated.
    let (mut sim, _) = auth_sim(
        Required,
        false,
        true,
        Some(Alert::BadCertificate),
        1200,
        lossless(),
        6,
    );
    sim.run(60_000);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::BadCertificate)));
    assert!(sim.server.client_certificates().is_empty());
    // A policy that aborts when nothing fits ends the client's side with that alert.
    let (mut sim, _) = auth_sim(Optional, false, false, None, 1200, lossless(), 7);
    sim.client
        .set_certificate_request_policy(tlskit::auth::CertificateRequestPolicy::Abort(
            Alert::AccessDenied,
        ));
    sim.run(60_000);
    assert_eq!(sim.cerr, Some(Error::Alert(Alert::AccessDenied)));
}

/// Accepts the first client it is shown and rejects every later one.
struct FirstOnly(ClientJudge);

impl tlskit::auth::Authenticator for FirstOnly {
    fn authenticate_server(&mut self, a: &tlskit::auth::ServerAuth<'_>) -> tlskit::auth::Verdict {
        self.0.authenticate_server(a)
    }

    fn authenticate_client(&mut self, a: &tlskit::auth::ClientAuth<'_>) -> tlskit::auth::Verdict {
        let verdict = tlskit::auth::Authenticator::authenticate_client(&mut self.0, a);
        self.0.reject = Some(Alert::BadCertificate);
        verdict
    }
}

#[test]
fn a_dtls13_connection_that_failed_reports_no_client() {
    let mut c = client_cfg(1200);
    c.post_handshake_auth = true;
    let mut client = new_client(c, 31);
    client.set_client_credentials(vec![client_credential()]);
    let server = new_server(server_cfg(1200), 131).with_client_auth(
        tlskit::auth::ClientAuthConfig::required(),
        Box::new(FirstOnly(ClientJudge {
            seen: Arc::default(),
            reject: None,
        })),
    );
    let mut sim = Sim::new(client, server, lossless(), 1031);
    sim.run(60_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert_eq!(sim.server.client_certificates().len(), 2);
    assert_eq!(sim.server.client_signature_scheme(), Some(0x0403));
    let now = sim.now;
    sim.server.request_client_authentication(now).unwrap();
    sim.run(now + 60_000);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::BadCertificate)));
    assert!(sim.server.client_certificates().is_empty());
    assert_eq!(sim.server.client_signature_scheme(), None);
}

#[test]
fn post_handshake_authentication_with_several_requests_in_flight() {
    use tlskit::auth::ClientAuthMode::{Optional, Required};
    // The client offers post_handshake_auth; the server asks nothing in the handshake and two things after it. Over a
    // lossy network at a small size every response arrives, each matched to its request by context.
    for (pmtu, net, seed) in [
        (1200, lossless(), 11u64),
        (
            160,
            Net {
                latency_ms: 7,
                jitter_ms: 5,
                loss_permille: 150,
                dup_permille: 100,
                ..Net::default()
            },
            12,
        ),
    ] {
        let (mut sim, seen) = auth_sim(Required, true, true, None, pmtu, net, seed);
        sim.run(300_000);
        assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
        assert!(
            seen.lock().unwrap().is_empty(),
            "no request in the handshake"
        );
        assert!(sim.server.client_certificates().is_empty());
        let t = sim.now;
        sim.server.request_client_authentication(t).unwrap();
        sim.server.request_client_authentication(t).unwrap();
        sim.flush();
        sim.run(t + 300_000);
        assert!(
            sim.serr.is_none() && sim.cerr.is_none(),
            "{:?} {:?}",
            sim.serr,
            sim.cerr
        );
        let answers = sim
            .sevents
            .iter()
            .filter(|e| matches!(e, Event::PostHandshakeAuth { certificates, .. } if certificates.len() == 2))
            .count();
        assert_eq!(
            answers, 2,
            "pmtu {pmtu}: both requests answered: {:?}",
            sim.sevents
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
        // The association still works after the responses.
        sim.send_client(b"after");
        let t = sim.now + 100;
        sim.run(t);
    }
    // Declining: an empty Certificate then Finished is accepted when the server's mode is Optional...
    let (mut sim, seen) = auth_sim(Optional, true, false, None, 1200, lossless(), 13);
    sim.run(60_000);
    let t = sim.now;
    sim.server.request_client_authentication(t).unwrap();
    sim.flush();
    sim.run(t + 60_000);
    assert!(events_have(
        &sim.sevents,
        |e| matches!(e, Event::PostHandshakeAuth { certificates, .. } if certificates.is_empty())
    ));
    assert!(seen.lock().unwrap().is_empty());
    // ...and refused with certificate_required when it is Required.
    let (mut sim, _) = auth_sim(Required, true, false, None, 1200, lossless(), 14);
    sim.run(60_000);
    let t = sim.now;
    sim.server.request_client_authentication(t).unwrap();
    sim.flush();
    sim.run(t + 60_000);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::CertificateRequired)));
    // A server cannot ask a client that did not offer the extension.
    let (mut sim, _) = auth_sim(Required, false, true, None, 1200, lossless(), 15);
    sim.run(60_000);
    assert!(sim.server.request_client_authentication(sim.now).is_err());
}

#[test]
fn a_server_that_acknowledges_no_response_cannot_ask_for_authentication_without_end() {
    use tlskit::auth::ClientAuthMode::Required;
    let (mut sim, seen) = auth_sim(Required, true, true, None, 1200, lossless(), 16);
    sim.run(60_000);
    assert!(sim.handshake_done());
    // Each response reaches the server, whose ACK is lost: the client keeps the flight to send it again.
    let mut asked = 0;
    let refused = loop {
        let now = sim.now;
        sim.server.request_client_authentication(now).unwrap();
        asked += 1;
        let mut error = None;
        while let Some(d) = sim.server.poll_transmit() {
            error = error.or(sim.client.handle_datagram(now, &d).err());
        }
        if let Some(e) = error {
            break e;
        }
        while let Some(d) = sim.client.poll_transmit() {
            sim.server.handle_datagram(now, &d).unwrap();
        }
        while sim.server.poll_transmit().is_some() {}
        assert!(asked <= 16, "the client went on answering");
    };
    assert_eq!(asked, 17);
    assert_eq!(refused, Error::Alert(Alert::GeneralError));
    assert_eq!(seen.lock().unwrap().len(), 16);
}

/// The client's flight in epoch 2 or 3 as `(type, body)` pairs of whole messages.
fn client_messages(recs: &[(u64, u64, ContentType13, Vec<u8>)]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    for (epoch, _, ct, data) in recs {
        if *epoch >= 2 && *ct == ContentType13::Handshake {
            for f in parse_frags(data) {
                assert!(
                    f.off == 0 && f.len == f.body.len(),
                    "unfragmented in this test"
                );
                out.push((f.typ, f.body));
            }
        }
    }
    out
}

fn cr_body(context: &[u8]) -> Vec<u8> {
    // certificate_request_context, then extensions: signature_algorithms = [ecdsa_secp256r1_sha256].
    let mut b = vec![context.len() as u8];
    b.extend_from_slice(context);
    b.extend_from_slice(&[0, 8, 0, 13, 0, 4, 0, 2, 4, 3]);
    b
}

fn verify_client_cv(th: &[u8], cv_body: &[u8]) {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
    content.extend_from_slice(th);
    assert_eq!(&cv_body[..2], &[0x04, 0x03]);
    let len = usize::from(u16::from_be_bytes([cv_body[2], cv_body[3]]));
    let sig = &cv_body[4..4 + len];
    let pk = tlskit::p256::SecretKey::from_bytes(&CLIENT_KEY)
        .unwrap()
        .public_key();
    assert!(
        tlskit::ecdsa::p256::verify_der(&pk, &sha256(&content), sig).is_ok(),
        "the CertificateVerify verifies over the independent transcript hash"
    );
}

#[test]
fn client_authentication_agrees_with_an_independent_transcript_and_key_schedule() {
    // Main handshake: a scripted server (own schedule, own transcript) asks for a certificate; the client's
    // Certificate, CertificateVerify and Finished are checked against an independent computation.
    let mut c = new_client(client_cfg(1200), 21);
    c.set_client_credentials(vec![client_credential()]);
    let mut sv = ScriptedServer::new(ServerOpts {
        request_certificate: true,
        ..ServerOpts::default()
    });
    let mut now = 0;
    let mut flights = Vec::new();
    while let Some(d) = c.poll_transmit() {
        flights.extend(sv.on_client_hello(&d));
    }
    for d in flights.drain(..) {
        now += 1;
        c.handle_datagram(now, &d).unwrap();
    }
    let mut got = Vec::new();
    while let Some(d) = c.poll_transmit() {
        got.extend(client_messages(&sv.on_client_datagram(&d)));
    }
    assert!(c.is_established());
    let types: Vec<u8> = got.iter().map(|m| m.0).collect();
    assert_eq!(
        types,
        vec![11, 15, 20],
        "Certificate, CertificateVerify, Finished"
    );
    let hs = sv.hs.as_ref().unwrap();
    // Certificate body: empty context, then the two certificates, no entry extensions.
    let mut want = vec![0u8];
    let list: Vec<u8> = [&b"client leaf"[..], &b"client issuer"[..]]
        .iter()
        .flat_map(|c| {
            let mut e = (c.len() as u32).to_be_bytes()[1..].to_vec();
            e.extend_from_slice(c);
            e.extend_from_slice(&[0, 0]);
            e
        })
        .collect();
    want.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
    want.extend_from_slice(&list);
    assert_eq!(got[0].1, want);
    let mut t = sv.transcript.clone();
    t.extend_from_slice(&tls_msg(11, &got[0].1));
    verify_client_cv(&sha256(&t), &got[1].1);
    t.extend_from_slice(&tls_msg(15, &got[1].1));
    assert_eq!(
        got[2].1,
        finished_mac::<Sha256>(DTLS, &hs.c_hs, &sha256(&t)),
        "the client's Finished covers the Certificate and CertificateVerify"
    );

    // Post-handshake: the same scripted server asks again with its own context, after the handshake.
    let mut c = new_client(
        {
            let mut cfg = client_cfg(1200);
            cfg.post_handshake_auth = true;
            cfg
        },
        22,
    );
    c.set_client_credentials(vec![client_credential()]);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let mut now = 0;
    let mut flights = Vec::new();
    while let Some(d) = c.poll_transmit() {
        flights.extend(sv.on_client_hello(&d));
    }
    for d in flights.drain(..) {
        now += 1;
        c.handle_datagram(now, &d).unwrap();
    }
    while let Some(d) = c.poll_transmit() {
        sv.on_client_datagram(&d);
    }
    assert!(c.is_established());
    let hs_c = sv.hs.as_ref().unwrap().c_hs.clone();
    let (c_ap, _) = sv.app.clone().unwrap();
    let client_finished = finished_mac::<Sha256>(DTLS, &hs_c, &sv.th_sf);
    let mut base = sv.transcript.clone();
    base.extend_from_slice(&tls_msg(20, &client_finished));
    let ctx = [9u8, 8, 7, 6];
    let cr = cr_body(&ctx);
    let seq = sv.next_seq;
    let mut got = Vec::new();
    for d in sv.send(3, 13, seq, &cr) {
        now += 1;
        c.handle_datagram(now, &d).unwrap();
    }
    while let Some(d) = c.poll_transmit() {
        got.extend(client_messages(&sv.on_client_datagram(&d)));
    }
    let types: Vec<u8> = got.iter().map(|m| m.0).collect();
    assert_eq!(
        types,
        vec![11, 15, 20],
        "a response is Certificate, CertificateVerify, Finished"
    );
    assert_eq!(
        &got[0].1[..5],
        &[4, 9, 8, 7, 6],
        "the context of the request is echoed"
    );
    let mut t = base.clone();
    t.extend_from_slice(&tls_msg(13, &cr));
    t.extend_from_slice(&tls_msg(11, &got[0].1));
    verify_client_cv(&sha256(&t), &got[1].1);
    t.extend_from_slice(&tls_msg(15, &got[1].1));
    assert_eq!(
        got[2].1,
        finished_mac::<Sha256>(DTLS, &c_ap, &sha256(&t)),
        "the Finished is keyed from the application traffic secret"
    );

    // A client that did not offer post_handshake_auth takes a CertificateRequest as unexpected_message.
    let mut c = new_client(client_cfg(1200), 23);
    c.set_client_credentials(vec![client_credential()]);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let mut flights = Vec::new();
    while let Some(d) = c.poll_transmit() {
        flights.extend(sv.on_client_hello(&d));
    }
    for d in flights.drain(..) {
        c.handle_datagram(1, &d).unwrap();
    }
    while let Some(d) = c.poll_transmit() {
        sv.on_client_datagram(&d);
    }
    let seq = sv.next_seq;
    let mut err = None;
    for d in sv.send(3, 13, seq, &cr_body(&[1])) {
        if let Err(e) = c.handle_datagram(2, &d) {
            err = Some(e);
        }
    }
    assert_eq!(err, Some(Error::Alert(Alert::UnexpectedMessage)));
}

#[test]
fn hostile_client_authentication_datagrams_never_panic_and_never_authenticate_a_forgery() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use tlskit::auth::ClientAuthMode::Required;
    // One scenario: handshake, then a post-handshake request and its response; `corrupt` damages one datagram of the
    // run by its global transmit index. The handshake itself has no client certificate (post-handshake only).
    let run = |corrupt: Option<(usize, usize, u8)>| {
        let net = Net {
            latency_ms: 5,
            corrupt,
            ..Net::default()
        };
        let (mut sim, seen) = auth_sim(Required, true, true, None, 1200, net, 31);
        sim.run(5_000);
        let t = sim.now;
        let _ = sim.server.request_client_authentication(t);
        sim.flush();
        sim.run(t + 20_000);
        let authenticated: Vec<Vec<Vec<u8>>> = sim
            .sevents
            .iter()
            .filter_map(|e| match e {
                Event::PostHandshakeAuth { certificates, .. } => Some(certificates.clone()),
                _ => None,
            })
            .collect();
        let judged = seen.lock().unwrap().len();
        (sim.log.clone(), authenticated, judged)
    };
    let (log, genuine, judged) = run(None);
    assert_eq!(genuine.len(), 1);
    assert_eq!(judged, 1);
    // The datagrams after the handshake: the request, its response and their acknowledgements.
    let first_late = log.iter().position(|l| l.3 >= 5_000).unwrap_or(log.len());
    let mut runs = 0usize;
    for (i, l) in log.iter().enumerate().skip(first_late) {
        for at in 0..l.1.len() {
            for x in [0x01u8, 0x80, 0xFF] {
                let r = catch_unwind(AssertUnwindSafe(|| run(Some((i, at, x)))));
                let (_, auth, _) = r.expect("no panic on a damaged datagram");
                for chain in &auth {
                    assert_eq!(
                        chain, &genuine[0],
                        "a damaged datagram authenticates nothing else"
                    );
                }
                runs += 1;
            }
        }
    }
    assert!(runs > 100, "{runs}");
}

// ---------------------------------------------------------------------------------------------------------------
// The dual-stack DTLS 1.2 / 1.3 client and server.

use tlskit::auth::Authenticator;
use tlskit::dtls_dual::{
    Client as DualClient, Config as DualConfig, Event as DualEvent, Server as DualServer, Version,
};
use tlskit::dtls_server::{Config as Server12Config, Server as Server12};
use tlskit::tls12_server::{Credential, ServerConfig};

/// An `Authenticator` for the DTLS 1.3 CertificateVerify and the DTLS 1.2 ServerKeyExchange alike: it verifies
/// `signed_content` with the known key (the chain is opaque to the engines and to this test).
#[derive(Default)]
pub struct DualAuth {
    pub versions: Vec<tlskit::auth::ProtocolVersion>,
}

impl Authenticator for DualAuth {
    fn authenticate_server(&mut self, a: &tlskit::auth::ServerAuth<'_>) -> Verdict {
        self.versions.push(a.version);
        let pk = tlskit::p256::SecretKey::from_bytes(&ECDSA256_SECRET)
            .unwrap()
            .public_key();
        let digest = Sha256::digest(a.signed_content);
        if a.scheme.0 == 0x0403
            && tlskit::ecdsa::p256::verify_der(&pk, digest.as_bytes(), a.signature).is_ok()
        {
            Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

use tlskit::auth::Verdict;

fn tls12_random(seed: u64) -> Box<dyn tlskit::tls12::Random + Send> {
    Box::new(IssuerRandom(common::Rng(seed)))
}

pub fn dual_config(pmtu: usize) -> DualConfig {
    let mut v13 = client_cfg(pmtu);
    v13.server_name = Some("example.test".to_owned());
    let mut v12 = tlskit::dtls::Config::default();
    v12.tls.server_name = Some("example.test".to_owned());
    v12.tls.signature_schemes = vec![tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256];
    v12.pmtu = pmtu;
    DualConfig::new(v13, v12)
}

fn server12(pmtu: usize, seed: u64) -> Server12 {
    server12_with(pmtu, seed, true)
}

fn server12_with(pmtu: usize, seed: u64, require_cookie: bool) -> Server12 {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
    tls.cipher_suites = vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256];
    let mut c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
    c.pmtu = pmtu;
    c.require_cookie = require_cookie;
    Server12::new(c, tls12_random(seed)).unwrap()
}

fn server13(pmtu: usize, seed: u64) -> tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner> {
    new_server(server_cfg(pmtu), seed)
}

/// One end of a duel: what the little network below needs of an engine.
pub trait End {
    fn tx(&mut self) -> Option<Vec<u8>>;
    fn rx(&mut self, now: u64, d: &[u8]);
    fn deadline(&self) -> Option<u64>;
    fn timeout(&mut self, now: u64);
    fn established(&self) -> bool;
    fn data(&mut self, now: u64, d: &[u8]);
    fn events(&mut self) -> Vec<DualEvent>;
}

impl End for DualClient<DualAuth> {
    fn tx(&mut self) -> Option<Vec<u8>> {
        self.poll_transmit()
    }
    fn rx(&mut self, now: u64, d: &[u8]) {
        let _ = self.handle_datagram(now, d);
    }
    fn deadline(&self) -> Option<u64> {
        self.next_deadline()
    }
    fn timeout(&mut self, now: u64) {
        let _ = self.handle_timeout(now);
    }
    fn established(&self) -> bool {
        self.is_established()
    }
    fn data(&mut self, now: u64, d: &[u8]) {
        let _ = self.send_application_data(now, d);
    }
    fn events(&mut self) -> Vec<DualEvent> {
        std::iter::from_fn(|| self.poll_event()).collect()
    }
}

impl End for DualServer<tlskit::signer::EcdsaSigner> {
    fn tx(&mut self) -> Option<Vec<u8>> {
        self.poll_transmit()
    }
    fn rx(&mut self, now: u64, d: &[u8]) {
        let _ = self.handle_datagram(now, d);
    }
    fn deadline(&self) -> Option<u64> {
        self.next_deadline()
    }
    fn timeout(&mut self, now: u64) {
        let _ = self.handle_timeout(now);
    }
    fn established(&self) -> bool {
        self.is_established()
    }
    fn data(&mut self, now: u64, d: &[u8]) {
        let _ = self.send_application_data(now, d);
    }
    fn events(&mut self) -> Vec<DualEvent> {
        std::iter::from_fn(|| self.poll_event()).collect()
    }
}

/// A plain DTLS 1.2 server or client, or a plain DTLS 1.3 one, behind the same face.
pub struct Plain12Server(pub Server12);
pub struct Plain13Client(pub Client<Auth>);
pub struct Plain12Client(pub tlskit::dtls::Client<DualAuth>);

impl End for Plain12Server {
    fn tx(&mut self) -> Option<Vec<u8>> {
        self.0.poll_transmit()
    }
    fn rx(&mut self, now: u64, d: &[u8]) {
        let _ = self.0.handle_datagram(now, d);
    }
    fn deadline(&self) -> Option<u64> {
        self.0.next_deadline()
    }
    fn timeout(&mut self, now: u64) {
        let _ = self.0.handle_timeout(now);
    }
    fn established(&self) -> bool {
        self.0.is_established()
    }
    fn data(&mut self, _now: u64, d: &[u8]) {
        let _ = self.0.send_application_data(d);
    }
    fn events(&mut self) -> Vec<DualEvent> {
        std::iter::from_fn(|| self.0.poll_event())
            .map(|e| match e {
                tlskit::dtls::Event::HandshakeComplete => DualEvent::HandshakeComplete {
                    version: Version::Dtls12,
                },
                tlskit::dtls::Event::ApplicationData(d) => DualEvent::ApplicationData(d),
                tlskit::dtls::Event::Alert(a) => DualEvent::Alert(a),
                tlskit::dtls::Event::Closed => DualEvent::Closed,
                _ => panic!("unknown event"),
            })
            .collect()
    }
}

impl End for Plain13Client {
    fn tx(&mut self) -> Option<Vec<u8>> {
        self.0.poll_transmit()
    }
    fn rx(&mut self, now: u64, d: &[u8]) {
        let _ = self.0.handle_datagram(now, d);
    }
    fn deadline(&self) -> Option<u64> {
        self.0.next_deadline()
    }
    fn timeout(&mut self, now: u64) {
        let _ = self.0.handle_timeout(now);
    }
    fn established(&self) -> bool {
        self.0.is_established()
    }
    fn data(&mut self, now: u64, d: &[u8]) {
        let _ = self.0.send_application_data(now, d);
    }
    fn events(&mut self) -> Vec<DualEvent> {
        std::iter::from_fn(|| self.0.poll_event())
            .map(|e| match e {
                Event::HandshakeComplete => DualEvent::HandshakeComplete {
                    version: Version::Dtls13,
                },
                Event::ApplicationData(d) => DualEvent::ApplicationData(d),
                Event::Alert(a) => DualEvent::Alert(a),
                Event::Closed => DualEvent::Closed,
                other => DualEvent::Dtls13(other),
            })
            .collect()
    }
}

impl End for Plain12Client {
    fn tx(&mut self) -> Option<Vec<u8>> {
        self.0.poll_transmit()
    }
    fn rx(&mut self, now: u64, d: &[u8]) {
        let _ = self.0.handle_datagram(now, d);
    }
    fn deadline(&self) -> Option<u64> {
        self.0.next_deadline()
    }
    fn timeout(&mut self, now: u64) {
        let _ = self.0.handle_timeout(now);
    }
    fn established(&self) -> bool {
        self.0.is_established()
    }
    fn data(&mut self, _now: u64, d: &[u8]) {
        let _ = self.0.send_application_data(d);
    }
    fn events(&mut self) -> Vec<DualEvent> {
        std::iter::from_fn(|| self.0.poll_event())
            .map(|e| match e {
                tlskit::dtls::Event::HandshakeComplete => DualEvent::HandshakeComplete {
                    version: Version::Dtls12,
                },
                tlskit::dtls::Event::ApplicationData(d) => DualEvent::ApplicationData(d),
                tlskit::dtls::Event::Alert(a) => DualEvent::Alert(a),
                tlskit::dtls::Event::Closed => DualEvent::Closed,
                _ => panic!("unknown event"),
            })
            .collect()
    }
}

impl End for tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner> {
    fn tx(&mut self) -> Option<Vec<u8>> {
        self.poll_transmit()
    }
    fn rx(&mut self, now: u64, d: &[u8]) {
        let _ = self.handle_datagram(now, d);
    }
    fn deadline(&self) -> Option<u64> {
        self.next_deadline()
    }
    fn timeout(&mut self, now: u64) {
        let _ = self.handle_timeout(now);
    }
    fn established(&self) -> bool {
        self.is_established()
    }
    fn data(&mut self, now: u64, d: &[u8]) {
        let _ = self.send_application_data(now, d);
    }
    fn events(&mut self) -> Vec<DualEvent> {
        std::iter::from_fn(|| self.poll_event())
            .map(|e| match e {
                Event::HandshakeComplete => DualEvent::HandshakeComplete {
                    version: Version::Dtls13,
                },
                Event::ApplicationData(d) => DualEvent::ApplicationData(d),
                Event::Alert(a) => DualEvent::Alert(a),
                Event::Closed => DualEvent::Closed,
                other => DualEvent::Dtls13(other),
            })
            .collect()
    }
}

/// A small deterministic network between a client end and a server end.
pub fn duel(
    c: &mut dyn End,
    s: &mut dyn End,
    net: &Net,
    seed: u64,
    until: u64,
) -> (Vec<DualEvent>, Vec<DualEvent>) {
    let mut rng = common::Rng(seed);
    let mut queue: Vec<(u64, u64, bool, Vec<u8>)> = Vec::new(); // (at, order, to_server, datagram)
    let (mut cev, mut sev) = (Vec::new(), Vec::new());
    let mut now = 0u64;
    let mut order = 0u64;
    let mut counter = 0usize;
    let mut send = |queue: &mut Vec<(u64, u64, bool, Vec<u8>)>,
                    rng: &mut common::Rng,
                    now: u64,
                    to_server: bool,
                    d: Vec<u8>| {
        let idx = counter;
        counter += 1;
        if net.drop.contains(&idx)
            || (net.loss_permille > 0 && rng.next_u64() % 1000 < net.loss_permille)
        {
            return;
        }
        let copies = if net.dup_permille > 0 && rng.next_u64() % 1000 < net.dup_permille {
            2
        } else {
            1
        };
        for _ in 0..copies {
            let jitter = if net.jitter_ms > 0 {
                rng.next_u64() % net.jitter_ms
            } else {
                0
            };
            order += 1;
            queue.push((now + net.latency_ms + jitter, order, to_server, d.clone()));
        }
    };
    loop {
        while let Some(d) = c.tx() {
            send(&mut queue, &mut rng, now, true, d);
        }
        while let Some(d) = s.tx() {
            send(&mut queue, &mut rng, now, false, d);
        }
        cev.extend(c.events());
        sev.extend(s.events());
        let next_delivery = queue.iter().map(|q| (q.0, q.1)).min();
        let next_timer = [c.deadline(), s.deadline()].into_iter().flatten().min();
        let t = match (next_delivery.map(|d| d.0), next_timer) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        if t > until {
            break;
        }
        now = now.max(t);
        if let Some((at, ord)) = next_delivery {
            if at <= now {
                let i = queue.iter().position(|q| q.0 == at && q.1 == ord).unwrap();
                let (_, _, to_server, d) = queue.remove(i);
                if to_server {
                    s.rx(now, &d);
                } else {
                    c.rx(now, &d);
                }
                continue;
            }
        }
        if c.deadline().is_some_and(|d| d <= now) {
            c.timeout(now);
        }
        if s.deadline().is_some_and(|d| d <= now) {
            s.timeout(now);
        }
    }
    (cev, sev)
}

fn complete_version(events: &[DualEvent]) -> Option<Version> {
    events.iter().find_map(|e| match e {
        DualEvent::HandshakeComplete { version } => Some(*version),
        _ => None,
    })
}

fn lossy(seed_loss: u64) -> Net {
    Net {
        latency_ms: 8,
        jitter_ms: 5,
        loss_permille: seed_loss,
        dup_permille: 80,
        ..Net::default()
    }
}

#[test]
fn a_dual_stack_client_runs_the_version_the_server_speaks() {
    for (pmtu, net, seed) in [
        (1200usize, lossless(), 1u64),
        (1200, lossy(150), 2),
        (160, lossy(150), 3),
    ] {
        // Against a DTLS 1.3 server.
        let mut c = DualClient::new(
            dual_config(pmtu),
            random(seed),
            tls12_random(seed),
            DualAuth::default(),
            0,
        )
        .unwrap();
        let mut s = server13(pmtu, seed + 50);
        let (cev, sev) = duel(&mut c, &mut s, &net, seed, 300_000);
        assert_eq!(
            complete_version(&cev),
            Some(Version::Dtls13),
            "pmtu {pmtu}: {cev:?}"
        );
        assert_eq!(complete_version(&sev), Some(Version::Dtls13));
        assert_eq!(c.version(), Some(Version::Dtls13));
        // Against a DTLS 1.2 server (with the cookie exchange: the HelloVerifyRequest is answered by the adopted
        // DTLS 1.2 engine).
        let mut c = DualClient::new(
            dual_config(pmtu),
            random(seed),
            tls12_random(seed),
            DualAuth::default(),
            0,
        )
        .unwrap();
        let mut s = Plain12Server(server12(pmtu, seed + 60));
        let (cev, sev) = duel(&mut c, &mut s, &net, seed, 300_000);
        assert_eq!(
            complete_version(&cev),
            Some(Version::Dtls12),
            "pmtu {pmtu}: {cev:?}"
        );
        assert_eq!(complete_version(&sev), Some(Version::Dtls12));
        assert_eq!(c.version(), Some(Version::Dtls12));
        // Application data flows in the version that was chosen.
        c.send_application_data(500_000, b"from the dual client")
            .unwrap();
        let (_, sev) = duel(&mut c, &mut s, &lossless(), 9, 600_000);
        assert!(
            sev.iter().any(
                |e| matches!(e, DualEvent::ApplicationData(d) if d == b"from the dual client")
            )
        );
    }
}

/// RFC 9147 section 5.3: the dual ClientHello, field by field.
#[test]
fn the_dual_client_hello_is_one_message_both_protocols_can_answer() {
    let mut c = DualClient::new(
        dual_config(1200),
        random(1),
        tls12_random(1),
        DualAuth::default(),
        0,
    )
    .unwrap();
    let datagram = c.poll_transmit().unwrap();
    let ch = client_hello_of(&datagram);
    let body = &ch[4..];
    assert_eq!(&body[..2], &[0xFE, 0xFD], "legacy_version is DTLS 1.2");
    let sid = usize::from(body[34]);
    assert_eq!(sid, 0, "no legacy_session_id");
    assert_eq!(body[35], 0, "legacy_cookie empty (RFC 9147 section 5.3)");
    let mut r = tlskit::wire::Reader::new(&body[36..]);
    let mut suites = r.vec16().unwrap();
    let mut codes = Vec::new();
    while !suites.is_empty() {
        codes.push(suites.u16().unwrap());
    }
    assert!(codes.contains(&0x1301), "a DTLS 1.3 suite");
    assert!(
        codes.contains(&0xC02B),
        "a DTLS 1.2 suite (ECDHE-ECDSA-AES128-GCM)"
    );
    r.vec8().unwrap();
    let mut exts = r.vec16().unwrap();
    let mut seen = Vec::new();
    while !exts.is_empty() {
        let t = exts.u16().unwrap();
        let d = exts.vec16().unwrap().rest().to_vec();
        if t == 43 {
            assert_eq!(
                d,
                vec![4, 0xFE, 0xFC, 0xFE, 0xFD],
                "supported_versions: DTLS 1.3 then DTLS 1.2"
            );
        }
        seen.push(t);
    }
    for t in [0u16, 10, 11, 13, 23, 43, 51, 0xFF01] {
        assert!(seen.contains(&t), "extension {t}");
    }
}

#[test]
fn a_dual_stack_client_with_a_server_that_asks_for_no_cookie() {
    // Without a HelloVerifyRequest the first answer is a ServerHello and the rest of the DTLS 1.2 flight, in
    // plaintext, which decides it (the ServerHello has no supported_versions naming 0xfefc).
    for pmtu in [1200usize, 400] {
        let mut c = DualClient::new(
            dual_config(pmtu),
            random(3),
            tls12_random(3),
            DualAuth::default(),
            0,
        )
        .unwrap();
        let mut s = Plain12Server(server12_with(pmtu, 4, false));
        let (cev, _) = duel(&mut c, &mut s, &lossless(), 3, 60_000);
        assert_eq!(
            complete_version(&cev),
            Some(Version::Dtls12),
            "pmtu {pmtu}: {cev:?}"
        );
    }
}

#[test]
fn a_dual_stack_server_serves_whichever_version_the_client_speaks() {
    for (pmtu, net, seed) in [(1200usize, lossless(), 11u64), (160, lossy(120), 12)] {
        for kind in 0..3 {
            let mut s = DualServer::new(
                Some(server13(pmtu, seed + 50)),
                Some(server12(pmtu, seed + 60)),
            )
            .unwrap();
            assert_eq!(
                s.version(),
                None,
                "undecided until a ClientHello is read whole"
            );
            let (want, cev) = match kind {
                0 => {
                    let mut c = Plain13Client(new_client(client_cfg(pmtu), seed));
                    (Version::Dtls13, duel(&mut c, &mut s, &net, seed, 300_000).0)
                }
                1 => {
                    let mut c = Plain12Client(
                        tlskit::dtls::Client::new(
                            dual_config(pmtu).v12,
                            tls12_random(seed),
                            DualAuth::default(),
                            0,
                        )
                        .unwrap(),
                    );
                    (Version::Dtls12, duel(&mut c, &mut s, &net, seed, 300_000).0)
                }
                _ => {
                    let mut c = DualClient::new(
                        dual_config(pmtu),
                        random(seed),
                        tls12_random(seed),
                        DualAuth::default(),
                        0,
                    )
                    .unwrap();
                    (Version::Dtls13, duel(&mut c, &mut s, &net, seed, 300_000).0)
                }
            };
            assert_eq!(
                complete_version(&cev),
                Some(want),
                "pmtu {pmtu} kind {kind}: {cev:?}"
            );
            assert_eq!(s.version(), Some(want), "pmtu {pmtu} kind {kind}");
            assert!(s.is_established());
        }
    }
    // A server with only one engine serves only that version: a DTLS 1.2 client of a DTLS 1.3 only server gets
    // no association (the DTLS 1.3 engine answers protocol_version), and a DTLS 1.3 client of a DTLS 1.2 only server
    // gets none either.
    let mut s = DualServer::new(Some(server13(1200, 70)), None).unwrap();
    let mut c = Plain12Client(
        tlskit::dtls::Client::new(
            dual_config(1200).v12,
            tls12_random(5),
            DualAuth::default(),
            0,
        )
        .unwrap(),
    );
    let (cev, _) = duel(&mut c, &mut s, &lossless(), 5, 20_000);
    assert_eq!(complete_version(&cev), None);
    assert_eq!(s.version(), Some(Version::Dtls13));
    assert!(!s.is_established());
}

type DualEcdsaServer = DualServer<tlskit::signer::EcdsaSigner>;

fn dual_server(pmtu: usize, seed: u64) -> DualEcdsaServer {
    DualServer::new(Some(server13(pmtu, seed)), Some(server12(pmtu, seed + 1))).unwrap()
}

/// Runs the datagrams between one client and a table of dual-stack servers at the address `key` until both are quiet,
/// with the timers due in the five seconds after `start`.
fn dual_table_pump(
    table: &mut tlskit::dtls13_assoc::AssociationTable<u32, DualEcdsaServer>,
    key: u32,
    client: &mut dyn End,
    start: u64,
) -> Vec<tlskit::dtls13_assoc::Delivery> {
    let mut deliveries = Vec::new();
    let mut now = start;
    for _ in 0..400 {
        let mut moved = false;
        while let Some(d) = client.tx() {
            moved = true;
            if let Ok(v) = table.handle_datagram(&key, now, &d, || Ok(dual_server(1200, 90))) {
                deliveries.push(v);
            }
        }
        while let Some((k, d)) = table.poll_transmit() {
            moved = true;
            if k == key {
                client.rx(now, &d);
            }
        }
        if !moved {
            let due = [client.deadline(), table.next_deadline()]
                .into_iter()
                .flatten()
                .min();
            match due {
                Some(t) if t <= start + 5000 => {
                    now = now.max(t);
                    client.timeout(now);
                    table.handle_timeout(now);
                }
                _ => break,
            }
        }
    }
    deliveries
}

/// RFC 9147 section 5.1 paragraphs 2 and 3, for the dual-stack server: before it has chosen a version it holds a
/// ClientHello buffer of its own, and that buffer and the place of the server in an association table are as open to
/// a spoofed source address as those of the DTLS 1.3 server. A forged fragment must not keep the genuine ClientHello
/// of an address out, and a ClientHello that is answered with a HelloRetryRequest or a HelloVerifyRequest must not
/// hold a place in the table.
#[test]
fn a_dual_stack_server_keeps_nothing_for_an_unproven_address() {
    use tlskit::dtls13_assoc::{AssociationTable, Delivery};
    let body = ScriptedClient::new(ClientOpts::default()).client_hello_body();
    let whole = plain_record(22, 0xFEFD, 0, &dtls_fragment(1, body.len(), 0, 0, &body));
    let mut conflicting = body[..8].to_vec();
    conflicting[7] ^= 1;
    for (what, forged) in [
        (
            "another length",
            dtls_fragment(1, body.len() + 5, 0, 0, &[0xFE]),
        ),
        (
            "other octets",
            dtls_fragment(1, body.len(), 0, 0, &conflicting),
        ),
    ] {
        let mut s = dual_server(1200, 80);
        s.handle_datagram(0, &plain_record(22, 0xFEFD, 7, &forged))
            .unwrap();
        assert_eq!((s.version(), s.poll_transmit()), (None, None), "{what}");
        // Days later, the client of that address.
        s.handle_datagram(500_000_000, &whole).unwrap();
        assert_eq!(s.version(), Some(Version::Dtls13), "{what}");
        let hrr = s.poll_transmit().expect(what);
        assert_eq!((hrr[0], hrr[13]), (22, 2), "{what}: a HelloRetryRequest");
    }

    // In a table: ClientHellos of both versions from any number of addresses leave it empty.
    let mut table: AssociationTable<u32, DualEcdsaServer> = AssociationTable::new(2);
    let make = || Ok(dual_server(1200, 90));
    let hello12 = tlskit::dtls::Client::new(
        dual_config(1200).v12,
        tls12_random(8),
        DualAuth::default(),
        0,
    )
    .unwrap()
    .poll_transmit()
    .unwrap();
    for address in 0..50u32 {
        for hello in [&whole, &hello12] {
            assert_eq!(
                table.handle_datagram(&address, 0, hello, make),
                Ok(Delivery::Stateless),
                "address {address}"
            );
            assert_eq!(table.len(), 0, "address {address}");
        }
    }
    let mut answers = Vec::new();
    while let Some((_, d)) = table.poll_transmit() {
        // A HelloRetryRequest is a ServerHello (2), a HelloVerifyRequest has its own type (3).
        answers.push(d[13]);
    }
    assert_eq!(answers.len(), tlskit::dtls13_assoc::UNSENT_LIMIT);
    assert!(answers.chunks(2).all(|pair| pair == [2, 3]), "{answers:?}");
    // Part of a ClientHello holds a place only until someone needs it.
    let piece = plain_record(
        22,
        0xFEFD,
        0,
        &dtls_fragment(1, body.len(), 0, 0, &body[..40]),
    );
    for address in 100..103u32 {
        assert_eq!(
            table.handle_datagram(&address, 0, &piece, make),
            Ok(Delivery::Existing)
        );
    }
    assert_eq!(table.len(), 2);
    // A client of each version is then served, in the places the fragments held.
    let mut c13 = Plain13Client(new_client(client_cfg(1200), 81));
    let deliveries = dual_table_pump(&mut table, 1, &mut c13, 10);
    assert_eq!(deliveries[..2], [Delivery::Stateless, Delivery::Existing]);
    assert!(c13.established());
    assert_eq!(table.active(&1).unwrap().version(), Some(Version::Dtls13));
    let mut c12 = Plain12Client(
        tlskit::dtls::Client::new(
            dual_config(1200).v12,
            tls12_random(82),
            DualAuth::default(),
            0,
        )
        .unwrap(),
    );
    let deliveries = dual_table_pump(&mut table, 2, &mut c12, 20);
    assert_eq!(deliveries[..2], [Delivery::Stateless, Delivery::Existing]);
    assert!(c12.established());
    assert_eq!(table.active(&2).unwrap().version(), Some(Version::Dtls12));
    assert!(
        table.active(&1).unwrap().is_established() && table.active(&2).unwrap().is_established()
    );
    assert_eq!(table.len(), 2);
}

#[test]
fn the_dual_stack_engines_forward_alpn_and_the_exporter() {
    let label = b"EXTRACTOR-dtls_srtp";
    let h2 = vec![b"h2".to_vec()];
    let dual_client = || {
        let mut cfg = dual_config(1200);
        cfg.v13.alpn = h2.clone();
        cfg.v12.tls.alpn = h2.clone();
        DualClient::new(cfg, random(1), tls12_random(1), DualAuth::default(), 0).unwrap()
    };
    let s13 = || {
        let mut cfg = server_cfg(1200);
        cfg.alpn = h2.clone();
        new_server(cfg, 51)
    };
    let s12 = || {
        let mut tls = ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
        tls.alpn = h2.clone();
        let c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
        Server12::new(c, tls12_random(61)).unwrap()
    };
    // The dual client against each version.
    for v13 in [true, false] {
        let mut c = dual_client();
        assert!(c.export_keying_material(label, None, 60).is_err());
        assert_eq!(c.alpn_protocol(), None);
        let server: Vec<u8> = if v13 {
            let mut s = s13();
            duel(&mut c, &mut s, &lossless(), 1, 300_000);
            s.export_keying_material(label, &[], 60).unwrap()
        } else {
            let mut s = Plain12Server(s12());
            duel(&mut c, &mut s, &lossless(), 1, 300_000);
            s.0.export_keying_material(label, None, 60).unwrap()
        };
        assert_eq!(c.export_keying_material(label, None, 60).unwrap(), server);
        assert_eq!(c.alpn_protocol(), Some(b"h2".to_vec()), "v13 {v13}");
    }
    // The dual server against each version.
    for v13 in [true, false] {
        let mut s = DualServer::new(Some(s13()), Some(s12())).unwrap();
        assert!(s.export_keying_material(label, None, 60).is_err());
        assert_eq!(s.alpn_protocol(), None);
        let client: Vec<u8> = if v13 {
            let mut cfg = client_cfg(1200);
            cfg.alpn = h2.clone();
            let mut c = Plain13Client(new_client(cfg, 2));
            duel(&mut c, &mut s, &lossless(), 2, 300_000);
            c.0.export_keying_material(label, &[], 60).unwrap()
        } else {
            let mut cfg = dual_config(1200).v12;
            cfg.tls.alpn = h2.clone();
            let c = tlskit::dtls::Client::new(cfg, tls12_random(3), DualAuth::default(), 0);
            let mut c = Plain12Client(c.unwrap());
            duel(&mut c, &mut s, &lossless(), 3, 300_000);
            c.0.export_keying_material(label, None, 60).unwrap()
        };
        assert_eq!(s.export_keying_material(label, None, 60).unwrap(), client);
        assert_eq!(s.alpn_protocol(), Some(&b"h2"[..]), "v13 {v13}");
    }
}

/// RFC 7301 section 3.1: a DTLS 1.2 `ServerHello` that names a protocol the client did not offer ends the handshake, on
/// the plain DTLS 1.2 client and on the dual-stack client's fallback to it.
#[test]
fn a_dtls12_alpn_answer_that_was_not_offered_is_refused() {
    let h2 = vec![b"h2".to_vec()];
    // The answer as the server encodes it, and the same with another name.
    let answer = [0, 16, 0, 5, 0, 3, 2, b'h', b'2'];
    // Runs the exchange, renaming the server's answer to `h3`; returns the client's first error.
    let run = |tx: &mut dyn FnMut() -> Option<Vec<u8>>,
               rx: &mut dyn FnMut(&[u8]) -> tlskit::Result<()>| {
        let mut tls = ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
        tls.alpn = h2.clone();
        let c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
        let mut server = Server12::new(c, tls12_random(61)).unwrap();
        let mut renamed = 0;
        for _ in 0..10 {
            while let Some(d) = tx() {
                let _ = server.handle_datagram(0, &d);
            }
            while let Some(mut d) = server.poll_transmit() {
                if let Some(at) = d.windows(answer.len()).position(|w| w == answer) {
                    d[at + answer.len() - 1] = b'3';
                    renamed += 1;
                }
                if let Err(e) = rx(&d) {
                    assert_eq!(renamed, 1);
                    return Some(e);
                }
            }
        }
        None
    };
    let refused = Some(tlskit::Error::Invalid(
        "ALPN answer is not a protocol the client offered",
    ));

    let mut cfg = dual_config(1200).v12;
    cfg.tls.alpn = h2.clone();
    let client = tlskit::dtls::Client::new(cfg, tls12_random(3), DualAuth::default(), 0);
    let client = std::cell::RefCell::new(client.unwrap());
    let got = run(&mut || client.borrow_mut().poll_transmit(), &mut |d| {
        client.borrow_mut().handle_datagram(0, d)
    });
    assert_eq!(got, refused, "plain client");

    let mut cfg = dual_config(1200);
    cfg.v13.alpn = h2.clone();
    let client = DualClient::new(cfg, random(1), tls12_random(1), DualAuth::default(), 0);
    let client = std::cell::RefCell::new(client.unwrap());
    let got = run(&mut || client.borrow_mut().poll_transmit(), &mut |d| {
        client.borrow_mut().handle_datagram(0, d)
    });
    assert_eq!(got, refused, "dual client");
}

/// Asks a client for a staple and records what its Certificate entries carried.
struct WantsStaple {
    judge: ClientJudge,
    entries: Arc<Mutex<Vec<Vec<Vec<(u16, Vec<u8>)>>>>>,
    reject: Option<Alert>,
}

impl tlskit::auth::Authenticator for WantsStaple {
    fn authenticate_server(&mut self, a: &tlskit::auth::ServerAuth<'_>) -> tlskit::auth::Verdict {
        self.judge.authenticate_server(a)
    }

    fn certificate_request_extensions(&mut self) -> Vec<(u16, Vec<u8>)> {
        vec![(5, Vec::new())]
    }

    fn on_client_certificate_extensions(
        &mut self,
        e: &tlskit::auth::CertificateEntryExtensions<'_>,
    ) -> Result<(), Alert> {
        self.entries.lock().unwrap().push(e.entries.to_vec());
        self.reject.map_or(Ok(()), Err)
    }

    fn authenticate_client(&mut self, a: &tlskit::auth::ClientAuth<'_>) -> tlskit::auth::Verdict {
        tlskit::auth::Authenticator::authenticate_client(&mut self.judge, a)
    }
}

#[test]
fn a_dtls13_server_reads_the_entry_extensions_it_asked_the_client_for() {
    let staple = vec![(5, vec![1, 0, 0, 4, b'o', b'c', b's', b'p'])];
    let run = |reject: Option<Alert>, seed: u64| {
        let entries = Arc::default();
        let mut c = client_cfg(1200);
        c.post_handshake_auth = true;
        let mut client = new_client(c, seed);
        client.set_client_credentials(vec![
            client_credential().with_ocsp_response(b"ocsp".to_vec()),
        ]);
        let server = new_server(server_cfg(1200), seed + 100).with_client_auth(
            tlskit::auth::ClientAuthConfig::required(),
            Box::new(WantsStaple {
                judge: ClientJudge {
                    seen: Arc::default(),
                    reject: None,
                },
                entries: Arc::clone(&entries),
                reject,
            }),
        );
        let mut sim = Sim::new(client, server, lossless(), seed + 1000);
        sim.run(60_000);
        (sim, entries)
    };
    let (mut sim, entries) = run(None, 41);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    let got = sim.server.client_certificate_entry_extensions();
    assert_eq!(got, [staple.clone(), vec![]]);
    // A request after the handshake asks again, and the hook sees the answer.
    let now = sim.now;
    sim.server.request_client_authentication(now).unwrap();
    sim.run(now + 60_000);
    assert!(sim.serr.is_none(), "{:?}", sim.serr);
    assert_eq!(entries.lock().unwrap().len(), 2);
    assert_eq!(entries.lock().unwrap()[1][0], staple);
    let (sim, _) = run(Some(Alert::AccessDenied), 51);
    assert_eq!(sim.serr, Some(Error::Alert(Alert::AccessDenied)));
    assert!(sim.server.client_certificate_entry_extensions().is_empty());
}

#[test]
fn a_dtls13_client_shows_its_authenticator_the_server_certificate_entries() {
    let server = new_server(server_cfg(1200), 161);
    let mut sim = Sim::new(new_client(client_cfg(1200), 61), server, lossless(), 1061);
    let auth = Auth {
        reject_entries: Some(Alert::AccessDenied),
        ..Auth::default()
    };
    sim.client = tlskit::dtls13_client::Client::new(client_cfg(1200), random(61), auth, 0).unwrap();
    sim.run(30_000);
    assert_eq!(sim.cerr, Some(Error::Alert(Alert::AccessDenied)));
    let seen = &sim.client.authenticator().entries;
    assert_eq!(seen.len(), 1);
    assert!(!seen[0].is_empty() && seen[0].iter().all(Vec::is_empty));
}

// ---------------------------------------------------------------------------------------------------------------
// The absolute handshake lifetime (D36, `dtls_timer::Config::handshake_lifetime_ms`).

const LIFE: u64 = 5_000;
const EXPIRED: Error = Error::Invalid("handshake lifetime expired");

/// Runs an engine's timers, sending nothing to it, until one fails: the lifetime, exactly at `end`, after which the
/// engine is closed, silent and without a deadline.
macro_rules! assert_expires_at {
    ($e:expr, $end:expr) => {{
        let e = &mut $e;
        loop {
            let at = e
                .next_deadline()
                .expect("a deadline until the lifetime ends");
            assert!(at <= $end, "no deadline for the lifetime: next is {at}");
            while e.poll_transmit().is_some() {}
            match e.handle_timeout(at) {
                Ok(()) => assert!(at < $end, "the deadline passed without an error"),
                Err(err) => {
                    assert_eq!((at, err), ($end, EXPIRED));
                    break;
                }
            }
        }
        assert!(e.is_closed());
        assert_eq!(e.next_deadline(), None);
        assert_eq!(e.poll_transmit(), None, "no alert and no retransmission");
    }};
}

/// Nothing ends an established association when its handshake deadline passes.
macro_rules! assert_outlives {
    ($e:expr) => {{
        let e = &mut $e;
        assert!(e.is_established());
        assert!(e.next_deadline().is_none_or(|at| at != LIFE));
        e.handle_timeout(LIFE + 1).unwrap();
        e.handle_datagram(LIFE + 1, &[]).unwrap();
        assert!(e.is_established());
    }};
}

fn limited_client13(life: Option<u64>) -> tlskit::dtls13_client::Config {
    let mut c = client_cfg(1200);
    c.timer.handshake_lifetime_ms = life;
    c
}

fn limited_client12(life: Option<u64>) -> tlskit::dtls::Config {
    let mut c = dual_config(1200).v12;
    c.timer.handshake_lifetime_ms = life;
    c
}

fn limited_server13(life: Option<u64>, cookie: bool) -> Server13Ecdsa {
    let mut c = server_cfg(1200);
    c.timer.handshake_lifetime_ms = life;
    c.require_cookie = cookie;
    new_server(c, 81)
}

fn limited_server12(life: Option<u64>, cookie: bool) -> Server12 {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
    tls.cipher_suites = vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256];
    let mut c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
    c.require_cookie = cookie;
    c.timer.handshake_lifetime_ms = life;
    Server12::new(c, tls12_random(82)).unwrap()
}

type Server13Ecdsa = tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>;

fn client12(life: Option<u64>, now: u64) -> tlskit::dtls::Client<DualAuth> {
    tlskit::dtls::Client::new(
        limited_client12(life),
        tls12_random(83),
        DualAuth::default(),
        now,
    )
    .unwrap()
}

fn dual_client(v13: Option<u64>, v12: Option<u64>, now: u64) -> DualClient<DualAuth> {
    let mut cfg = dual_config(1200);
    cfg.v13.timer.handshake_lifetime_ms = v13;
    cfg.v12.timer.handshake_lifetime_ms = v12;
    DualClient::new(cfg, random(84), tls12_random(84), DualAuth::default(), now).unwrap()
}

#[test]
fn a_client_handshake_ends_at_its_lifetime() {
    assert_eq!(
        tlskit::dtls_timer::Config::default().handshake_lifetime_ms,
        None
    );
    let mut c = new_client(limited_client13(Some(LIFE)), 80);
    assert_expires_at!(c, LIFE);
    let mut c = client12(Some(LIFE), 100);
    assert_expires_at!(c, 100 + LIFE);
    // The dual-stack client takes the shorter of the two that are set.
    for (v13, v12) in [
        (Some(LIFE), None),
        (None, Some(LIFE)),
        (Some(9_000), Some(LIFE)),
    ] {
        let mut c = dual_client(v13, v12, 100);
        assert_expires_at!(c, 100 + LIFE);
    }
    // A datagram at the deadline ends it too, whether or not the caller ran the timer.
    let mut c = new_client(limited_client13(Some(LIFE)), 80);
    c.handle_datagram(LIFE - 1, &[]).unwrap();
    assert_eq!(c.handle_datagram(LIFE, &[]), Err(EXPIRED));
    assert!(c.is_closed());
    let mut c = client12(Some(LIFE), 0);
    c.handle_datagram(LIFE - 1, &[]).unwrap();
    assert_eq!(c.handle_datagram(LIFE, &[]), Err(EXPIRED));
    let mut c = dual_client(Some(LIFE), None, 0);
    c.handle_datagram(LIFE - 1, &[]).unwrap();
    assert_eq!(c.handle_datagram(LIFE, &[]), Err(EXPIRED));
    // Off by default: the same silence is ended by the retransmission budget alone.
    let mut c = client12(None, 0);
    c.handle_datagram(u64::MAX, &[]).unwrap();
    assert!(!c.is_closed());
}

#[test]
fn a_server_lifetime_starts_when_it_keeps_state() {
    macro_rules! check {
        ($client:expr, $server:expr) => {{
            let (mut c, mut s) = ($client, $server);
            // The cookie exchange keeps nothing, so no clock runs.
            let first = c.poll_transmit().unwrap();
            s.handle_datagram(1_000, &first).unwrap();
            assert_eq!(s.next_deadline(), None);
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(1_500, &d).unwrap();
            }
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(2_000, &d).unwrap();
            }
            while s.poll_transmit().is_some() {}
            assert_expires_at!(s, 2_000 + LIFE);
        }};
    }
    check!(
        new_client(limited_client13(None), 85),
        limited_server13(Some(LIFE), true)
    );
    check!(client12(None, 0), limited_server12(Some(LIFE), true));
    check!(
        new_client(limited_client13(None), 86),
        DualServer::new(Some(limited_server13(Some(LIFE), true)), None).unwrap()
    );
    check!(
        client12(None, 0),
        DualServer::<tlskit::signer::EcdsaSigner>::new(
            None,
            Some(limited_server12(Some(LIFE), true))
        )
        .unwrap()
    );
    // Without a cookie exchange the first ClientHello starts it, and a datagram at the deadline ends it.
    let mut c = client12(None, 0);
    let mut s = limited_server12(Some(LIFE), false);
    s.handle_datagram(10, &c.poll_transmit().unwrap()).unwrap();
    s.handle_datagram(9 + LIFE, &[]).unwrap();
    assert_eq!(s.handle_datagram(10 + LIFE, &[]), Err(EXPIRED));
    let mut c = new_client(limited_client13(None), 87);
    let mut s = limited_server13(Some(LIFE), false);
    s.handle_datagram(10, &c.poll_transmit().unwrap()).unwrap();
    s.handle_datagram(9 + LIFE, &[]).unwrap();
    assert_eq!(s.handle_datagram(10 + LIFE, &[]), Err(EXPIRED));
}

#[test]
fn a_dual_stack_client_keeps_its_lifetime_when_the_server_speaks_dtls12() {
    let mut c = dual_client(Some(LIFE), None, 100);
    let mut s = limited_server12(None, false);
    while let Some(d) = c.poll_transmit() {
        s.handle_datagram(200, &d).unwrap();
    }
    while let Some(d) = s.poll_transmit() {
        c.handle_datagram(300, &d).unwrap();
    }
    assert_eq!(c.version(), Some(Version::Dtls12));
    assert!(!c.is_established());
    assert_expires_at!(c, 100 + LIFE);
}

#[test]
fn a_complete_handshake_outlives_its_lifetime() {
    let mut c = new_client(limited_client13(Some(LIFE)), 88);
    let mut s = limited_server13(Some(LIFE), true);
    let mut c2 = client12(Some(LIFE), 0);
    let mut s2 = limited_server12(Some(LIFE), true);
    for now in 1..6 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = c2.poll_transmit() {
            s2.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = s2.poll_transmit() {
            c2.handle_datagram(now, &d).unwrap();
        }
    }
    assert_outlives!(c);
    assert_outlives!(s);
    assert_outlives!(c2);
    assert_outlives!(s2);
}

#[test]
fn a_zero_handshake_lifetime_is_refused() {
    let zero = Some(0);
    assert!(Client::new(limited_client13(zero), random(1), Auth::default(), 0).is_err());
    assert!(
        tlskit::dtls::Client::new(
            limited_client12(zero),
            tls12_random(1),
            DualAuth::default(),
            0
        )
        .is_err()
    );
    let mut c = server_cfg(1200);
    c.timer.handshake_lifetime_ms = zero;
    assert!(tlskit::dtls13_server::Server::new(c, random(1), signer()).is_err());
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
    tls.cipher_suites = vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256];
    let mut c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
    c.timer.handshake_lifetime_ms = zero;
    assert!(Server12::new(c, tls12_random(1)).is_err());
}

#[test]
fn the_key_log_hook_gets_the_early_traffic_secret_of_dtls_0rtt() {
    let defence = store();
    let (mut ts, _) = first_handshake(1200, lossless(), 80, Some(&defence));
    let mut offer = PskOffer::default();
    offer.ticket = Some(ts.remove(0));
    offer.early_data = true;
    let (c_log, s_log) = (Recorder::default(), Recorder::default());
    let mut cc = client_cfg(1200);
    cc.key_log = Some(c_log.hook());
    let client = Client::new_with_psks(cc, random(80), Auth::default(), 100_000, offer).unwrap();
    let mut psk = ServerPsk::default();
    psk.resumption = Some(resumption(85));
    psk.skip_cookie_for_psk = true;
    psk.early_data = Some(early_policy(&store(), 1000));
    let mut sc = server_cfg(1200);
    sc.key_log = Some(s_log.hook());
    let server = new_server(sc, 180).with_psks(psk);
    let mut sim = dtls13_support::Sim::new(client, server, lossless(), 7);
    sim.now = 100_000;
    sim.client.send_early_data(b"early").unwrap();
    sim.run(200_000);
    assert!(
        sim.server.early_data_accepted(),
        "{:?} {:?}",
        sim.cerr,
        sim.serr
    );
    let (mut mine, mut peer) = (c_log.take(), s_log.take());
    assert_eq!(labels(&mine)[0], "CLIENT_EARLY_TRAFFIC_SECRET");
    mine.sort();
    peer.sort();
    assert_eq!(mine.len(), 6);
    assert_eq!(mine, peer);
}

/// D29 over DTLS 1.3: a ticket records what the server asked of the client and the SHA-256 of the client's leaf.
#[test]
fn a_dtls_ticket_binds_the_client_auth_mode_and_the_client_leaf() {
    use tlskit::auth::ClientAuthConfig;
    let connect = |ticket: Option<Ticket13>, required: bool, seed: u64| {
        // Later for each connection: a ticket is never older than the clock that reads it.
        let start = seed * 10_000;
        let mut offer = PskOffer::default();
        offer.request_tickets = true;
        offer.ticket = ticket;
        let mut psk = ServerPsk::default();
        psk.resumption = Some(resumption(seed + 5));
        let mut client = Client::new_with_psks(
            client_cfg(1200),
            random(seed),
            Auth::default(),
            start,
            offer,
        )
        .unwrap();
        client.set_client_credentials(vec![client_credential()]);
        let mut server = new_server(server_cfg(1200), seed + 100).with_psks(psk);
        if required {
            server = server.with_client_auth(
                ClientAuthConfig::required(),
                Box::new(ClientJudge {
                    seen: Seen::default(),
                    reject: None,
                }),
            );
        }
        let mut sim = Sim::new(client, server, lossless(), seed + 1000);
        sim.now = start;
        sim.run(start + 60_000);
        assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
        sim
    };
    let leaf: [u8; 32] = Sha256::digest(b"client leaf").as_ref().try_into().unwrap();
    // No certificate asked: the ticket does not resume where one is required.
    let ticket = connect(None, false, 1).client.take_tickets().remove(0);
    let mut sim = connect(Some(ticket), true, 2);
    assert!(!sim.server.psk_used());
    assert!(!sim.server.client_certificates().is_empty());
    assert_eq!(sim.server.resumed_client_certificate_sha256(), None);
    // A ticket of the authenticated connection resumes and carries the hash, on into the next ticket.
    let ticket = sim.client.take_tickets().remove(0);
    let mut sim = connect(Some(ticket), true, 3);
    for seed in [4, 5] {
        assert!(sim.server.psk_used());
        assert!(sim.server.client_certificates().is_empty());
        assert_eq!(sim.server.resumed_client_certificate_sha256(), Some(leaf));
        let ticket = sim.client.take_tickets().remove(0);
        sim = connect(Some(ticket), true, seed);
    }
    // And it does not resume where none is asked.
    let ticket = sim.client.take_tickets().remove(0);
    let sim = connect(Some(ticket), false, 6);
    assert!(!sim.server.psk_used());
}

// ---------------------------------------------------------------------------------------------------------------
// A HelloVerifyRequest does not choose the version of a dual-stack client.

/// A well-formed `HelloVerifyRequest` that no server sent, in record `record`.
fn forged_hvr(record: u64) -> Vec<u8> {
    let mut body = vec![0xFE, 0xFF, 32];
    body.extend_from_slice(&[0xA5; 32]);
    plain_record(
        22,
        0xFEFF,
        record,
        &dtls_fragment(3, body.len(), 0, 0, &body),
    )
}

fn hvr_client(pmtu: usize, seed: u64) -> DualClient<DualAuth> {
    DualClient::new(
        dual_config(pmtu),
        random(seed),
        tls12_random(seed),
        DualAuth::default(),
        0,
    )
    .unwrap()
}

/// The record sequence numbers of the unprotected records of `datagram`.
fn plaintext_sequences(mut datagram: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    while datagram.len() >= 13 && datagram[3..5] == [0, 0] {
        let mut seq = [0; 8];
        seq[2..].copy_from_slice(&datagram[5..11]);
        out.push(u64::from_be_bytes(seq));
        datagram = &datagram[13 + usize::from(u16::from_be_bytes([datagram[11], datagram[12]]))..];
    }
    out
}

#[test]
fn a_forged_hello_verify_request_does_not_keep_a_dual_stack_client_from_dtls13() {
    // RFC 9147 section 5.2 paragraph 8: a DTLS 1.3 server never sends one. The forged one arrives first; the client
    // answers it, and the server, which keeps no state, ignores the ClientHello with the cookie.
    for (pmtu, net, seed) in [
        (1200usize, lossless(), 21u64),
        (1200, lossy(150), 22),
        (160, lossy(150), 23),
        // The server's first answer (its HelloRetryRequest) is lost: the DTLS 1.3 timer still runs.
        (
            1200,
            Net {
                drop: vec![2],
                ..lossless()
            },
            24,
        ),
    ] {
        let mut c = hvr_client(pmtu, seed);
        c.handle_datagram(0, &forged_hvr(0)).unwrap();
        assert_eq!(c.version(), None, "nothing is decided");
        let mut s = server13(pmtu, seed + 50);
        let (cev, sev) = duel(&mut c, &mut s, &net, seed, 300_000);
        assert_eq!(
            complete_version(&cev),
            Some(Version::Dtls13),
            "seed {seed}: {cev:?}"
        );
        assert_eq!(complete_version(&sev), Some(Version::Dtls13), "seed {seed}");
    }
}

#[test]
fn a_dual_stack_client_numbers_the_records_of_both_hellos_with_one_counter() {
    let mut c = hvr_client(1200, 25);
    let mut seen = Vec::new();
    seen.extend(plaintext_sequences(&c.poll_transmit().unwrap()));
    c.handle_datagram(0, &forged_hvr(0)).unwrap();
    // Both flights stay out: the one without the cookie and the one with it.
    let mut now = 0;
    for _ in 0..4 {
        while let Some(d) = c.poll_transmit() {
            seen.extend(plaintext_sequences(&d));
        }
        now = c.next_deadline().unwrap().max(now);
        c.handle_timeout(now).unwrap();
    }
    assert!(seen.len() >= 5, "{seen:?}");
    let mut unique = seen.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), seen.len(), "no number twice: {seen:?}");
}

#[test]
fn a_forged_hello_verify_request_does_not_break_a_dual_stack_dtls12_handshake() {
    for (pmtu, cookie) in [(1200usize, true), (1200, false), (160, true)] {
        // Before anything of the server's, in the record number a server would use.
        let mut c = hvr_client(pmtu, 31);
        c.handle_datagram(0, &forged_hvr(0)).unwrap();
        let mut s = Plain12Server(server12_with(pmtu, 32, cookie));
        let (cev, sev) = duel(&mut c, &mut s, &lossless(), 31, 300_000);
        assert_eq!(
            complete_version(&cev),
            Some(Version::Dtls12),
            "pmtu {pmtu} cookie {cookie}: {cev:?}"
        );
        assert_eq!(complete_version(&sev), Some(Version::Dtls12));
    }
    // After the server's own request: the client follows the forged cookie, and the ServerHello's message_seq says
    // which ClientHello the server took.
    let mut c = hvr_client(1200, 33);
    let mut s = server12(1200, 34);
    s.handle_datagram(0, &c.poll_transmit().unwrap()).unwrap();
    let genuine = s.poll_transmit().unwrap();
    c.handle_datagram(0, &genuine).unwrap();
    s.handle_datagram(0, &c.poll_transmit().unwrap()).unwrap();
    let mut late = forged_hvr(9);
    late[17..19].copy_from_slice(&1u16.to_be_bytes()); // message_seq 1, so the client takes it as a new request
    c.handle_datagram(0, &late).unwrap();
    assert_eq!(c.version(), None);
    let mut s = Plain12Server(s);
    let (cev, _) = duel(&mut c, &mut s, &lossless(), 33, 300_000);
    assert_eq!(complete_version(&cev), Some(Version::Dtls12), "{cev:?}");
}

/// A DTLS 1.3 server without the cookie exchange takes the ClientHello with the cookie for a stray one once it has
/// answered the first. The limit (RFC 9147 section 5.3): when that ClientHello is the first to reach it, it aborts.
#[test]
fn a_dtls13_server_without_the_cookie_exchange_and_a_forged_request() {
    for (drop, want) in [(vec![], Some(Version::Dtls13)), (vec![0], None)] {
        let mut c = hvr_client(1200, 41);
        c.handle_datagram(0, &forged_hvr(0)).unwrap();
        let mut cfg = server_cfg(1200);
        cfg.require_cookie = false;
        let mut s = new_server(cfg, 42);
        let net = Net { drop, ..lossless() };
        let (cev, sev) = duel(&mut c, &mut s, &net, 41, 300_000);
        assert_eq!(complete_version(&sev), want, "{cev:?} {sev:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The dual-stack types have the path calls of the single-version ones (RFC 9146 section 6, RFC 9853).

/// A dual-stack client and server that negotiated `connection_id` and `rrc` in `version`. The client asks for them in the
/// configuration of that version only.
fn dual_path_pair(version: Version, seed: u64) -> (DualClient<DualAuth>, DualEcdsaServer) {
    let mut cfg = dual_config(1200);
    let (cid, s) = (Some(vec![0xC1]), Some(vec![0x51]));
    let server = match version {
        Version::Dtls13 => {
            cfg.v13.connection_id = cid;
            cfg.v13.rrc = true;
            let mut c = server_cfg(1200);
            c.connection_id = s;
            c.rrc = true;
            DualServer::new(
                Some(new_server(c, seed + 1)),
                Some(server12(1200, seed + 2)),
            )
        }
        Version::Dtls12 => {
            cfg.v12.connection_id = cid;
            cfg.v12.rrc = true;
            let mut tls =
                ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
            tls.cipher_suites =
                vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256];
            let mut c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
            c.connection_id = s;
            c.rrc = true;
            DualServer::new(
                None,
                Some(Server12::new(c, tls12_random(seed + 2)).unwrap()),
            )
        }
    };
    let mut c = DualClient::new(
        cfg,
        random(seed),
        tls12_random(seed),
        DualAuth::default(),
        0,
    )
    .unwrap();
    let mut s = server.unwrap();
    let (cev, _) = duel(&mut c, &mut s, &lossless(), seed, 60_000);
    assert_eq!(complete_version(&cev), Some(version), "{cev:?}");
    (c, s)
}

fn validated(e: &DualEvent) -> bool {
    *e == DualEvent::Dtls13(Event::PathValidation(
        tlskit::dtls13_client::PathOutcome::Validated,
    ))
}

#[test]
fn the_dual_stack_types_run_the_return_routability_check_in_both_versions() {
    for version in [Version::Dtls13, Version::Dtls12] {
        let (mut c, mut s) = dual_path_pair(version, 61);
        assert!(c.rrc_negotiated() && s.rrc_negotiated(), "{version:?}");
        assert_eq!(c.connection_ids(), Some((&[0xC1][..], &[0x51][..])));
        assert_eq!(s.connection_ids(), Some((&[0x51][..], &[0xC1][..])));

        // The server's basic check.
        s.begin_path_validation(1000, false).unwrap();
        assert!(s.poll_transmit().is_none(), "not on the current path");
        let probe = s.poll_path_probe().unwrap();
        c.handle_datagram(1000, &probe).unwrap();
        assert!(c.received_newest_record());
        let answer = c.poll_path_response().unwrap();
        s.handle_datagram(1000, &answer).unwrap();
        assert!(s.received_newest_record());
        assert!(End::events(&mut s).iter().any(validated), "{version:?}");

        // The client's enhanced check, answered by a server that does not prefer this path.
        s.set_current_path_preferred(false);
        c.begin_path_validation(1000, true).unwrap();
        let challenge = c.poll_transmit().unwrap();
        s.handle_datagram(1000, &challenge).unwrap();
        let answer = s.poll_path_response().unwrap();
        c.handle_datagram(1000, &answer).unwrap();
        assert!(
            End::events(&mut c).contains(&DualEvent::Dtls13(Event::PathValidation(
                tlskit::dtls13_client::PathOutcome::OldPathDropped,
            ))),
            "{version:?}"
        );

        // Unanswered: the timer is in `next_deadline`.
        c.begin_path_validation(2000, false).unwrap();
        assert_eq!(c.next_deadline(), Some(3000), "{version:?}");
    }
}

#[test]
fn a_peer_address_drives_the_dual_stack_types_in_both_versions() {
    use tlskit::dtls13_assoc::PeerAddress;
    for version in [Version::Dtls13, Version::Dtls12] {
        let (mut c, mut s) = dual_path_pair(version, 63);
        // The client moves.
        let mut path = PeerAddress::new("A");
        c.send_application_data(1000, b"moved").unwrap();
        let d = c.poll_transmit().unwrap();
        path.handle_datagram(&mut s, 1000, "B", &d).unwrap();
        assert_eq!((*path.current(), path.candidate()), ("A", Some(&"B")));
        let (to, probe) = path.poll_transmit(&mut s).unwrap();
        assert_eq!(to, "B");
        c.handle_datagram(1000, &probe).unwrap();
        let answer = c.poll_path_response().unwrap();
        path.handle_datagram(&mut s, 1000, "B", &answer).unwrap();
        assert_eq!(*path.current(), "B", "{version:?}");
        // The server moves.
        let mut path = PeerAddress::new("S");
        s.send_application_data(1000, b"moved").unwrap();
        let d = s.poll_transmit().unwrap();
        path.handle_datagram(&mut c, 1000, "T", &d).unwrap();
        let (to, probe) = path.poll_transmit(&mut c).unwrap();
        assert_eq!(to, "T");
        s.handle_datagram(1000, &probe).unwrap();
        let answer = s.poll_path_response().unwrap();
        path.handle_datagram(&mut c, 1000, "T", &answer).unwrap();
        assert_eq!(*path.current(), "T", "{version:?}");
    }
}

#[test]
fn an_association_table_moves_a_dual_stack_dtls13_server_by_its_connection_id() {
    use tlskit::dtls13_assoc::{AssociationTable, Delivery};
    let mut table: AssociationTable<&str, DualEcdsaServer> =
        AssociationTable::new(4).with_connection_id_len(1);
    let mut cfg = dual_config(1200);
    cfg.v13.connection_id = Some(vec![0xC1]);
    cfg.v13.rrc = true;
    let mut c = DualClient::new(cfg, random(65), tls12_random(65), DualAuth::default(), 0).unwrap();
    let make = || {
        let mut s = server_cfg(1200);
        s.connection_id = Some(vec![0x51]);
        s.rrc = true;
        DualServer::new(Some(new_server(s, 66)), None)
    };
    for _ in 0..16 {
        while let Some(d) = c.poll_transmit() {
            table.handle_datagram(&"A", 0, &d, make).unwrap();
        }
        while let Some((_, d)) = table.poll_transmit() {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    assert!(c.is_established() && table.active(&"A").unwrap().is_established());

    c.send_application_data(1000, b"from B").unwrap();
    let d = c.poll_transmit().unwrap();
    assert_eq!(
        table.handle_datagram(&"B", 1000, &d, make).unwrap(),
        Delivery::Existing
    );
    let (to, probe) = table.poll_transmit().unwrap();
    assert_eq!(to, "B");
    c.handle_datagram(1000, &probe).unwrap();
    let answer = c.poll_path_response().unwrap();
    table.handle_datagram(&"B", 1000, &answer, make).unwrap();
    assert!(table.active(&"B").is_some() && table.active(&"A").is_none());
}
