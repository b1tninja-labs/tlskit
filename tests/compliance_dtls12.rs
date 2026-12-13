//! Tests added by the RFC 6347 conformance matrix (`docs/compliance/rfc6347.tsv`) for obligations that had no named
//! test of their own, and the ignored stubs of the matrix rows that stay open (`ROADMAP.md`, M5). Sources and the
//! decisions are in `docs/compliance/README.md` and `docs/notes/compliance-dtls.md`.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod dtls_support;
mod tls12_support;

use dtls_support::{big_chain, client_with, dtls_config};
use tls12_support::{P256, TestAuth, TestSigner, random};
use tlskit::dtls::{Client, DEFAULT_MIN_PMTU, Event};
use tlskit::dtls_server::{Config as ServerCfg, Server};
use tlskit::error::Error;
use tlskit::record::{ContentType, DtlsReceiver, DtlsSender};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, ServerConfig};

const ADDRESS: &[u8] = b"198.51.100.7:50123";
const SUITE: u16 = 0xc02b;

fn server() -> Server {
    server_from(server_config(ADDRESS), 0x5e57)
}

fn server_from(cfg: ServerCfg, seed: u64) -> Server {
    Server::new(cfg, random(seed)).unwrap()
}

fn server_config(address: &[u8]) -> ServerCfg {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(
        big_chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    tls.cipher_suites = vec![CipherSuite(SUITE)];
    tls.groups = vec![NamedGroup(P256)];
    let mut cfg = ServerCfg::new(tls, address.to_vec(), [0x5a; 32]);
    cfg.pmtu = 1200;
    cfg
}

/// Moves datagrams both ways, at `now`, until nothing is left to send.
fn pump(c: &mut Client<TestAuth>, s: &mut Server, now: u64) {
    for _ in 0..64 {
        let mut moved = false;
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(now, &d).unwrap();
            moved = true;
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(now, &d).unwrap();
            moved = true;
        }
        if !moved {
            return;
        }
    }
    panic!("the exchange does not settle");
}

fn established_pair() -> (Client<TestAuth>, Server) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    let mut s = server();
    pump(&mut c, &mut s, 0);
    assert!(c.is_established() && s.is_established());
    while c.poll_event().is_some() {}
    while s.poll_event().is_some() {}
    (c, s)
}

// ---- RFC 6347 section 4.1, paragraph 14 ----------------------------------------------------------------------------

#[test]
fn sequence_number_is_used_up_and_not_wrapped() {
    // The 48-bit record sequence number of an epoch ends at 2^48 - 1: the last record is written with it, the next
    // write is refused (an association must be abandoned or rehandshaken first, never wrapped) and writes nothing.
    let last = (1u64 << 48) - 1;
    let mut tx = DtlsSender::new();
    tx.fast_forward_sequence(0, last - 1).unwrap();
    let mut out = Vec::new();
    tx.write(0, ContentType::Handshake, b"one before", &mut out)
        .unwrap();
    let n = out.len();
    tx.write(0, ContentType::Handshake, b"the last", &mut out)
        .unwrap();
    assert_eq!(
        &out[n + 5..n + 11],
        &[0xff; 6],
        "2^48 - 1 is the last number"
    );
    let before = out.len();
    for _ in 0..3 {
        assert!(matches!(
            tx.write(0, ContentType::Handshake, b"wrap", &mut out),
            Err(Error::TooLong(_))
        ));
    }
    assert_eq!(out.len(), before, "a refused write leaves no octets");
    // The numbers never move backwards, so the guard cannot be talked round.
    assert!(tx.fast_forward_sequence(0, 5).is_err());
    // The receiver takes the largest number.
    let mut rx = DtlsReceiver::new();
    let r = rx.open_datagram(&out[n..before]);
    assert_eq!(r.records[0].sequence, last);
}

// ---- RFC 6347 section 4.2.8 ----------------------------------------------------------------------------------------

#[test]
fn an_unproven_client_hello_does_not_destroy_an_established_association() {
    // A client that lost its state (a reboot on the same address and port) starts again with an epoch-0 ClientHello.
    // The server must not give up the association it has until the newcomer has shown it can receive: here the
    // newcomer never answers, so the association stays, with data both ways, whether the hello comes inside the hold
    // after the last flight or long after it.
    for (name, at) in [("inside the hold", 100u64), ("after the hold", 600_000)] {
        let (mut c, mut s) = established_pair();
        let mut stranger = client_with(dtls_config(SUITE, P256, 1200), 99);
        let hello = stranger.poll_transmit().unwrap();
        s.handle_datagram(at, &hello).unwrap();
        // Whatever the server answers (a cookie request or nothing) goes nowhere: the stranger stays silent.
        while s.poll_transmit().is_some() {}
        s.handle_timeout(at + 1).unwrap();
        assert!(
            s.is_established() && !s.is_closed(),
            "{name}: association destroyed"
        );
        assert!(s.poll_event().is_none(), "{name}: spurious event");
        c.send_application_data(b"still here").unwrap();
        s.send_application_data(b"and here").unwrap();
        pump(&mut c, &mut s, at + 2);
        assert_eq!(
            s.poll_event(),
            Some(Event::ApplicationData(b"still here".to_vec())),
            "{name}"
        );
        assert_eq!(
            c.poll_event(),
            Some(Event::ApplicationData(b"and here".to_vec())),
            "{name}"
        );
    }
}

// ---- RFC 6347 section 4.1.1.1 ---------------------------------------------------------------------------------------

fn take_client(c: &mut Client<TestAuth>) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| c.poll_transmit()).collect()
}

fn take_server(s: &mut Server) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| s.poll_transmit()).collect()
}

fn longest(datagrams: &[Vec<u8>]) -> usize {
    datagrams.iter().map(Vec::len).max().expect("datagrams")
}

/// The cookie exchange by hand: returns the client, the server, the `ClientHello` that carried the cookie and the
/// server's flight 2.
fn to_flight2(mut s: Server) -> (Client<TestAuth>, Server, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    for d in take_server(&mut s) {
        c.handle_datagram(0, &d).unwrap();
    }
    let hello = take_client(&mut c);
    for d in &hello {
        s.handle_datagram(0, d).unwrap();
    }
    let flight2 = take_server(&mut s);
    assert!(longest(&flight2) > 600, "the chain fills the datagrams");
    (c, s, hello, flight2)
}

fn server_with_floor(min_pmtu: usize) -> Server {
    let mut cfg = server_config(ADDRESS);
    cfg.min_pmtu = min_pmtu;
    server_from(cfg, 0x5e57)
}

/// Fires the server's next timer and returns what it sends.
fn expire(s: &mut Server) -> Vec<Vec<u8>> {
    let at = s.next_deadline().expect("a timer runs");
    s.handle_timeout(at).unwrap();
    take_server(s)
}

/// A whole handshake over a path that drops every server datagram longer than `limit`. True when both sides finish
/// before either gives up.
fn handshake_over_narrow_path(s: &mut Server, limit: usize) -> (Client<TestAuth>, bool) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    let mut now = 0;
    for _ in 0..1000 {
        let up = take_client(&mut c);
        for d in &up {
            s.handle_datagram(now, d).unwrap();
        }
        let down = take_server(s);
        for d in down.iter().filter(|d| d.len() <= limit) {
            c.handle_datagram(now, d).unwrap();
        }
        if c.is_established() && s.is_established() {
            return (c, true);
        }
        if up.is_empty() && down.is_empty() {
            let Some(at) = [c.next_deadline(), s.next_deadline()]
                .into_iter()
                .flatten()
                .min()
            else {
                return (c, false);
            };
            now = at;
            if c.handle_timeout(now).is_err() || s.handle_timeout(now).is_err() {
                return (c, false);
            }
        }
    }
    panic!("the exchange does not settle");
}

#[test]
fn server_backs_off_to_smaller_records_when_retransmissions_go_unanswered() {
    // The first two timer-driven retransmissions keep the size; the third, fifth, seventh and ninth halve it, down to
    // the floor.
    let (mut c, mut s, _, _) = to_flight2(server_with_floor(150));
    let mut last = Vec::new();
    for (i, size) in [1200, 1200, 600, 600, 300, 300, 150, 150, 150, 150]
        .into_iter()
        .enumerate()
    {
        last = expire(&mut s);
        assert_eq!(s.current_pmtu(), size, "retransmission {}", i + 1);
        let n = longest(&last);
        assert!(n <= size && n > size / 2, "retransmission {}: {n}", i + 1);
    }
    // The messages cut small are the same messages: the client completes the handshake from them, and its answer
    // stops the back-off.
    for d in &last {
        c.handle_datagram(100_000, d).unwrap();
    }
    pump(&mut c, &mut s, 100_000);
    assert!(c.is_established() && s.is_established());
    assert_eq!(s.current_pmtu(), 150);

    // The budget is not changed by the back-off.
    let (_, mut s, _, _) = to_flight2(server_with_floor(150));
    for _ in 0..10 {
        expire(&mut s);
    }
    let at = s.next_deadline().unwrap();
    assert!(s.handle_timeout(at).is_err() && s.is_closed());

    // The default floor, and a floor at the starting size, which turns the back-off off.
    for (mut server, floor) in [
        (server(), DEFAULT_MIN_PMTU),
        (server_with_floor(1200), 1200),
    ] {
        server = to_flight2(server).1;
        let mut sent = Vec::new();
        for _ in 0..9 {
            sent = expire(&mut server);
        }
        assert_eq!(server.current_pmtu(), floor);
        assert!(longest(&sent) <= floor && longest(&sent) > floor / 2);
    }

    // A retransmission that answers a repeat of the client's flight is not an unanswered one.
    let (_, mut s, hello, _) = to_flight2(server_with_floor(150));
    for k in 1..=8u64 {
        for d in &hello {
            // The same records again, as a new transmission: the client seals afresh, so give them new numbers.
            let mut again = d.clone();
            again[10] = again[10].wrapping_add(u8::try_from(k).unwrap());
            s.handle_datagram(k * 600, &again).unwrap();
        }
        assert!(!take_server(&mut s).is_empty(), "flight 2 is repeated");
    }
    assert_eq!(s.current_pmtu(), 1200);

    // A path that drops the server's long datagrams is crossed after the back-off, and not with the floor above it.
    let mut s = server_with_floor(150);
    let (_, done) = handshake_over_narrow_path(&mut s, 400);
    assert!(done, "the handshake completes over a 400 octet path");
    assert!(s.current_pmtu() <= 400 && s.current_pmtu() >= 150);
    let mut s = server_with_floor(600);
    let (_, done) = handshake_over_narrow_path(&mut s, 400);
    assert!(!done);
    assert_eq!(s.current_pmtu(), 600);

    let mut bad = server_config(ADDRESS);
    bad.min_pmtu = tlskit::dtls_server::MIN_PMTU - 1;
    assert!(matches!(
        Server::new(bad, random(1)),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn the_caller_can_lower_the_path_mtu_of_a_running_engine() {
    // The client: the retransmission of its ClientHello is cut to the new size, and the back-off floor (512 by
    // default) does not raise it again.
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    let first = take_client(&mut c);
    assert_eq!(first.len(), 1);
    assert!(first[0].len() > 80);
    c.set_pmtu(80).unwrap();
    assert_eq!(c.current_pmtu(), 80);
    let mut again = Vec::new();
    for _ in 0..4 {
        c.handle_timeout(c.next_deadline().unwrap()).unwrap();
        again = take_client(&mut c);
        assert!(again.len() > 1 && longest(&again) <= 80, "{again:?}");
        assert_eq!(c.current_pmtu(), 80);
    }
    let mut s = server();
    for d in &again {
        s.handle_datagram(20_000, d).unwrap();
    }
    pump(&mut c, &mut s, 20_000);
    assert!(c.is_established() && s.is_established());

    // The server: the same with flight 2.
    let (mut c, mut s, _, _) = to_flight2(server());
    s.set_pmtu(200).unwrap();
    assert_eq!(s.current_pmtu(), 200);
    let mut sent = Vec::new();
    for _ in 0..4 {
        sent = expire(&mut s);
        assert!(longest(&sent) <= 200 && sent.len() > 5);
        assert_eq!(s.current_pmtu(), 200);
    }
    for d in &sent {
        c.handle_datagram(20_000, d).unwrap();
    }
    pump(&mut c, &mut s, 20_000);
    assert!(c.is_established() && s.is_established());

    // A server told before it has heard anything cuts its first flight.
    let mut s = server();
    s.set_pmtu(300).unwrap();
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    for d in take_server(&mut s) {
        c.handle_datagram(0, &d).unwrap();
    }
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    assert!(longest(&take_server(&mut s)) <= 300);

    // Established: the next record sealed obeys the new size, what is already queued is left as it is, and a later
    // larger size is taken too.
    let (mut c, mut s) = established_pair();
    let data = [7u8; 500];
    c.send_application_data(&data).unwrap();
    s.send_application_data(&data).unwrap();
    c.set_pmtu(100).unwrap();
    s.set_pmtu(100).unwrap();
    assert!(c.poll_transmit().unwrap().len() > 500);
    assert!(s.poll_transmit().unwrap().len() > 500);
    assert!(matches!(
        c.send_application_data(&data),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        s.send_application_data(&data),
        Err(Error::TooLong(_))
    ));
    c.send_application_data(&data[..40]).unwrap();
    s.send_application_data(&data[..40]).unwrap();
    assert!(c.poll_transmit().unwrap().len() <= 100);
    assert!(s.poll_transmit().unwrap().len() <= 100);
    c.set_pmtu(1200).unwrap();
    s.set_pmtu(1200).unwrap();
    c.send_application_data(&data).unwrap();
    s.send_application_data(&data).unwrap();

    // A size too small to be used is refused and changes nothing.
    assert!(matches!(
        c.set_pmtu(tlskit::dtls::MIN_PMTU - 1),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        s.set_pmtu(tlskit::dtls_server::MIN_PMTU - 1),
        Err(Error::Invalid(_))
    ));
    assert_eq!((c.current_pmtu(), s.current_pmtu()), (1200, 1200));
    c.set_pmtu(tlskit::dtls::MIN_PMTU).unwrap();
    s.set_pmtu(tlskit::dtls_server::MIN_PMTU).unwrap();
}

// ---- stubs of the rows that stay open (ROADMAP.md, M-DTLS) -------------------------------------------------------

#[test]
#[ignore = "not implemented: a caller-side association table that applies RFC 6347 section 4.2.8 (a new epoch-0 ClientHello on a known address and port starts a second server engine, and the old association is abandoned only after the newcomer's Finished verifies)"]
fn a_listener_swaps_an_association_only_after_the_newcomer_proves_reachability() {}

#[test]
#[ignore = "not implemented: Connection ID for DTLS 1.2 (RFC 9146): the connection_id extension, the tls12_cid record format with its MAC and additional data, lookup by CID"]
fn connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records() {}
