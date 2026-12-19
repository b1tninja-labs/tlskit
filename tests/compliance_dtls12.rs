//! Tests added by the RFC 6347 conformance matrix (`docs/compliance/rfc6347.tsv`) for obligations that had no named
//! test of their own, and the ignored stubs of the matrix rows that stay open (`ROADMAP.md`, M5). Sources and the
//! decisions are in `docs/compliance/README.md` and `docs/notes/compliance-dtls.md`.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod dtls_support;
mod tls12_support;

use dtls_support::{big_chain, client_with, dtls_config};
use tls12_support::{P256, TestAuth, TestSigner, random};
use tlskit::dtls::{Client, Event};
use tlskit::dtls_server::{Config as ServerCfg, Server};
use tlskit::error::Error;
use tlskit::record::{ContentType, DtlsReceiver, DtlsSender};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, ServerConfig};

const ADDRESS: &[u8] = b"198.51.100.7:50123";
const SUITE: u16 = 0xc02b;

fn server() -> Server {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(
        big_chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    tls.cipher_suites = vec![CipherSuite(SUITE)];
    tls.groups = vec![NamedGroup(P256)];
    let mut cfg = ServerCfg::new(tls, ADDRESS.to_vec(), [0x5a; 32]);
    cfg.pmtu = 1200;
    Server::new(cfg, random(0x5e57)).unwrap()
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

// ---- RFC 6347 sections 4.1 and 4.1.2.7: unprotected records after the handshake --------------------------------

/// One epoch-0 record, numbered far from anything the engines have used.
fn plaintext(content_type: ContentType, body: &[u8], number: u64) -> Vec<u8> {
    let mut d = Vec::new();
    let mut tx = DtlsSender::new();
    tx.fast_forward_sequence(0, 1000 + number).unwrap();
    tx.write(0, content_type, body, &mut d).unwrap();
    d
}

/// The records of the datagrams `c` has queued, each as a datagram of its own (13 octets of header, the length in the
/// last two).
fn client_records(c: &mut Client<TestAuth>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(d) = c.poll_transmit() {
        out.extend(records(&d));
    }
    out
}

fn server_records(s: &mut Server) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(d) = s.poll_transmit() {
        out.extend(records(&d));
    }
    out
}

fn records(datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut at = 0;
    let mut out = Vec::new();
    while at < datagram.len() {
        let len = usize::from(u16::from_be_bytes([datagram[at + 11], datagram[at + 12]]));
        out.push(datagram[at..at + 13 + len].to_vec());
        at += 13 + len;
    }
    out
}

/// A handshake up to the client's last flight, record by record.
fn to_flight5(seed: u64) -> (Client<TestAuth>, Server, Vec<Vec<u8>>) {
    let mut s = server();
    let mut c = client_with(dtls_config(SUITE, P256, 1200), seed);
    for _ in 0..2 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(0, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    let flight5 = client_records(&mut c);
    (c, s, flight5)
}

#[test]
fn unprotected_records_cannot_end_or_change_an_established_association() {
    let alerts: [&[u8]; 4] = [&[2, 40], &[1, 0], &[1, 40], &[3, 0]];
    // Both ends, during the server's hold after its last flight and long after it.
    for at in [1_000u64, 10_000_000] {
        let (mut c, mut s) = established_pair();
        let mut records: Vec<Vec<u8>> = alerts
            .iter()
            .zip(0..)
            .map(|(a, n)| plaintext(ContentType::Alert, a, n))
            .collect();
        records.push(plaintext(ContentType::ChangeCipherSpec, &[1], 4));
        for (i, d) in records.iter().enumerate() {
            assert_eq!(s.handle_datagram(at, d), Ok(()), "server, record {i}");
            assert_eq!(c.handle_datagram(at, d), Ok(()), "client, record {i}");
            assert!(s.is_established() && c.is_established(), "record {i}");
            assert!(s.poll_event().is_none() && c.poll_event().is_none());
            assert!(s.poll_transmit().is_none(), "server answered record {i}");
            assert!(c.poll_transmit().is_none(), "client answered record {i}");
        }
        c.send_application_data(b"up").unwrap();
        s.send_application_data(b"down").unwrap();
        pump(&mut c, &mut s, at + 100_000);
        assert_eq!(s.poll_event(), Some(Event::ApplicationData(b"up".to_vec())));
        assert_eq!(
            c.poll_event(),
            Some(Event::ApplicationData(b"down".to_vec()))
        );
    }

    // In one datagram behind the Finished, which is opened before the Finished is checked: both ends. Flight 5 is
    // ClientKeyExchange, ChangeCipherSpec, Finished; flight 6 is ChangeCipherSpec, Finished.
    let forged = plaintext(ContentType::Alert, &[2, 40], 0);
    let (mut c, mut s, flight5) = to_flight5(7);
    assert_eq!(flight5.len(), 3);
    s.handle_datagram(0, &flight5[0]).unwrap();
    s.handle_datagram(0, &flight5[1]).unwrap();
    let both = [flight5[2].clone(), forged.clone()].concat();
    assert_eq!(s.handle_datagram(0, &both), Ok(()));
    assert!(s.is_established(), "{s:?}");
    let flight6 = server_records(&mut s);
    assert_eq!(flight6.len(), 2);
    c.handle_datagram(0, &flight6[0]).unwrap();
    let both = [flight6[1].clone(), forged.clone()].concat();
    assert_eq!(c.handle_datagram(0, &both), Ok(()));
    assert!(c.is_established(), "{c:?}");
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert!(s.poll_event().is_none() && c.poll_event().is_none());

    // Before the Finished a plaintext fatal alert still ends the handshake, on both ends.
    let (mut c, mut s, flight5) = to_flight5(8);
    s.handle_datagram(0, &flight5[0]).unwrap();
    for end in [s.handle_datagram(1, &forged), c.handle_datagram(1, &forged)] {
        assert_eq!(
            end,
            Err(Error::Alert(tlskit::error::Alert::HandshakeFailure))
        );
    }
    assert!(s.is_closed() && c.is_closed());
}

// ---- stubs of the rows that stay open (ROADMAP.md, M5) -----------------------------------------------------------

#[test]
#[ignore = "not implemented: the DTLS 1.2 server does not back off to a smaller record size after repeated unanswered retransmissions (RFC 6347 section 4.1.1.1, a SHOULD); only the client does"]
fn server_backs_off_to_smaller_records_when_retransmissions_go_unanswered() {}

#[test]
#[ignore = "not implemented: a caller cannot lower the path MTU of a running DTLS engine when its transport reports one (RFC 6347 section 4.1.1.1, `Client::set_pmtu` and `Server::set_pmtu`)"]
fn the_caller_can_lower_the_path_mtu_of_a_running_engine() {}

#[test]
#[ignore = "not implemented: a caller-side association table that applies RFC 6347 section 4.2.8 (a new epoch-0 ClientHello on a known address and port starts a second server engine, and the old association is abandoned only after the newcomer's Finished verifies)"]
fn a_listener_swaps_an_association_only_after_the_newcomer_proves_reachability() {}

#[test]
#[ignore = "not implemented: Connection ID for DTLS 1.2 (RFC 9146): the connection_id extension, the tls12_cid record format with its MAC and additional data, lookup by CID"]
fn connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records() {}
