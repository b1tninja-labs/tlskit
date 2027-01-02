//! The handshake size limit a server's caller may lower (`ServerConfig::max_handshake_size` of `tls13_server` and
//! `tls12_server`, and `tls::Server` over both): what an unauthenticated client can make the server buffer, before the
//! first `ClientHello` is complete (cut into one-octet records or not), after a HelloRetryRequest and after the TLS 1.2
//! flight, and that the default is what it was. The crate's own clients and servers over the record layer in memory.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod facade_support;
mod tls12_support;

use common::tls13_peer::{fake_chain, signing_key};
use facade_support::{FAuth, named, rng};
use tlskit::record::{ContentType, DEFAULT_HANDSHAKE_LIMIT, Tls13Sender, Tls13Suite};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{Client, ConfigBuilder, Event, ProtocolVersion, Server, ServerTls13};
use tlskit::tls12_server::{self, Credential};
use tlskit::tls13::{self, NamedGroup, ServerInputs};
use tlskit::tls13_server;
use tlskit::{Alert, Error};

const CLIENT_HELLO: u8 = 1;
const CERTIFICATE: u8 = 11;
const CLIENT_KEY_EXCHANGE: u8 = 16;

/// The largest first `ClientHello` `tls::Server` reads, whatever the engines accept.
const FRONT_END_FIRST_HELLO: usize = 1 << 17;

/// What the tests lower the limit to: room for every hello and flight of the crate's clients.
const LIMIT: usize = 4096;

const V13: ProtocolVersion = ProtocolVersion::Tls13;
const V12: ProtocolVersion = ProtocolVersion::Tls12;

fn config13(limit: Option<usize>) -> tls13_server::ServerConfig {
    let c = tls13_server::ServerConfig::default().with_certificate_chain(fake_chain());
    match limit {
        Some(n) => c.with_max_handshake_size(n),
        None => c,
    }
}

fn config12(limit: Option<usize>) -> tls12_server::ServerConfig {
    let c = tls12_server::ServerConfig::new(vec![Credential::ecdhe(
        fake_chain(),
        Box::new(EcdsaSigner::p256(signing_key())),
    )]);
    match limit {
        Some(n) => c.with_max_handshake_size(n),
        None => c,
    }
}

fn server13(limit: Option<usize>) -> tls13_server::Server<EcdsaSigner> {
    let inputs = ServerInputs::new([0x5a; 32])
        .with_x25519_secret(Some([0x21; 32]))
        .with_p256_secret(Some([0x22; 32]))
        .with_p384_secret(Some([0x23; 48]));
    tls13_server::Server::new(config13(limit), inputs, EcdsaSigner::p256(signing_key())).unwrap()
}

fn server12(limit: Option<usize>) -> tls12_server::Server {
    tls12_server::Server::new(config12(limit), rng(12)).unwrap()
}

/// The front end with a TLS 1.3 side and a TLS 1.2 side, each present when given and lowered when `Some`.
fn front(limit13: Option<Option<usize>>, limit12: Option<Option<usize>>) -> Server<EcdsaSigner> {
    let t13 = limit13.map(|l| ServerTls13::new(config13(l), EcdsaSigner::p256(signing_key())));
    Server::new(t13, limit12.map(config12), rng(13)).unwrap()
}

fn both(limit: Option<usize>) -> Server<EcdsaSigner> {
    front(Some(limit), Some(limit))
}

fn client(version: ProtocolVersion) -> Client<FAuth> {
    let cfg: ConfigBuilder = named("example.test")
        .with_floor(version)
        .with_ceiling(version)
        .with_cipher_suites(match version {
            V13 => vec![0x1301],
            _ => vec![0xc02b],
        });
    facade_support::client(cfg.build().unwrap(), 1)
}

/// The header of a handshake message of `total` octets, the header included.
fn header(msg_type: u8, total: usize) -> [u8; 4] {
    let n = u32::try_from(total - 4).unwrap().to_be_bytes();
    [msg_type, n[1], n[2], n[3]]
}

fn record(fragment: &[u8]) -> Vec<u8> {
    let mut r = vec![22, 3, 3];
    r.extend_from_slice(&u16::try_from(fragment.len()).unwrap().to_be_bytes());
    r.extend_from_slice(fragment);
    r
}

/// Feeds an unfinished handshake message of the announced length in one-octet records, one record a call, until the
/// server refuses or `stop` octets of the message have been sent. The octets of records the server took.
fn trickle(
    mut input: impl FnMut(&[u8]) -> Result<(), Error>,
    msg_type: u8,
    total: usize,
    stop: usize,
) -> (usize, Result<(), Error>) {
    let head = header(msg_type, total);
    let mut accepted = 0;
    for i in 0..stop {
        let r = record(&[head.get(i).copied().unwrap_or(0)]);
        if let Err(e) = input(&r) {
            return (accepted, Err(e));
        }
        accepted += r.len();
    }
    (accepted, Ok(()))
}

/// Both ends until neither has anything to say.
fn pump(c: &mut Client<FAuth>, s: &mut Server<EcdsaSigner>, octets_a_call: usize) {
    loop {
        let to_server = c.take_output();
        let to_client = s.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
        for part in to_server.chunks(octets_a_call) {
            s.handle_input(part).unwrap();
        }
        c.handle_input(&to_client).unwrap();
    }
}

/// The handshake records of `wire` cut into records of one octet each; other records stay as they are.
fn in_one_octet_records(mut wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let n = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        if wire[0] == 22 {
            for b in &wire[5..n] {
                out.extend_from_slice(&[22, wire[1], wire[2], 0, 1, *b]);
            }
        } else {
            out.extend_from_slice(&wire[..n]);
        }
        wire = &wire[n..];
    }
    out
}

fn established(c: &mut Client<FAuth>, s: &Server<EcdsaSigner>) {
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert!(s.is_established());
}

#[test]
fn the_default_limit_is_the_record_layers() {
    assert_eq!(
        tls13_server::ServerConfig::default().max_handshake_size,
        DEFAULT_HANDSHAKE_LIMIT
    );
    assert_eq!(config12(None).max_handshake_size, DEFAULT_HANDSHAKE_LIMIT);
}

#[test]
fn the_engines_keep_the_default_and_a_caller_cannot_raise_it() {
    for limit in [None, Some(DEFAULT_HANDSHAKE_LIMIT + 1), Some(usize::MAX)] {
        let fits = record(&header(CLIENT_HELLO, DEFAULT_HANDSHAKE_LIMIT));
        let over = record(&header(CLIENT_HELLO, DEFAULT_HANDSHAKE_LIMIT + 1));
        assert_eq!(server13(limit).handle_input(&fits), Ok(()));
        assert_eq!(server12(limit).handle_input(&fits), Ok(()));
        assert_eq!(
            server13(limit).handle_input(&over),
            Err(Error::Alert(Alert::DecodeError))
        );
        assert!(matches!(
            server12(limit).handle_input(&over),
            Err(Error::TooLong(_))
        ));
    }
}

#[test]
fn a_lowered_limit_refuses_a_longer_hello_at_its_header() {
    let fits = record(&header(CLIENT_HELLO, LIMIT));
    let over = record(&header(CLIENT_HELLO, LIMIT + 1));
    assert_eq!(server13(Some(LIMIT)).handle_input(&fits), Ok(()));
    assert_eq!(server12(Some(LIMIT)).handle_input(&fits), Ok(()));
    assert_eq!(
        server13(Some(LIMIT)).handle_input(&over),
        Err(Error::Alert(Alert::DecodeError))
    );
    let mut s = server12(Some(LIMIT));
    assert!(matches!(s.handle_input(&over), Err(Error::TooLong(_))));
    // record_overflow, unprotected: what the TLS 1.2 server already sends for its default limit.
    assert_eq!(s.take_output(), [21, 3, 3, 0, 2, 2, 22]);
}

#[test]
fn the_front_end_keeps_its_first_hello_limit_by_default() {
    for limit in [None, Some(usize::MAX)] {
        let fits = record(&header(CLIENT_HELLO, FRONT_END_FIRST_HELLO));
        let over = record(&header(CLIENT_HELLO, FRONT_END_FIRST_HELLO + 1));
        assert_eq!(both(limit).handle_input(&fits), Ok(()));
        assert_eq!(
            both(limit).handle_input(&over),
            Err(Error::Alert(Alert::IllegalParameter))
        );
    }
}

#[test]
fn a_lowered_limit_bounds_a_hello_trickled_in_one_octet_records() {
    // Announced over the limit: refused as soon as the length is known, after three records were taken.
    let mut s = both(Some(LIMIT));
    let (taken, end) = trickle(|b| s.handle_input(b), CLIENT_HELLO, LIMIT + 1, LIMIT);
    assert_eq!(end, Err(Error::Alert(Alert::IllegalParameter)));
    assert_eq!(taken, 3 * 6);
    assert_eq!(s.take_output(), [21, 3, 3, 0, 2, 2, 47]);
    // Announced at the limit: at most six octets of records are held for each octet of the message.
    let mut s = both(Some(LIMIT));
    let (taken, end) = trickle(|b| s.handle_input(b), CLIENT_HELLO, LIMIT, LIMIT - 1);
    assert_eq!(end, Ok(()));
    assert_eq!(taken, 6 * (LIMIT - 1));
}

#[test]
fn the_front_end_waits_for_the_version_under_the_larger_limit_and_then_the_engine_decides() {
    // Only one side lowered: before the version is known the other side's default is in force.
    let over = record(&header(CLIENT_HELLO, LIMIT + 1));
    for mut s in [
        front(Some(Some(LIMIT)), Some(None)),
        front(Some(None), Some(Some(LIMIT))),
    ] {
        assert_eq!(s.handle_input(&over), Ok(()));
    }
    // One version only: its limit is the front end's.
    for mut s in [
        front(Some(Some(LIMIT)), None),
        front(None, Some(Some(LIMIT))),
    ] {
        assert_eq!(
            s.handle_input(&over),
            Err(Error::Alert(Alert::IllegalParameter))
        );
    }
    // A real hello that the chosen engine's limit does not admit is refused by that engine.
    let small = Some(64);
    let mut s = front(Some(small), Some(None));
    let hello = client(V13).take_output();
    assert_eq!(
        s.handle_input(&hello),
        Err(Error::Alert(Alert::DecodeError))
    );
    let mut s = front(Some(None), Some(small));
    let hello = client(V12).take_output();
    assert!(matches!(s.handle_input(&hello), Err(Error::TooLong(_))));
}

#[test]
fn handshakes_complete_under_a_lowered_limit() {
    for version in [V13, V12] {
        // One call per flight, and every handshake record of the client's first flight cut into one-octet records.
        let mut c = client(version);
        let mut s = both(Some(LIMIT));
        pump(&mut c, &mut s, usize::MAX);
        established(&mut c, &s);

        let mut c = client(version);
        let mut s = both(Some(LIMIT));
        let hello = in_one_octet_records(&c.take_output());
        for part in hello.chunks(7) {
            s.handle_input(part).unwrap();
        }
        pump(&mut c, &mut s, 7);
        established(&mut c, &s);
    }
}

#[test]
fn an_absurdly_low_limit_fails_every_handshake() {
    for limit in [0, 1, 4, 64] {
        for version in [V13, V12] {
            let mut s = both(Some(limit));
            let hello = client(version).take_output();
            assert_eq!(
                s.handle_input(&hello),
                Err(Error::Alert(Alert::IllegalParameter)),
                "limit {limit}"
            );
            assert!(s.is_closed());
        }
        let hello = client(V13).take_output();
        assert!(server13(Some(limit)).handle_input(&hello).is_err());
        let hello = client(V12).take_output();
        assert!(server12(Some(limit)).handle_input(&hello).is_err());
    }
}

#[test]
fn the_limit_holds_for_the_hello_after_a_hello_retry_request() {
    let p256_only = || config13(Some(LIMIT)).with_groups(vec![NamedGroup::SECP256R1]);
    let server = || {
        Server::new(
            Some(ServerTls13::new(
                p256_only(),
                EcdsaSigner::p256(signing_key()),
            )),
            None,
            rng(14),
        )
        .unwrap()
    };
    // A real handshake with a retry completes.
    let mut c = client(V13);
    let mut s = server();
    pump(&mut c, &mut s, usize::MAX);
    established(&mut c, &s);
    assert!(c.hello_retry_request_extensions().is_some());

    // After the retry an unfinished second hello is bounded as the first was.
    let after_retry = || {
        let mut s = server();
        s.handle_input(&client(V13).take_output()).unwrap();
        assert!(!s.take_output().is_empty(), "a HelloRetryRequest");
        s
    };
    let mut s = after_retry();
    assert_eq!(
        s.handle_input(&record(&header(CLIENT_HELLO, LIMIT + 1))),
        Err(Error::Alert(Alert::DecodeError))
    );
    let mut s = after_retry();
    let (_, end) = trickle(|b| s.handle_input(b), CLIENT_HELLO, LIMIT, LIMIT - 1);
    assert_eq!(end, Ok(()));
    let mut s = after_retry();
    let (taken, end) = trickle(|b| s.handle_input(b), CLIENT_HELLO, LIMIT + 1, LIMIT);
    assert_eq!(end, Err(Error::Alert(Alert::DecodeError)));
    assert_eq!(taken, 3 * 6);
}

#[test]
fn the_limit_holds_after_the_tls12_flight() {
    let after_flight = |limit| {
        let mut s = both(limit);
        s.handle_input(&client(V12).take_output()).unwrap();
        assert!(!s.take_output().is_empty(), "the server flight");
        s
    };
    for (limit, max) in [(Some(LIMIT), LIMIT), (None, DEFAULT_HANDSHAKE_LIMIT)] {
        let mut s = after_flight(limit);
        let fits = record(&header(CLIENT_KEY_EXCHANGE, max));
        assert_eq!(s.handle_input(&fits), Ok(()));
        let mut s = after_flight(limit);
        let over = record(&header(CLIENT_KEY_EXCHANGE, max + 1));
        assert!(matches!(s.handle_input(&over), Err(Error::TooLong(_))));
    }
    // Trickled: refused once the length is known; under the limit, no more than it is ever held.
    let mut s = after_flight(Some(LIMIT));
    let (taken, end) = trickle(|b| s.handle_input(b), CLIENT_KEY_EXCHANGE, LIMIT + 1, LIMIT);
    assert!(matches!(end, Err(Error::TooLong(_))));
    assert_eq!(taken, 3 * 6);
    let mut s = after_flight(Some(LIMIT));
    let (_, end) = trickle(|b| s.handle_input(b), CLIENT_KEY_EXCHANGE, LIMIT, LIMIT - 1);
    assert_eq!(end, Ok(()));
}

#[test]
fn the_limit_holds_for_the_encrypted_tls13_flight_of_an_unauthenticated_client() {
    // The client has done the key exchange and proved nothing: what it encrypts under the handshake key is bounded too.
    let after_flight = || {
        let mut c = client(V13);
        let mut s = server13(Some(LIMIT));
        s.handle_input(&c.take_output()).unwrap();
        c.handle_input(&s.take_output()).unwrap();
        let suite = Tls13Suite::from_code(c.cipher_suite().unwrap()).unwrap();
        let secrets: &tls13::Secrets = c.tls13_secrets().unwrap();
        let mut tx = Tls13Sender::new();
        tx.install(suite, secrets.client_handshake_traffic_secret().unwrap())
            .unwrap();
        (s, tx)
    };
    let send = |total| {
        let (mut s, mut tx) = after_flight();
        let mut wire = Vec::new();
        tx.write(
            ContentType::Handshake,
            &header(CERTIFICATE, total),
            &mut wire,
        )
        .unwrap();
        s.handle_input(&wire)
    };
    assert_eq!(send(LIMIT), Ok(()));
    assert_eq!(send(LIMIT + 1), Err(Error::Alert(Alert::DecodeError)));
}

#[test]
fn the_cnsa2_preset_takes_the_limit_too() {
    // The preset builds its own configuration, so the setting is on `ServerTls13`.
    let preset = ServerTls13::new(config13(None), EcdsaSigner::p256(signing_key()))
        .with_max_handshake_size(LIMIT);
    let mut s = Server::new(Some(preset), None, rng(15)).unwrap();
    assert_eq!(
        s.handle_input(&record(&header(CLIENT_HELLO, LIMIT + 1))),
        Err(Error::Alert(Alert::IllegalParameter))
    );
}
