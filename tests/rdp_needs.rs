//! Stubs for the `M9 Consumer needs (rdpkit)` rows of `ROADMAP.md`. Fill each in when its row is built; never delete one.
#![allow(clippy::pedantic, clippy::type_complexity, clippy::too_many_lines)]

mod common;
mod facade_support;
mod tls12_support;

use tls12_support::{P256, SUITES, TestAuth, X25519, random};

use facade_support::{
    FAuth, Peer12, Peer13, client, complete12, complete12_edit, complete13, exchange12, exchange13,
    feed, hello_of, named, plain_records, rng_failing_at, server12,
};
use tlskit::tls::{Config, ConfigBuilder, Event, ExtendedMainSecret, ProtocolVersion};
use tlskit::{Alert, Error};

#[test]
#[ignore = "not implemented: peer certificate chain after handshake"]
fn peer_certificate_chain_after_handshake() {}

#[test]
#[ignore = "not implemented: authentication can be deferred"]
fn authentication_can_be_deferred() {}

#[test]
#[ignore = "not implemented: resumption disabled per connection"]
fn resumption_disabled_per_connection() {}

#[test]
#[ignore = "not implemented: caller can send fatal alert"]
fn caller_can_send_fatal_alert() {}

#[test]
#[ignore = "not implemented: eof without close notify is reported"]
fn eof_without_close_notify_is_reported() {}

#[test]
#[ignore = "not implemented: hello request is refused not ignored"]
fn hello_request_is_refused_not_ignored() {}

#[test]
#[ignore = "not implemented: dtls handshake fits 1132 octet datagrams"]
fn dtls_handshake_fits_1132_octet_datagrams() {}

#[test]
#[ignore = "not implemented: dtls retransmit timeouts are settings"]
fn dtls_retransmit_timeouts_are_settings() {}

#[test]
#[ignore = "not implemented: dtls output is one datagram per item"]
fn dtls_output_is_one_datagram_per_item() {}

// ---- records and flights: the TLS 1.2 and TLS 1.3 clients against scripted servers (rows N3, N4, N14) -----------

/// Raw header walk, written here so the record count does not depend on the receiver under test: (type, body length).
fn raw_records(mut b: &[u8]) -> Vec<(u8, usize)> {
    let mut v = Vec::new();
    while !b.is_empty() {
        assert!(b.len() >= 5, "header cut");
        let n = usize::from(u16::from_be_bytes([b[3], b[4]]));
        assert!(b.len() >= 5 + n, "body cut");
        v.push((b[0], n));
        b = &b[5 + n..];
    }
    v
}

mod t12 {
    use crate::tls12_support::*;
    use tlskit::record::{
        ContentType, Received, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
    };
    use tlskit::tls12::{Client, Config, Event};
    use tlskit::tls12_msg::CipherSuite;

    pub fn keys(suite: u16, k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
        let p = match suite {
            0xc02b | 0xc02f => Tls12Protection::AesGcm128,
            0xc02c | 0xc030 => Tls12Protection::AesGcm256,
            _ => Tls12Protection::ChaCha20Poly1305,
        };
        Tls12WriteKeys::new(p, &[], &k.0, &k.1).unwrap()
    }

    pub fn cfg(suite: u16) -> Config {
        Config {
            server_name: Some("example.test".into()),
            cipher_suites: vec![CipherSuite(suite)],
            ..Config::default()
        }
    }

    pub fn read_all(rx: &mut Tls12Receiver, mut b: &[u8]) -> Vec<Received> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (r, n) = rx.read(b).unwrap();
            b = &b[n..];
            out.push(r);
        }
        out
    }

    /// Everything a replay needs: the server's flight, the client's last flight, the server's tail (ChangeCipherSpec,
    /// Finished and the application records), and the server's record halves after the handshake.
    pub struct Script {
        pub suite: u16,
        pub wire1: Vec<u8>,
        pub flight: Vec<u8>,
        pub tail: Vec<u8>,
        pub server: Server,
        pub tx: Tls12Sender,
        pub rx: Tls12Receiver,
    }

    pub const SEED: u64 = 7;

    pub fn script(suite: u16, group: u16, app: &[&[u8]]) -> Script {
        let mut client = Client::new(cfg(suite), random(SEED), TestAuth::default()).unwrap();
        let hello = client.take_flight().expect("the ClientHello is a flight");
        assert!(client.take_flight().is_none());
        let mut rx = Tls12Receiver::new();
        let recs = read_all(&mut rx, &hello);
        assert_eq!(recs.len(), 1);
        let mut server = Server::new(suite, group);
        let mut tx = Tls12Sender::new();
        let mut wire1 = Vec::new();
        for m in server.hello_flight(&recs[0].data) {
            tx.write(ContentType::Handshake, &m, &mut wire1).unwrap();
        }
        client.handle_input(&wire1).unwrap();
        let flight = client.take_flight().expect("the last client flight");
        assert!(client.take_flight().is_none(), "one flight, not two");
        // Read it with the server's keys.
        let mut b = &flight[..];
        let (r, n) = rx.read(b).unwrap();
        b = &b[n..];
        assert_eq!(r.content_type, ContentType::Handshake);
        server.client_keys(&[r.data]).unwrap();
        let (r, n) = rx.read(b).unwrap();
        b = &b[n..];
        assert_eq!(
            (r.content_type, r.data.as_slice()),
            (ContentType::ChangeCipherSpec, &[1u8][..])
        );
        rx.install(&keys(suite, &server.client_write)).unwrap();
        let (r, n) = rx.read(b).unwrap();
        assert_eq!(n, b.len());
        let sf = server.client_finished(&r.data).unwrap();
        let mut tail = Vec::new();
        tx.write(ContentType::ChangeCipherSpec, &[1], &mut tail)
            .unwrap();
        tx.install(&keys(suite, &server.server_write)).unwrap();
        tx.write(ContentType::Handshake, &sf, &mut tail).unwrap();
        for a in app {
            tx.write(ContentType::ApplicationData, a, &mut tail)
                .unwrap();
        }
        Script {
            suite,
            wire1,
            flight,
            tail,
            server,
            tx,
            rx,
        }
    }

    /// What a replay observed.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Outcome {
        pub events: Vec<Event>,
        pub output: Vec<u8>,
        pub established: bool,
    }

    pub fn replay(s: &Script, cuts1: usize, cuts2: usize) -> Outcome {
        let mut c = Client::new(cfg(s.suite), random(SEED), TestAuth::default()).unwrap();
        let mut output = c.take_output();
        for p in s.wire1.chunks(cuts1) {
            c.handle_input(p).unwrap();
        }
        for p in s.tail.chunks(cuts2) {
            c.handle_input(p).unwrap();
        }
        output.extend(c.take_output());
        let mut events = Vec::new();
        while let Some(e) = c.poll_event() {
            events.push(e);
        }
        Outcome {
            events,
            output,
            established: c.is_established(),
        }
    }

    /// An established client and the server's halves.
    pub fn connected(suite: u16, group: u16) -> (Client<TestAuth>, Tls12Sender, Tls12Receiver) {
        let s = script(suite, group, &[]);
        let mut c = Client::new(cfg(suite), random(SEED), TestAuth::default()).unwrap();
        c.take_output();
        c.handle_input(&s.wire1).unwrap();
        c.take_output();
        c.handle_input(&s.tail).unwrap();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        (c, s.tx, s.rx)
    }
}

mod t13 {
    use crate::common::sha256;
    use crate::common::tls13_peer::{Server, fake_chain};
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
    use tlskit::tls13::{Client, ClientInputs, Config, Event, NamedGroup};
    use tlskit::{Alert, p256};

    pub struct Auth(p256::PublicKey);

    impl Authenticator for Auth {
        fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
            let d = sha256(a.signed_content);
            match tlskit::ecdsa::p256::verify_der(&self.0, &d, a.signature) {
                Ok(()) => Verdict::Accept,
                Err(_) => Verdict::Reject(Alert::DecryptError),
            }
        }
    }

    pub fn auth() -> Auth {
        Auth(crate::common::tls13_peer::signing_key().public_key())
    }

    pub fn inputs() -> ClientInputs {
        ClientInputs {
            random: [0x11; 32],
            legacy_session_id: vec![0x55; 32],
            x25519_secret: Some([0x22; 32]),
            p256_secret: None,
            p384_secret: None,
        }
    }

    pub fn cfg() -> Config {
        Config {
            server_name: Some("example.test".into()),
            key_share_groups: vec![NamedGroup(0x001d)],
            compatibility_mode: true,
            ..Config::default()
        }
    }

    pub fn read_all(rx: &mut Tls13Receiver, mut b: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (r, n) = rx.read(b).unwrap();
            b = &b[n..];
            if let Some(r) = r {
                out.push((r.content_type, r.data));
            }
        }
        out
    }

    pub struct Script {
        pub wire: Vec<u8>,
        pub flight: Vec<u8>,
        pub expected_flight: Vec<u8>,
        pub rx: Tls13Receiver,
    }

    /// The server's whole answer (ServerHello, flight, then `app` records under the application keys), the client's
    /// Finished flight as the client produced it, and the same flight built by the test's own record halves.
    pub fn script(suite: u16, app: &[&[u8]]) -> Script {
        let mut c = Client::new(cfg(), inputs(), auth()).unwrap();
        let hello = c.take_flight().expect("the ClientHello is a flight");
        assert!(c.take_flight().is_none());
        let recs = read_all(&mut Tls13Receiver::new(), &hello);
        let mut s = Server::new(suite, 0x001d);
        let ch = s.take_client_hello(&recs[0].1);
        let st = Tls13Suite::from_code(suite).unwrap();
        let sh = s.server_hello(&ch);
        let mut tx = Tls13Sender::new();
        let mut wire = Vec::new();
        tx.write(ContentType::Handshake, &sh, &mut wire).unwrap();
        tx.install(st, &s.s_hs).unwrap();
        let flight = s.flight(&fake_chain()).concat();
        tx.write(ContentType::Handshake, &flight, &mut wire)
            .unwrap();
        tx.install(st, &s.s_ap).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(st, &s.c_hs).unwrap();
        for a in app {
            tx.write(ContentType::ApplicationData, a, &mut wire)
                .unwrap();
        }
        c.handle_input(&wire).unwrap();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        let flight = c.take_flight().expect("the client's Finished flight");
        assert!(c.take_flight().is_none(), "one flight, not two");
        // The same flight from the test's own halves: the compatibility ChangeCipherSpec, then Finished.
        let mut expected = Vec::new();
        Tls13Sender::new().write_compat_change_cipher_spec(&mut expected);
        let mut ctx = Tls13Sender::new();
        ctx.install(st, &s.c_hs).unwrap();
        ctx.write(
            ContentType::Handshake,
            &s.expected_client_finished(),
            &mut expected,
        )
        .unwrap();
        rx.install(st, &s.c_hs).unwrap();
        let mut srx = Tls13Receiver::new();
        srx.install(st, &s.c_ap).unwrap();
        Script {
            wire,
            flight,
            expected_flight: expected,
            rx: srx,
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct Outcome {
        pub events: Vec<Event>,
        pub output: Vec<u8>,
        pub connected: bool,
    }

    pub fn replay(s: &Script, cuts: &[usize]) -> Outcome {
        let mut c = Client::new(cfg(), inputs(), auth()).unwrap();
        let mut output = c.take_output();
        let mut at = 0;
        for &k in cuts.iter().chain(Some(&s.wire.len())) {
            c.handle_input(&s.wire[at..k]).unwrap();
            at = k;
        }
        output.extend(c.take_output());
        let mut events = Vec::new();
        while let Some(e) = c.poll_event() {
            events.push(e);
        }
        Outcome {
            events,
            output,
            connected: c.is_connected(),
        }
    }

    pub fn connected(suite: u16) -> (Client<Auth>, Script) {
        let s = script(suite, &[]);
        let mut c = Client::new(cfg(), inputs(), auth()).unwrap();
        c.take_output();
        c.handle_input(&s.wire).unwrap();
        c.take_output();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        (c, s)
    }
}

/// N3: header of the tests below. Writes of 0, 1, limit-1, limit, limit+1, two limits and two limits plus one
/// produce 0, 1, 1, 1, 2, 2 and 3 records; every body has the exact expected length (no padding, no 1/n-1 split).
const L: usize = tlskit::record::MAX_PLAINTEXT_LEN;
const SIZES: [(usize, usize); 8] = [
    (0, 0),
    (1, 1),
    (L - 1, 1),
    (L, 1),
    (L + 1, 2),
    (2 * L, 2),
    (2 * L + 1, 3),
    (3, 1),
];

#[test]
fn one_write_is_one_record() {
    use tlskit::record::ContentType;
    // TLS 1.2: GCM body = 8 explicit nonce + plaintext + 16 tag; ChaCha body = plaintext + 16.
    for (suite, overhead) in [(0xc02bu16, 24usize), (0xc030, 24), (0xcca9, 16)] {
        let (mut c, mut tx, mut rx) =
            t12::connected(suite, if suite == 0xc030 { P256 } else { X25519 });
        for (n, records) in SIZES {
            let data = common::pattern(n);
            c.send_application_data(&data).unwrap();
            let out = c.take_flight();
            if n == 0 {
                assert!(out.is_none(), "an empty write queues nothing");
                continue;
            }
            let out = out.unwrap();
            assert!(c.take_flight().is_none(), "one write is one flight");
            let walk = raw_records(&out);
            assert_eq!(walk.len(), records, "TLS 1.2 suite {suite:04x}, {n} octets");
            assert!(walk.iter().all(|(t, _)| *t == 0x17));
            let mut expect: Vec<usize> = Vec::new();
            let mut left = n;
            while left > 0 {
                expect.push(left.min(L) + overhead);
                left -= left.min(L);
            }
            assert_eq!(walk.iter().map(|w| w.1).collect::<Vec<_>>(), expect);
            let got: Vec<u8> = t12::read_all(&mut rx, &out)
                .into_iter()
                .flat_map(|r| r.data)
                .collect();
            assert_eq!(got, data);
        }
        // Two writes stay two records: never coalesced.
        c.send_application_data(b"abc").unwrap();
        c.send_application_data(b"defg").unwrap();
        let both = c.take_output();
        assert_eq!(raw_records(&both).len(), 2);
        let _ = (&mut tx, ContentType::ApplicationData);
    }
    // TLS 1.3: body = plaintext + 1 (content type) + 16 tag; padding is off.
    for suite in [0x1301u16, 0x1302, 0x1303] {
        let (mut c, mut s) = t13::connected(suite);
        for (n, records) in SIZES {
            let data = common::pattern(n);
            c.send_application_data(&data).unwrap();
            let out = c.take_flight();
            if n == 0 {
                assert!(out.is_none(), "an empty write queues nothing");
                continue;
            }
            let out = out.unwrap();
            assert!(c.take_flight().is_none());
            let walk = raw_records(&out);
            assert_eq!(walk.len(), records, "TLS 1.3 suite {suite:04x}, {n} octets");
            assert!(walk.iter().all(|(t, _)| *t == 0x17));
            let mut expect: Vec<usize> = Vec::new();
            let mut left = n;
            while left > 0 {
                expect.push(left.min(L) + 1 + 16);
                left -= left.min(L);
            }
            assert_eq!(walk.iter().map(|w| w.1).collect::<Vec<_>>(), expect);
            let got: Vec<u8> = t13::read_all(&mut s.rx, &out)
                .into_iter()
                .flat_map(|r| r.1)
                .collect();
            assert_eq!(got, data);
        }
        c.send_application_data(b"abc").unwrap();
        c.send_application_data(b"defg").unwrap();
        assert_eq!(raw_records(&c.take_output()).len(), 2);
    }
}

#[test]
fn client_final_flight_is_one_buffer() {
    use tlskit::record::ContentType;
    // TLS 1.2: ClientKeyExchange, ChangeCipherSpec, Finished, three records in one buffer, byte for byte the
    // records the test's own sender makes from the same messages and keys.
    for (suite, _) in SUITES {
        let s = t12::script(suite, if suite % 2 == 0 { P256 } else { X25519 }, &[]);
        assert_eq!(
            raw_records(&s.flight)
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            [0x16, 0x14, 0x16],
            "handshake, change_cipher_spec, handshake"
        );
        let mut rx = tlskit::record::Tls12Receiver::new();
        let first = t12::read_all(&mut rx, &s.flight[..5 + raw_records(&s.flight)[0].1]);
        assert_eq!(first[0].data[0], 16, "ClientKeyExchange");
        let cke = first[0].data.clone();
        let mut again = Vec::new();
        let mut tx = tlskit::record::Tls12Sender::new();
        tx.write(ContentType::Handshake, &cke, &mut again).unwrap();
        tx.write(ContentType::ChangeCipherSpec, &[1], &mut again)
            .unwrap();
        tx.install(&t12::keys(suite, &s.server.client_write))
            .unwrap();
        // The Finished message is the engine's; its plaintext is recovered with the server's keys.
        let mut rx = tlskit::record::Tls12Receiver::new();
        let recs = {
            let mut b = &s.flight[..];
            let mut v = Vec::new();
            for i in 0..3 {
                if i == 2 {
                    rx.install(&t12::keys(suite, &s.server.client_write))
                        .unwrap();
                }
                let (r, n) = rx.read(b).unwrap();
                b = &b[n..];
                v.push(r);
            }
            v
        };
        tx.write(ContentType::Handshake, &recs[2].data, &mut again)
            .unwrap();
        assert_eq!(again, s.flight, "suite {suite:04x}");
        // The same connection driven in one-octet slices gives the same single flight.
        let mut c =
            tlskit::tls12::Client::new(t12::cfg(suite), random(t12::SEED), TestAuth::default())
                .unwrap();
        c.take_output();
        for p in s.wire1.chunks(1) {
            c.handle_input(p).unwrap();
        }
        assert_eq!(c.take_flight().as_deref(), Some(&s.flight[..]));
        assert!(c.take_flight().is_none());
    }
    // take_output is the concatenation of the flights.
    let s = t12::script(0xc02b, X25519, &[]);
    let mut c =
        tlskit::tls12::Client::new(t12::cfg(0xc02b), random(t12::SEED), TestAuth::default())
            .unwrap();
    let hello = c.take_flight().unwrap();
    c.handle_input(&s.wire1).unwrap();
    let mut c2 =
        tlskit::tls12::Client::new(t12::cfg(0xc02b), random(t12::SEED), TestAuth::default())
            .unwrap();
    c2.handle_input(&s.wire1).unwrap();
    assert_eq!([hello, c.take_flight().unwrap()].concat(), c2.take_output());

    // TLS 1.3: the compatibility ChangeCipherSpec and Finished in one buffer.
    for suite in [0x1301u16, 0x1302, 0x1303] {
        let s = t13::script(suite, &[]);
        assert_eq!(
            raw_records(&s.flight)
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            [0x14, 0x17]
        );
        assert_eq!(s.flight, s.expected_flight, "suite {suite:04x}");
        let mut c = tlskit::tls13::Client::new(t13::cfg(), t13::inputs(), t13::auth()).unwrap();
        c.take_output();
        for p in s.wire.chunks(1) {
            c.handle_input(p).unwrap();
        }
        assert_eq!(c.take_flight().as_deref(), Some(&s.flight[..]));
        assert!(c.take_flight().is_none());
    }
}

#[test]
fn input_split_at_every_octet() {
    use tlskit::tls12::Event as E12;
    use tlskit::tls13::Event as E13;
    // TLS 1.2: the server's Finished record shares its buffer with application data; nothing is dropped, and every
    // split of the tail, and one-octet delivery of everything, gives the same events and the same output.
    let app: [&[u8]; 2] = [b"first", b"second"];
    for suite in [0xc02bu16, 0xcca8] {
        let s = t12::script(suite, if suite == 0xcca8 { P256 } else { X25519 }, &app);
        let whole = t12::replay(&s, usize::MAX, usize::MAX);
        assert!(whole.established);
        assert_eq!(
            whole.events,
            [
                E12::HandshakeComplete,
                E12::ApplicationData(app[0].to_vec()),
                E12::ApplicationData(app[1].to_vec())
            ]
        );
        assert_eq!(t12::replay(&s, 1, 1), whole, "one octet at a time");
        // Every two-slice split of the tail.
        let cut = |k: usize| {
            let mut c =
                tlskit::tls12::Client::new(t12::cfg(suite), random(t12::SEED), TestAuth::default())
                    .unwrap();
            let mut output = c.take_output();
            c.handle_input(&s.wire1).unwrap();
            c.handle_input(&s.tail[..k]).unwrap();
            c.handle_input(&s.tail[k..]).unwrap();
            output.extend(c.take_output());
            let mut events = Vec::new();
            while let Some(e) = c.poll_event() {
                events.push(e);
            }
            t12::Outcome {
                events,
                output,
                established: c.is_established(),
            }
        };
        for k in 1..s.tail.len() {
            assert_eq!(cut(k), whole, "TLS 1.2 tail split at {k}");
        }
        // Slices of 2, 3 and 7 over both stages.
        for n in [2usize, 3, 7] {
            assert_eq!(t12::replay(&s, n, n), whole, "slices of {n}");
        }
    }
    // TLS 1.3: ServerHello, the flight and application data in one buffer or many.
    for suite in [0x1301u16, 0x1303] {
        let s = t13::script(suite, &app);
        let whole = t13::replay(&s, &[]);
        assert!(whole.connected);
        assert_eq!(
            whole.events,
            [
                E13::HandshakeComplete,
                E13::ApplicationData(app[0].to_vec()),
                E13::ApplicationData(app[1].to_vec())
            ]
        );
        let ones: Vec<usize> = (1..s.wire.len()).collect();
        assert_eq!(t13::replay(&s, &ones), whole, "one octet at a time");
        // Splits inside and around the last records (the Finished record and the data after it), then a stride.
        let tail = s
            .wire
            .len()
            .saturating_sub(app[0].len() + app[1].len() + 2 * 22 + 60);
        for k in tail..s.wire.len() {
            assert_eq!(t13::replay(&s, &[k]), whole, "TLS 1.3 split at {k}");
        }
        for k in (1..tail).step_by(13) {
            assert_eq!(t13::replay(&s, &[k]), whole, "TLS 1.3 split at {k}");
        }
    }
}

// ---- the `tls::Client` front end (rows N5, N6, N7, N9, N13) -------------------------------------------------------
// Scripted servers and drivers are in `tests/facade_support`; the broader suite is `tests/tls_facade.rs`.

fn ext_of(h: &common::tls13_peer::ParsedClientHello, t: u16) -> Option<Vec<u8>> {
    h.ext(t).map(<[u8]>::to_vec)
}

fn alerts(out: &[u8]) -> Vec<(u8, u8)> {
    plain_records(out)
        .into_iter()
        .filter(|(t, _)| *t == 21)
        .map(|(_, d)| (d[0], d[1]))
        .collect()
}

fn alpn_list(names: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = names
        .iter()
        .flat_map(|n| [&[n.len() as u8][..], n].concat())
        .collect();
    [&(body.len() as u16).to_be_bytes()[..], &body].concat()
}

#[test]
fn client_negotiates_tls12_or_tls13() {
    // One front end, one ClientHello, two servers: the ServerHello decides, whatever the slicing.
    for chunk in [usize::MAX, 1] {
        let cfg = named("rdp.test").build().unwrap();
        let mut c = client(cfg.clone(), 11);
        let hello = c.take_output();
        let h = hello_of(&hello);
        assert!(h.suites.contains(&0x1301) && h.suites.contains(&0xc02b));
        let mut c13 = client(cfg.clone(), 11);
        let mut p13 = complete13(&mut c13, 0x1301, 0x001d, chunk);
        assert_eq!(c13.version(), Some(ProtocolVersion::Tls13));
        exchange13(&mut c13, &mut p13);
        let mut c12 = client(cfg.clone(), 11);
        let mut p12 = complete12(&mut c12, server12(), chunk);
        assert_eq!(c12.version(), Some(ProtocolVersion::Tls12));
        exchange12(&mut c12, &mut p12);
        // Same ClientHello octets for both: the choice is the server's.
        assert_eq!(c13.authenticator().unwrap().calls, 1);
        assert_eq!(c12.authenticator().unwrap().calls, 1);
    }
    // A HelloRetryRequest keeps the connection on the TLS 1.3 engine.
    let mut c = client(named("rdp.test").build().unwrap(), 12);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x0017);
    let hrr = p.s.hello_retry_request(&p.ch.clone(), Some(0x0017), None);
    let wire = p.records_of(&hrr);
    feed(&mut c, &wire, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    // A TLS 1.2 server that sets the downgrade sentinel is refused by a client that offered 1.3.
    let mut s = server12();
    s.random[24..].copy_from_slice(&tlskit::tls12::DOWNGRADE_TLS12);
    let mut c = client(named("rdp.test").build().unwrap(), 13);
    let flight = Peer12::new(s).hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::IllegalParameter.to_u8())]
    );
}

#[test]
fn offer_policy_is_caller_supplied() {
    // The default offer, then the same builder widened and narrowed by the caller: the wire follows the value.
    let default = hello_of(&client(Config::builder().build().unwrap(), 1).take_output());
    assert!(!default.suites.contains(&0x009c) && !default.suites.contains(&0x009d));
    assert_eq!(default.groups(), [0x001d, 0x0017, 0x0018]);
    assert!(default.suites.starts_with(&[0x1301]));

    // Widened for a legacy peer: RSA key transport, behind its explicit flag, and more schemes.
    let wide = ConfigBuilder {
        allow_rsa_key_transport: true,
        cipher_suites: vec![0x1301, 0xc02b, 0xc02f, 0x009c],
        signature_schemes: vec![
            tlskit::auth::SignatureScheme(0x0403),
            tlskit::auth::SignatureScheme(0x0201),
        ],
        ..Config::builder()
    };
    let h = hello_of(&client(wide.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0x1301, 0xc02b, 0xc02f, 0x009c]);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 4, 0x04, 0x03, 0x02, 0x01]));

    // Narrowed: one group, one scheme, TLS 1.3 only.
    let narrow = ConfigBuilder {
        floor: ProtocolVersion::Tls13,
        cipher_suites: vec![0x1303],
        groups: vec![0x0017],
        signature_schemes: vec![tlskit::auth::SignatureScheme(0x0804)],
        ..Config::builder()
    };
    let h = hello_of(&client(narrow.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0x1303]);
    assert_eq!(h.groups(), [0x0017]);
    assert_eq!(h.shares()[0].0, 0x0017);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 2, 0x08, 0x04]));
    assert_eq!(ext_of(&h, 43), Some(vec![2, 3, 4]));

    // A TLS 1.2 ceiling: the TLS 1.2 hello carries the caller's suites, groups and schemes and nothing of 1.3.
    let tls12 = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xcca9, 0xc02b],
        groups: vec![0x0018, 0x001d],
        signature_schemes: vec![tlskit::auth::SignatureScheme(0x0503)],
        ..Config::builder()
    };
    let h = hello_of(&client(tls12.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0xcca9, 0xc02b]);
    assert_eq!(h.groups(), [0x0018, 0x001d]);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 2, 0x05, 0x03]));
    assert!(h.ext(43).is_none() && h.ext(51).is_none());

    // The offer is enforced as well as sent: a server that picks a suite or group outside it is refused.
    let cfg = ConfigBuilder {
        cipher_suites: vec![0x1301, 0xc02b],
        groups: vec![0x001d],
        ..Config::builder()
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 1);
    let mut s = server12();
    s.suite = 0xc02f;
    let flight = Peer12::new(s).hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::IllegalParameter.to_u8())]
    );
    let mut c = client(cfg, 1);
    let flight = Peer12::new(tls12_support::Server::new(0xc02b, tls12_support::P256))
        .hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
}

#[test]
fn extended_main_secret_policy_and_report() {
    use ExtendedMainSecret::{Off, OfferedAndTolerated, Required};
    let with = |ems, ceiling| {
        ConfigBuilder {
            extended_main_secret: ems,
            ceiling,
            cipher_suites: if ceiling == ProtocolVersion::Tls12 {
                vec![0xc02b]
            } else {
                Config::builder().cipher_suites
            },
            ..named("rdp.test")
        }
        .build()
        .unwrap()
    };
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        for (policy, server_agrees, expect) in [
            (Required, true, Some(Some(true))),
            (Required, false, None),
            (OfferedAndTolerated, true, Some(Some(true))),
            (OfferedAndTolerated, false, Some(Some(false))),
            (Off, false, Some(Some(false))),
        ] {
            let mut c = client(with(policy, ceiling), 21);
            let mut s = server12();
            s.ems = server_agrees;
            let hello = c.take_output();
            // What was offered.
            assert_eq!(
                hello_of(&hello).ext(0x0017).is_some(),
                policy != Off,
                "{policy:?}"
            );
            let mut p = Peer12::new(s);
            let flight = p.hello_flight(&hello);
            let r = feed(&mut c, &flight, 1);
            match expect {
                None => {
                    assert!(r.is_err(), "{policy:?} {server_agrees}");
                    assert_eq!(
                        alerts(&c.take_output()),
                        [(2, Alert::HandshakeFailure.to_u8())]
                    );
                    assert!(c.extended_main_secret().is_none());
                }
                Some(report) => {
                    r.unwrap();
                    // The derivation follows: the scripted server uses the session hash only when it agreed, and
                    // checks the client's Finished with it.
                    let (wire, _) = p.second_flight(c.take_output());
                    feed(&mut c, &wire, 1).unwrap();
                    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
                    assert_eq!(
                        c.extended_main_secret(),
                        report,
                        "{policy:?} {server_agrees}"
                    );
                    assert!(!p.server.session_hash.is_empty());
                    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
                }
            }
        }
        // Off: a server that answers an extension that was never offered is refused.
        let mut c = client(with(Off, ceiling), 22);
        let flight = Peer12::new(server12()).hello_flight(&c.take_output());
        assert!(feed(&mut c, &flight, usize::MAX).is_err());
        assert_eq!(
            alerts(&c.take_output()),
            [(2, Alert::UnsupportedExtension.to_u8())]
        );
    }
    // TLS 1.3 always reports it in effect, whatever the TLS 1.2 policy.
    let mut c = client(with(Off, ProtocolVersion::Tls13), 23);
    complete13(&mut c, 0x1301, 0x001d, usize::MAX);
    assert_eq!(c.extended_main_secret(), Some(true));
}

#[test]
fn sni_absent_for_ip_literal_and_alpn_optional() {
    let sni = |h: &common::tls13_peer::ParsedClientHello| ext_of(h, 0);
    // ServerNameList: list length, name_type 0 (host_name), name length, name (RFC 6066 section 3).
    let name_ext = |n: &str| {
        let mut l = ((n.len() + 3) as u16).to_be_bytes().to_vec();
        l.push(0);
        l.extend_from_slice(&(n.len() as u16).to_be_bytes());
        l.extend_from_slice(n.as_bytes());
        l
    };
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let build = |name: Option<&str>, alpn: Vec<Vec<u8>>| {
            ConfigBuilder {
                ceiling,
                cipher_suites: if ceiling == ProtocolVersion::Tls12 {
                    vec![0xc02b]
                } else {
                    Config::builder().cipher_suites
                },
                server_name: name.map(str::to_owned),
                alpn,
                ..Config::builder()
            }
            .build()
            .unwrap()
        };
        // A DNS name is sent, a literal address or no name is not.
        let h = hello_of(&client(build(Some("rdp.example"), vec![]), 1).take_output());
        assert_eq!(sni(&h), Some(name_ext("rdp.example")));
        for lit in ["192.0.2.7", "2001:db8::1", "[::1]", "fe80::1%eth0"] {
            let h = hello_of(&client(build(Some(lit), vec![]), 1).take_output());
            assert_eq!(sni(&h), None, "{lit}");
            // The name still reaches the Authenticator, which is where an address is matched.
            let mut c = client(build(Some(lit), vec![]), 1);
            if ceiling == ProtocolVersion::Tls13 {
                complete13(&mut c, 0x1301, 0x001d, usize::MAX);
            } else {
                complete12(&mut c, server12(), usize::MAX);
            }
            assert_eq!(c.authenticator().unwrap().names, [Some(lit.to_owned())]);
        }
        // Names that look like addresses but are not literals stay names.
        for host in ["1.2.3", "192.0.2.256", "a.b.c.d", "10.0.0.1.example"] {
            let h = hello_of(&client(build(Some(host), vec![]), 1).take_output());
            assert_eq!(sni(&h), Some(name_ext(host)), "{host}");
        }
        let h = hello_of(&client(build(None, vec![]), 1).take_output());
        assert_eq!(sni(&h), None);
        // ALPN only when protocols are listed.
        assert_eq!(ext_of(&h, 16), None);
        let h = hello_of(
            &client(build(None, vec![b"h2".to_vec(), b"http/1.1".to_vec()]), 1).take_output(),
        );
        assert_eq!(ext_of(&h, 16), Some(alpn_list(&[b"h2", b"http/1.1"])));
    }
    // The server's choice is reported, over either version.
    let cfg = ConfigBuilder {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 2);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
    let flight = p.flight(&[(16, alpn_list(&[b"h2"]))]);
    feed(&mut c, &flight, usize::MAX).unwrap();
    assert_eq!(c.alpn_protocol(), Some(b"h2".to_vec()));
    let mut c = client(cfg.clone(), 2);
    complete12_edit(&mut c, server12(), usize::MAX, |sh| {
        sh.exts
            .as_mut()
            .unwrap()
            .push((16, alpn_list(&[b"http/1.1"])));
    });
    assert_eq!(c.alpn_protocol(), Some(b"http/1.1".to_vec()));
    // No answer, no protocol; and an answer to an ALPN that was not offered is refused by the TLS 1.2 engine.
    let mut c = client(cfg, 2);
    complete12(&mut c, server12(), usize::MAX);
    assert_eq!(c.alpn_protocol(), None);
    let mut c = client(named("rdp.test").build().unwrap(), 2);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight_edit(&c.take_output(), |sh| {
        sh.exts.as_mut().unwrap().push((16, alpn_list(&[b"h2"])));
    });
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
}

#[test]
fn random_source_failure_is_an_error() {
    let is_failure = |e: &Error| *e == Error::Invalid("random source failed");
    let cfg = named("rdp.test").build().unwrap();
    // Combined client: draws are the random, then one secret per configured group (3), then, on a TLS 1.2 server,
    // the ECDH secret. Every failure point ends the handshake; none yields a zero or repeated value on the wire.
    for n in 0..4 {
        match tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, n), FAuth::default()) {
            Err(e) => assert!(is_failure(&e), "{e:?}"),
            Ok(_) => panic!("draw {n} failed but the client was built"),
        }
    }
    let mut c =
        tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, 4), FAuth::default()).unwrap();
    let hello = c.take_output();
    let flight = Peer12::new(server12()).hello_flight(&hello);
    let e = feed(&mut c, &flight, usize::MAX).unwrap_err();
    assert!(is_failure(&e), "{e:?}");
    // Nothing of the failed flight was sent: only the fatal internal_error alert, unprotected.
    let out = c.take_output();
    assert_eq!(out, [21, 3, 3, 0, 2, 2, Alert::InternalError.to_u8()]);
    assert!(c.is_closed() && !c.is_established());
    assert!(c.handle_input(&[0]).is_err());
    assert!(c.send_application_data(b"x").is_err());
    assert!(c.take_output().is_empty());
    // The same source failing later than every need changes nothing; a TLS 1.3 server needs no later draw.
    let mut c =
        tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, 4), FAuth::default()).unwrap();
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
    let flight = p.flight(&[]);
    feed(&mut c, &flight, usize::MAX).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let mut c = tlskit::tls::Client::new(cfg, rng_failing_at(5, 5), FAuth::default()).unwrap();
    complete12(&mut c, server12(), usize::MAX);
    // A TLS 1.2 client: the random, then the ECDH secret.
    let cfg12 = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xc02b],
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    assert!(matches!(
        tlskit::tls::Client::new(cfg12.clone(), rng_failing_at(5, 0), FAuth::default()),
        Err(ref e) if is_failure(e)
    ));
    let mut c =
        tlskit::tls::Client::new(cfg12.clone(), rng_failing_at(5, 1), FAuth::default()).unwrap();
    let flight = Peer12::new(server12()).hello_flight(&c.take_output());
    assert!(is_failure(&feed(&mut c, &flight, 1).unwrap_err()));
    assert_eq!(
        c.take_output(),
        [21, 3, 3, 0, 2, 2, Alert::InternalError.to_u8()]
    );
}
