//! `record_size_limit` (RFC 8449) in the TLS engines, over real records: the peer's limit bounds what is sent, the
//! advertised one is enforced on what is received, and `max_fragment_length` gives way to it (section 5). The DTLS
//! engines are covered in `tests/dtls_server.rs` and `tests/dtls13.rs`.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod facade_support;
mod tls12_support;

use facade_support::{Peer12, client as facade_client, named, rng};
use tls12_support::{Server as Script, TestAuth, TestSigner, X25519, encode_sh, random};
use tlskit::auth::ProtocolVersion;
use tlskit::p256;
use tlskit::record::{
    ContentType, HandshakeBuffer, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
    Tls13Sender, Tls13Suite,
};
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{ConfigBuilder, ConfigError, LegacyTls, ServerTls13};
use tlskit::tls12::{self, Handshake, Output, Resume12};
use tlskit::tls12_msg::{CipherSuite, MaxFragmentLength, NamedGroup};
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls12_server_resume::Resumption12;
use tlskit::tls13_server::{
    Server as Server13, ServerConfig as ServerConfig13, ServerExtension, ServerInputs,
};
use tlskit::tls13_server_resume::TicketKey;
use tlskit::{Alert, Error};

const DATA: usize = 1000;

fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&[0x42; 32]).unwrap())
}

fn inputs() -> ServerInputs {
    ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

fn server13(limit: Option<u16>) -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13 {
        certificate_chain: vec![vec![0x30; 100]],
        record_size_limit: limit,
        ..ServerConfig13::default()
    };
    Server13::new(cfg, inputs(), signer()).unwrap()
}

fn config12(limit: Option<u16>) -> ServerConfig12 {
    let mut cfg = ServerConfig12::new(vec![Credential::ecdhe(
        vec![vec![0x30; 100]],
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    cfg.cipher_suites = vec![CipherSuite(0xc02b)];
    cfg.record_size_limit = limit;
    cfg
}

fn builder(version: ProtocolVersion, limit: Option<u16>) -> ConfigBuilder {
    let mut b = ConfigBuilder {
        floor: version,
        ceiling: version,
        record_size_limit: limit,
        ..named("example.test")
    };
    let tls13 = version == ProtocolVersion::Tls13;
    b.cipher_suites
        .retain(|s| (0x1301..=0x1305).contains(s) == tls13);
    b
}

/// The length of each record's fragment.
fn lengths(mut wire: &[u8]) -> Vec<usize> {
    let mut v = Vec::new();
    while !wire.is_empty() {
        let n = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        v.push(n);
        wire = &wire[5 + n..];
    }
    v
}

/// The ClientHello record with the value of its `record_size_limit` changed from `from` to `to`.
fn patched(mut wire: Vec<u8>, from: u16, to: u16) -> Vec<u8> {
    let [a, b] = from.to_be_bytes();
    let wanted = [0, 28, 0, 2, a, b];
    let at = wire
        .windows(6)
        .position(|w| w == wanted)
        .expect("the extension");
    wire[at + 4..at + 6].copy_from_slice(&to.to_be_bytes());
    wire
}

macro_rules! pump {
    ($c:expr, $s:expr) => {
        for _ in 0..10 {
            let (a, b) = ($c.take_output(), $s.take_output());
            $s.handle_input(&a).unwrap();
            $c.handle_input(&b).unwrap();
        }
    };
}

macro_rules! received {
    ($end:expr) => {{
        let mut got = Vec::new();
        while let Some(e) = $end.poll_event() {
            let text = format!("{e:?}");
            if text.starts_with("ApplicationData") {
                got.push(e);
            }
        }
        got
    }};
}

#[test]
fn tls13_each_side_keeps_within_the_others_limit() {
    // RFC 8449 section 4 paragraphs 4, 5 and 11. In TLS 1.3 the limit counts the content type octet, and a record
    // is the TLSInnerPlaintext and a 16-octet tag.
    let cfg = builder(ProtocolVersion::Tls13, Some(100)).build().unwrap();
    let mut c = facade_client(cfg, 1);
    let mut s = server13(Some(200));
    pump!(c, s);
    assert_eq!(c.peer_record_size_limit(), Some(200));
    assert_eq!(s.handshake().peer_record_size_limit(), Some(100));
    assert_eq!(s.handshake().record_size_limit(), Some(200));
    received!(c);
    received!(s);
    c.send_application_data(&[1; DATA]).unwrap();
    let out = c.take_output();
    assert_eq!(*lengths(&out).iter().max().unwrap(), 200 + 16);
    s.handle_input(&out).unwrap();
    assert_eq!(received!(s).len(), DATA.div_ceil(199));
    s.send_application_data(&[2; DATA]).unwrap();
    let out = s.take_output();
    assert_eq!(*lengths(&out).iter().max().unwrap(), 100 + 16);
    c.handle_input(&out).unwrap();
    assert_eq!(received!(c).len(), DATA.div_ceil(99));
}

#[test]
fn tls13_a_server_without_the_extension_or_a_client_without_it_negotiates_nothing() {
    for (client, server) in [(Some(100), None), (None, Some(200))] {
        let cfg = builder(ProtocolVersion::Tls13, client).build().unwrap();
        let mut c = facade_client(cfg, 2);
        let mut s = server13(server);
        pump!(c, s);
        assert_eq!(c.peer_record_size_limit(), None);
        assert_eq!(s.handshake().peer_record_size_limit(), None);
        c.send_application_data(&[1; DATA]).unwrap();
        assert_eq!(lengths(&c.take_output()), [DATA + 1 + 16]);
    }
}

#[test]
fn tls13_a_server_holds_the_client_to_its_limit() {
    // Paragraph 8: the client is played by a sender that ignores the limit.
    for (content, over) in [(199, false), (200, true)] {
        let cfg = builder(ProtocolVersion::Tls13, Some(0x4001))
            .build()
            .unwrap();
        let mut c = facade_client(cfg, 3);
        let mut s = server13(Some(200));
        pump!(c, s);
        let suite = Tls13Suite::from_code(s.handshake().cipher_suite().unwrap().0).unwrap();
        let mut tx = Tls13Sender::new();
        tx.install(
            suite,
            s.handshake()
                .secrets()
                .client_application_traffic_secret()
                .unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, &vec![7; content], &mut wire)
            .unwrap();
        let r = s.handle_input(&wire);
        if over {
            assert_eq!(r, Err(Error::Alert(Alert::RecordOverflow)));
        } else {
            assert_eq!(r, Ok(()));
        }
    }
}

#[test]
fn tls13_a_server_ignores_max_fragment_length_beside_record_size_limit() {
    // RFC 8449 section 5: the configured answer to max_fragment_length is left out. A client that offered both
    // would take an answer with both as fatal.
    let mut c = tlskit::tls13::Client::new(
        {
            let mut cfg = tlskit::tls13::Config {
                server_name: Some("example.test".into()),
                record_size_limit: Some(100),
                ..tlskit::tls13::Config::default()
            };
            cfg.extensions.push(tlskit::tls13::ClientExtension::Raw {
                typ: 1,
                data: vec![1],
            });
            cfg
        },
        tlskit::tls13::ClientInputs {
            random: [0x31; 32],
            legacy_session_id: Vec::new(),
            x25519_secret: Some([0x32; 32]),
            p256_secret: Some([0x33; 32]),
            p384_secret: Some([0x34; 48]),
        },
        AcceptAll,
    )
    .unwrap();
    let cfg = ServerConfig13 {
        certificate_chain: vec![vec![0x30; 100]],
        record_size_limit: Some(200),
        extensions: vec![ServerExtension::Raw {
            typ: 1,
            data: vec![1],
        }],
        ..ServerConfig13::default()
    };
    let mut s = Server13::new(cfg, inputs(), signer()).unwrap();
    pump!(c, s);
    assert!(s.is_connected());
    assert_eq!(c.handshake().peer_record_size_limit(), Some(200));
    assert!(
        c.handshake()
            .server_extensions()
            .iter()
            .all(|(t, _)| *t != 1)
    );
}

struct AcceptAll;

impl tlskit::auth::Authenticator for AcceptAll {
    fn authenticate_server(&mut self, _: &tlskit::auth::ServerAuth<'_>) -> tlskit::auth::Verdict {
        tlskit::auth::Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
}

#[test]
fn tls12_each_side_keeps_within_the_others_limit() {
    // Paragraphs 4 and 5: in TLS 1.2 the limit counts the plaintext; AES-128-GCM adds 8 and 16 octets.
    let cfg = builder(ProtocolVersion::Tls12, Some(100)).build().unwrap();
    let mut c = facade_client(cfg, 4);
    let mut s = Server12::new(config12(Some(200)), random(5)).unwrap();
    pump!(c, s);
    assert_eq!(c.peer_record_size_limit(), Some(200));
    assert_eq!(s.handshake().peer_record_size_limit(), Some(100));
    assert_eq!(s.handshake().record_size_limit(), Some(200));
    received!(c);
    received!(s);
    c.send_application_data(&[1; DATA]).unwrap();
    let out = c.take_output();
    assert_eq!(*lengths(&out).iter().max().unwrap(), 200 + 24);
    s.handle_input(&out).unwrap();
    assert_eq!(received!(s).len(), DATA / 200);
    s.send_application_data(&[2; DATA]).unwrap();
    let out = s.take_output();
    assert_eq!(*lengths(&out).iter().max().unwrap(), 100 + 24);
    c.handle_input(&out).unwrap();
    assert_eq!(received!(c).len(), DATA / 100);
}

#[test]
fn a_client_limit_below_64_is_illegal_parameter_at_both_servers() {
    // Paragraph 10.
    for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
        let cfg = builder(version, Some(64)).build().unwrap();
        let hello = patched(facade_client(cfg, 6).take_output(), 64, 63);
        let r = if version == ProtocolVersion::Tls12 {
            Server12::new(config12(Some(200)), random(7))
                .unwrap()
                .handle_input(&hello)
        } else {
            server13(Some(200)).handle_input(&hello)
        };
        assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)), "{version:?}");
    }
}

fn script_config(limit: Option<u16>) -> tls12::Config {
    tls12::Config {
        cipher_suites: vec![CipherSuite(0xc02b)],
        groups: vec![NamedGroup(X25519)],
        server_name: Some("example.test".into()),
        record_size_limit: limit,
        max_fragment_length: Some(MaxFragmentLength::Octets512),
        ..tls12::Config::default()
    }
}

#[test]
fn tls12_answers_the_client_refuses() {
    // Paragraphs 6 and 10, and section 5 for the pair with max_fragment_length.
    let limit = |v: u16| (28u16, v.to_be_bytes().to_vec());
    let cases = [
        (Some(100), vec![limit(63)], Alert::IllegalParameter),
        (Some(100), vec![limit(0x4001)], Alert::IllegalParameter),
        (
            Some(100),
            vec![limit(200), (1, vec![1])],
            Alert::IllegalParameter,
        ),
        (
            Some(100),
            vec![(1, vec![1]), limit(200)],
            Alert::IllegalParameter,
        ),
        (Some(100), vec![(28, vec![1])], Alert::DecodeError),
        (None, vec![limit(200)], Alert::UnsupportedExtension),
    ];
    for (offered, answer, alert) in cases {
        let (mut hs, ch) = Handshake::new(script_config(offered), random(8)).unwrap();
        let mut server = Script::new(0xc02b, X25519);
        server.read_client_hello(&ch);
        let mut sh = server.default_sh();
        sh.exts.as_mut().unwrap().extend(answer.clone());
        assert!(
            hs.handle_handshake(&encode_sh(&sh), &mut TestAuth::default())
                .is_err(),
            "{answer:?}"
        );
        assert_eq!(hs.take_alert(), Some(alert), "{answer:?}");
    }
    // What is offered: the configured value, held to 2^14 when TLS 1.3 is not offered (paragraph 6).
    let (_, ch) = Handshake::new(script_config(Some(0x4001)), random(8)).unwrap();
    assert!(ch.windows(6).any(|w| w == [0, 28, 0, 2, 0x40, 0x00]));
}

#[test]
fn tls12_a_client_holds_the_server_to_its_limit() {
    // Paragraph 8, against a scripted server that answers 200 and ignores the client's 100.
    for (content, over) in [(100, false), (101, true)] {
        let cfg = builder(ProtocolVersion::Tls12, Some(100)).build().unwrap();
        let mut c = facade_client(cfg, 9);
        let mut p = Peer12::new(Script::new(0xc02b, X25519));
        let flight = p.hello_flight_edit(&c.take_output(), |sh| {
            sh.exts.as_mut().unwrap().push((28, vec![0, 200]));
        });
        c.handle_input(&flight).unwrap();
        let (wire, _) = p.second_flight(c.take_output());
        c.handle_input(&wire).unwrap();
        assert_eq!(c.peer_record_size_limit(), Some(200));
        let mut wire = Vec::new();
        p.tx.write(ContentType::ApplicationData, &vec![7; content], &mut wire)
            .unwrap();
        let r = c.handle_input(&wire);
        if over {
            assert_eq!(r, Err(Error::Alert(Alert::RecordOverflow)));
        } else {
            assert_eq!(r, Ok(()));
        }
    }
}

#[test]
fn tls12_a_server_holds_the_client_to_its_limit() {
    // The client's record layer is the test's, so that it can send records over the limit.
    for (content, over) in [(200, false), (201, true)] {
        let mut config = script_config(Some(0x4000));
        config.max_fragment_length = None;
        let (mut hs, ch) = Handshake::new(config, random(10)).unwrap();
        let mut s = Server12::new(config12(Some(200)), random(11)).unwrap();
        let (mut tx, mut rx) = (Tls12Sender::new(), Tls12Receiver::new());
        let mut messages = HandshakeBuffer::new();
        let mut auth = TestAuth::default();
        let mut wire = Vec::new();
        tx.write(ContentType::Handshake, &ch, &mut wire).unwrap();
        let keys = |k: &tls12::TrafficKeys| {
            Tls12WriteKeys::new(
                Tls12Protection::AesGcm128,
                k.mac_key(),
                k.key(),
                k.fixed_iv(),
            )
            .unwrap()
        };
        for _ in 0..2 {
            s.handle_input(&wire).unwrap();
            wire.clear();
            let mut input = s.take_output();
            while !input.is_empty() {
                let (record, n) = rx.read(&input).unwrap();
                input.drain(..n);
                let outputs = if record.content_type == ContentType::ChangeCipherSpec {
                    hs.handle_change_cipher_spec(&record.data).unwrap()
                } else {
                    messages.push(&record.data).unwrap();
                    let mut all = Vec::new();
                    while let Some(m) = messages.next_message().unwrap() {
                        all.extend(hs.handle_handshake(&m.encoded, &mut auth).unwrap());
                    }
                    all
                };
                for o in outputs {
                    match o {
                        Output::Handshake(m) => {
                            tx.write(ContentType::Handshake, &m, &mut wire).unwrap();
                        }
                        Output::ChangeCipherSpec => {
                            tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
                                .unwrap();
                        }
                        Output::WriteKeys(k) => tx.install(&keys(&k)).unwrap(),
                        Output::ReadKeys(k) => rx.install(&keys(&k)).unwrap(),
                        _ => {}
                    }
                }
            }
        }
        assert!(s.is_established());
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, &vec![7; content], &mut wire)
            .unwrap();
        let r = s.handle_input(&wire);
        if over {
            assert_eq!(r, Err(Error::Alert(Alert::RecordOverflow)));
        } else {
            assert_eq!(r, Ok(()));
        }
    }
}

#[test]
fn tls12_resumption_negotiates_the_limit_again_and_drops_max_fragment_length() {
    // Paragraph 12, and section 5: the session was made with 2^9, which record_size_limit replaces.
    let policy = Policy12::default();
    let mut store = MemorySessionStore::new(2, policy);
    let full_connect = |store: &mut MemorySessionStore, limit: Option<u16>, seed: u64| {
        let resume = Resume12::from_store(store, "example.test", policy, 2_000);
        let mut c = tls12::Client::new_resuming(
            script_config(limit),
            random(seed),
            TestAuth::default(),
            resume,
        )
        .unwrap();
        let mut s = Server12::new(config12(Some(2000)), random(seed + 1))
            .unwrap()
            .with_resumption(Resumption12 {
                ticket_keys: Some(TicketKey::new([5; 32]).into()),
                now_ms: 2_000,
                ..Resumption12::default()
            });
        pump!(c, s);
        c.update_store(store, 2_000);
        received!(c);
        received!(s);
        c.send_application_data(&[1; 800]).unwrap();
        let up = lengths(&c.take_output());
        s.send_application_data(&[2; 800]).unwrap();
        let down = lengths(&s.take_output());
        (c.resumed(), up, down)
    };
    let mut connect = |limit, seed| full_connect(&mut store, limit, seed);
    let (resumed, up, down) = connect(None, 12);
    assert!(!resumed);
    assert_eq!((up, down), (vec![536, 312], vec![536, 312]));
    let (resumed, up, down) = connect(Some(1000), 14);
    assert!(resumed);
    assert_eq!((up, down), (vec![824], vec![824]));
    // A full handshake offering both: the server leaves max_fragment_length out.
    store = MemorySessionStore::new(2, policy);
    let (resumed, up, down) = full_connect(&mut store, Some(1000), 16);
    assert!(!resumed);
    assert_eq!((up, down), (vec![824], vec![824]));
}

#[test]
fn the_facade_validates_the_limit_and_reports_it_on_the_server() {
    for bad in [63, 0x4002] {
        assert_eq!(
            builder(ProtocolVersion::Tls13, Some(bad)).build().err(),
            Some(ConfigError::RecordSizeLimit)
        );
    }
    let mut legacy = builder(ProtocolVersion::Tls12, Some(100));
    legacy.floor = ProtocolVersion::Tls11;
    legacy.legacy_tls = LegacyTls::Allowed;
    legacy.cipher_suites.push(0xc009);
    assert_eq!(legacy.build().err(), Some(ConfigError::RecordSizeLimit));
    let cfg = builder(ProtocolVersion::Tls13, Some(100)).build().unwrap();
    let mut c = facade_client(cfg, 15);
    let server = ServerConfig13 {
        certificate_chain: vec![vec![0x30; 100]],
        record_size_limit: Some(200),
        ..ServerConfig13::default()
    };
    let server = ServerTls13::new(server, signer());
    let mut s = tlskit::tls::Server::new(Some(server), None, random(16)).unwrap();
    pump!(c, s);
    assert_eq!(s.peer_record_size_limit(), Some(100));
}

#[test]
fn the_dual_dtls_client_offers_the_one_configured_limit() {
    let mut v12 = tlskit::dtls::Config::default();
    v12.tls.server_name = Some("example.test".to_owned());
    v12.tls.record_size_limit = Some(100);
    let v13 = tlskit::dtls13_client::Config {
        server_name: Some("example.test".to_owned()),
        ..tlskit::dtls13_client::Config::default()
    };
    let mut c = tlskit::dtls_dual::Client::new(
        tlskit::dtls_dual::Config { v13, v12 },
        rng(1),
        random(2),
        TestAuth::default(),
        0,
    )
    .unwrap();
    let hello = c.poll_transmit().unwrap();
    assert!(hello.windows(6).any(|w| w == [0, 28, 0, 2, 0, 100]));
}
