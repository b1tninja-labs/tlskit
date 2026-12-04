//! The `M9 Consumer needs (rdpkit)` rows of `ROADMAP.md`. Rows still `[open]` keep their ignored stub here; never
//! delete one. The rows built so far (peer certificate chain, deferred verdict, caller alert, truncated close,
//! HelloRequest policy) run against the scripted TLS 1.2 server (`tests/tls12_support`) and the scripted TLS 1.3
//! server (`tests/common/tls13_peer.rs`), over the record layer, for `tls12::Client` and `tls13::Client`.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod tls12_support;

use common::tls13_peer as p13;
use tls12_support::{Server as Server12, TestAuth, X25519, chain as chain12, hs, random};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::record::{
    ContentType, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys, Tls13Receiver,
    Tls13Sender, Tls13Suite,
};
use tlskit::tls12::{self, HelloRequestPolicy};
use tlskit::tls12_msg::CipherSuite;
use tlskit::tls13;
use tlskit::{Alert, Error};

// ---------------------------------------------------------------- an Authenticator that can defer

/// Wraps an Authenticator; when `defer` is set an Accept becomes a Defer (the signature was checked by the inner
/// one, as a caller that prompts later would have done before asking).
struct Deferring<A> {
    inner: A,
    defer: bool,
    calls: usize,
    chain: Vec<Vec<u8>>,
}

impl<A: Authenticator> Authenticator for Deferring<A> {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        self.chain = a.certificates.iter().map(|c| c.to_vec()).collect();
        match self.inner.authenticate_server(a) {
            Verdict::Accept if self.defer => Verdict::Defer,
            v => v,
        }
    }
}

fn deferring<A>(inner: A, defer: bool) -> Deferring<A> {
    Deferring {
        inner,
        defer,
        calls: 0,
        chain: Vec::new(),
    }
}

/// The TLS 1.3 test authenticator: verifies the scripted server's ECDSA P-256 CertificateVerify.
struct Ec13;

impl Authenticator for Ec13 {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let key = p13::signing_key().public_key();
        match tlskit::ecdsa::p256::verify_der(&key, &common::sha256(a.signed_content), a.signature)
        {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

// ---------------------------------------------------------------- TLS 1.2 over records

const SUITE12: u16 = 0xc02b;

struct P12 {
    server: Server12,
    tx: Tls12Sender,
    rx: Tls12Receiver,
}

fn keys12(k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
    Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &k.0, &k.1).unwrap()
}

fn cfg12() -> tls12::Config {
    tls12::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(SUITE12)],
        ..tls12::Config::default()
    }
}

/// A client, the scripted server and the server's whole first flight as records (not yet delivered).
fn client12<A: Authenticator>(auth: A) -> (tls12::Client<A>, P12, Vec<u8>) {
    let mut c = tls12::Client::new(cfg12(), random(7), auth).unwrap();
    let mut p = P12 {
        server: Server12::new(SUITE12, X25519),
        tx: Tls12Sender::new(),
        rx: Tls12Receiver::new(),
    };
    let out = c.take_output();
    let (rec, used) = p.rx.read(&out).unwrap();
    assert_eq!(
        (used, rec.content_type),
        (out.len(), ContentType::Handshake)
    );
    let flight = p.server.hello_flight(&rec.data);
    let mut wire = Vec::new();
    for m in &flight {
        p.tx.write(ContentType::Handshake, m, &mut wire).unwrap();
    }
    (c, p, wire)
}

/// Reads every record the client wrote; the server's receiver switches to the client's keys at its
/// ChangeCipherSpec. Returns the alerts seen and, when the client flight was complete, the server's reply octets.
fn finish12<A: Authenticator>(c: &mut tls12::Client<A>, p: &mut P12) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut bytes = c.take_output();
    let mut re = tlskit::record::HandshakeBuffer::new();
    let (mut cke, mut fin, mut alerts, mut ccs) = (Vec::new(), None, Vec::new(), false);
    while let Ok((r, n)) = p.rx.read(&bytes) {
        bytes.drain(..n);
        match r.content_type {
            ContentType::Handshake => {
                re.push(&r.data).unwrap();
                while let Some(m) = re.next_message().unwrap() {
                    if ccs {
                        fin = Some(m.encoded);
                    } else {
                        cke.push(m.encoded);
                    }
                }
            }
            ContentType::ChangeCipherSpec => {
                p.server.client_keys(&cke).unwrap();
                p.rx.install(&keys12(&p.server.client_write)).unwrap();
                ccs = true;
            }
            ContentType::Alert => alerts.push(r.data),
            other => panic!("unexpected {other:?}"),
        }
    }
    let Some(fin) = fin else {
        return (alerts, Vec::new());
    };
    let server_finished = p.server.client_finished(&fin).unwrap();
    let mut wire = Vec::new();
    p.tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
        .unwrap();
    p.tx.install(&keys12(&p.server.server_write)).unwrap();
    p.tx.write(ContentType::Handshake, &server_finished, &mut wire)
        .unwrap();
    (alerts, wire)
}

/// A whole TLS 1.2 handshake, no deferral.
fn connect12<A: Authenticator>(auth: A) -> (tls12::Client<A>, P12) {
    let (mut c, mut p, wire) = client12(auth);
    c.handle_input(&wire).unwrap();
    let (_, reply) = finish12(&mut c, &mut p);
    c.handle_input(&reply).unwrap();
    assert_eq!(c.poll_event(), Some(tls12::Event::HandshakeComplete));
    (c, p)
}

fn drain12<A: Authenticator>(c: &mut tls12::Client<A>) -> Vec<tls12::Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

// ---------------------------------------------------------------- TLS 1.3 over records

struct W13 {
    tx: Tls13Sender,
    rx: Tls13Receiver,
    suite: Tls13Suite,
}

fn read13(rx: &mut Tls13Receiver, mut input: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (r, n) = rx.read(input).expect("record");
        input = &input[n..];
        if let Some(r) = r {
            out.push((r.content_type, r.data));
        }
    }
    out
}

fn cfg13() -> tls13::Config {
    tls13::Config {
        server_name: Some("example.test".into()),
        key_share_groups: vec![tls13::NamedGroup(0x001d)],
        ..tls13::Config::default()
    }
}

fn inputs13() -> tls13::ClientInputs {
    tls13::ClientInputs {
        random: [0x11; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x22; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x44; 48]),
    }
}

/// A client, the scripted server and the server's whole first flight as records (not yet delivered).
fn client13<A: Authenticator>(auth: A) -> (tls13::Client<A>, p13::Server, W13, Vec<u8>) {
    let mut c = tls13::Client::new(cfg13(), inputs13(), auth).unwrap();
    let out = c.take_output();
    let mut rx0 = Tls13Receiver::new();
    let recs = read13(&mut rx0, &out);
    let mut s = p13::Server::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&recs[0].1);
    let mut w = W13 {
        tx: Tls13Sender::new(),
        rx: Tls13Receiver::new(),
        suite: Tls13Suite::from_code(0x1301).unwrap(),
    };
    let sh = s.server_hello(&ch);
    let mut wire = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut wire).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    let flight = s.flight(&p13::fake_chain()).concat();
    w.tx.write(ContentType::Handshake, &flight, &mut wire)
        .unwrap();
    w.tx.install(w.suite, &s.s_ap).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    (c, s, w, wire)
}

fn connect13<A: Authenticator>(auth: A) -> (tls13::Client<A>, p13::Server, W13) {
    let (mut c, s, mut w, wire) = client13(auth);
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(tls13::Event::HandshakeComplete));
    let recs = read13(&mut w.rx, &c.take_output());
    assert_eq!(
        recs,
        [(ContentType::Handshake, s.expected_client_finished())]
    );
    w.rx.install(w.suite, &s.c_ap).unwrap();
    (c, s, w)
}

fn drain13<A: Authenticator>(c: &mut tls13::Client<A>) -> Vec<tls13::Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

// ================================================================ M9 N1: the chain after the handshake

#[test]
fn peer_certificate_chain_after_handshake() {
    // TLS 1.2: exactly the octets the Authenticator was handed, leaf first, and the scripted server's chain.
    let (c, _) = connect12(deferring(TestAuth::default(), false));
    assert!(chain12().len() >= 2);
    assert_eq!(c.peer_certificates(), chain12().as_slice());
    assert_eq!(c.peer_certificates(), c.authenticator().chain.as_slice());
    // TLS 1.3.
    let (c, _, _) = connect13(deferring(Ec13, false));
    assert_eq!(c.peer_certificates(), p13::fake_chain().as_slice());
    assert_eq!(
        c.peer_certificates(),
        c.handshake().authenticator().chain.as_slice()
    );
    // Before the Certificate message there is no chain.
    let c = tls12::Client::new(cfg12(), random(7), TestAuth::default()).unwrap();
    assert!(c.peer_certificates().is_empty());
    let c = tls13::Client::new(cfg13(), inputs13(), Ec13).unwrap();
    assert!(c.peer_certificates().is_empty());
}

// ================================================================ M9 N2: the verdict can be deferred

#[test]
fn authentication_can_be_deferred() {
    // TLS 1.2: the flight is delivered whole; the engine stops at the ServerKeyExchange decision.
    let (mut c, mut p, wire) = client12(deferring(TestAuth::default(), true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::AuthenticationNeeded]);
    assert_eq!(c.authenticator().calls, 1);
    assert!(
        c.take_output().is_empty(),
        "no octet while the verdict is pending"
    );
    assert!(!c.is_established() && !c.is_closed());
    assert!(c.handshake().awaiting_authentication());
    assert_eq!(c.peer_certificates(), chain12().as_slice());
    // More input while pending is held, not parsed, and still produces nothing.
    c.handle_input(&[]).unwrap();
    assert!(c.take_output().is_empty() && c.poll_event().is_none());
    // A second deferral is not an answer; an answer to nothing is an error.
    assert!(matches!(
        c.resolve_authentication(Verdict::Defer),
        Err(Error::Invalid(_))
    ));
    assert!(c.handshake().awaiting_authentication());
    c.resolve_authentication(Verdict::Accept).unwrap();
    assert!(!c.handshake().awaiting_authentication());
    assert!(matches!(
        c.resolve_authentication(Verdict::Accept),
        Err(Error::Invalid(_))
    ));
    // The held ServerHelloDone is processed now: the client flight appears and the handshake completes.
    let (alerts, reply) = finish12(&mut c, &mut p);
    assert!(alerts.is_empty() && !reply.is_empty());
    c.handle_input(&reply).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::HandshakeComplete]);
    assert!(c.is_established());
    assert_eq!(c.authenticator().calls, 1, "called once per handshake");

    // A rejection after the deferral ends the handshake with that alert.
    let (mut c, mut p, wire) = client12(deferring(TestAuth::default(), true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::AuthenticationNeeded]);
    let e = c
        .resolve_authentication(Verdict::Reject(Alert::UnknownCa))
        .unwrap_err();
    assert_eq!(e, Error::Alert(Alert::UnknownCa));
    assert!(c.is_closed());
    let (alerts, reply) = finish12(&mut c, &mut p);
    assert_eq!(alerts, [vec![2, Alert::UnknownCa.to_u8()]]);
    assert!(reply.is_empty());
    assert_eq!(drain12(&mut c), [tls12::Event::AlertSent(Alert::UnknownCa)]);
    assert!(c.handle_input(&[0]).is_err());

    // An Authenticator that does not defer behaves as before: no event, no waiting.
    let (c, _) = connect12(deferring(TestAuth::default(), false));
    assert!(c.is_established());

    // TLS 1.3: stops after CertificateVerify, the held Finished is processed on Accept, and the client Finished
    // proves the CertificateVerify joined the transcript only then.
    let (mut c, s, mut w, wire) = client13(deferring(Ec13, true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain13(&mut c), [tls13::Event::AuthenticationNeeded]);
    assert!(
        read13(&mut w.rx, &c.take_output()).is_empty(),
        "nothing sent while pending"
    );
    assert!(c.handshake().awaiting_authentication() && !c.is_connected());
    assert_eq!(c.peer_certificates(), p13::fake_chain().as_slice());
    assert!(matches!(
        c.resolve_authentication(Verdict::Defer),
        Err(Error::Invalid(_))
    ));
    c.resolve_authentication(Verdict::Accept).unwrap();
    assert_eq!(drain13(&mut c), [tls13::Event::HandshakeComplete]);
    let recs = read13(&mut w.rx, &c.take_output());
    assert_eq!(
        recs,
        [(ContentType::Handshake, s.expected_client_finished())]
    );
    assert!(c.is_connected());
    assert!(matches!(
        c.resolve_authentication(Verdict::Accept),
        Err(Error::Invalid(_))
    ));

    // TLS 1.3 rejection after the deferral.
    let (mut c, _s, mut w, wire) = client13(deferring(Ec13, true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain13(&mut c), [tls13::Event::AuthenticationNeeded]);
    assert_eq!(
        c.resolve_authentication(Verdict::Reject(Alert::BadCertificate)),
        Err(Error::Alert(Alert::BadCertificate))
    );
    assert!(c.is_dead());
    assert_eq!(
        read13(&mut w.rx, &c.take_output()),
        [(ContentType::Alert, vec![2, Alert::BadCertificate.to_u8()])]
    );
    assert_eq!(
        drain13(&mut c),
        [tls13::Event::AlertSent(Alert::BadCertificate)]
    );
}

// ================================================================ M9 N10: the caller sends a fatal alert

#[test]
fn caller_can_send_fatal_alert() {
    // TLS 1.2 in the middle of the handshake (pending verdict): a plaintext fatal alert, then nothing works.
    let (mut c, mut p, wire) = client12(deferring(TestAuth::default(), true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::AuthenticationNeeded]);
    c.abort_with_alert(Alert::AccessDenied).unwrap();
    let (alerts, reply) = finish12(&mut c, &mut p);
    assert_eq!(alerts, [vec![2, 49]]);
    assert!(reply.is_empty());
    assert_eq!(
        drain12(&mut c),
        [tls12::Event::AlertSent(Alert::AccessDenied)]
    );
    assert!(c.is_closed() && !c.is_established());
    assert!(c.handle_input(&[22]).is_err());
    assert!(c.send_application_data(b"x").is_err());
    assert!(c.abort_with_alert(Alert::BadCertificate).is_err());
    // After the handshake: the alert is protected under the session keys.
    let (mut c, mut p) = connect12(TestAuth::default());
    assert!(
        c.abort_with_alert(Alert::CloseNotify).is_err(),
        "a closure alert is close()"
    );
    assert!(c.is_established());
    c.abort_with_alert(Alert::CertificateExpired).unwrap();
    let out = c.take_output();
    let (r, n) = p.rx.read(&out).unwrap();
    assert_eq!(n, out.len());
    assert_eq!((r.content_type, r.data), (ContentType::Alert, vec![2, 45]));
    assert!(c.is_closed() && c.send_application_data(b"x").is_err());
    // Alerts received are visible, including one TLS 1.2 does not define (decryption_failed, 21).
    for code in [21u8, 40] {
        let (mut c, mut p) = connect12(TestAuth::default());
        let mut w = Vec::new();
        p.tx.write(ContentType::Alert, &[2, code], &mut w).unwrap();
        assert_eq!(c.handle_input(&w), Err(Error::Alert(Alert::from_u8(code))));
        assert_eq!(
            drain12(&mut c),
            [tls12::Event::AlertReceived(Alert::from_u8(code))]
        );
        assert!(
            c.take_output().is_empty(),
            "nothing is sent in answer to an alert"
        );
    }

    // TLS 1.3 after the handshake, protected.
    let (mut c, _s, mut w) = connect13(Ec13);
    assert!(c.abort_with_alert(Alert::CloseNotify).is_err());
    assert!(c.is_connected());
    c.abort_with_alert(Alert::AccessDenied).unwrap();
    assert_eq!(
        read13(&mut w.rx, &c.take_output()),
        [(ContentType::Alert, vec![2, 49])]
    );
    assert_eq!(
        drain13(&mut c),
        [tls13::Event::AlertSent(Alert::AccessDenied)]
    );
    assert!(c.is_dead() && !c.is_connected());
    assert!(c.send_application_data(b"x").is_err() && c.handle_input(&[0]).is_err());
    assert!(c.abort_with_alert(Alert::AccessDenied).is_err());
    // TLS 1.3 while the verdict is pending.
    let (mut c, _s, mut w, wire) = client13(deferring(Ec13, true));
    c.handle_input(&wire).unwrap();
    drain13(&mut c);
    c.abort_with_alert(Alert::UnknownCa).unwrap();
    assert_eq!(
        read13(&mut w.rx, &c.take_output()),
        [(ContentType::Alert, vec![2, 48])]
    );
    assert!(c.is_dead());
    // A received alert is visible (TLS 1.3 already had the event); decryption_failed (21) survives as Unknown.
    let (mut c, _s, mut w) = connect13(Ec13);
    let mut out = Vec::new();
    w.tx.write(ContentType::Alert, &[2, 21], &mut out).unwrap();
    assert_eq!(c.handle_input(&out), Err(Error::Alert(Alert::Unknown(21))));
    assert_eq!(
        drain13(&mut c),
        [tls13::Event::AlertReceived(Alert::Unknown(21))]
    );
}

// ================================================================ M9 N11: end of stream without close_notify

#[test]
fn eof_without_close_notify_is_reported() {
    // TLS 1.2 after the handshake.
    let (mut c, _p) = connect12(TestAuth::default());
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::TruncatedClose]);
    assert!(c.is_closed() && !c.is_established());
    assert!(c.send_application_data(b"x").is_err());
    c.transport_closed();
    assert!(c.poll_event().is_none(), "reported once");
    // After the server's close_notify the same call is a clean end: Closed, never TruncatedClose.
    let (mut c, mut p) = connect12(TestAuth::default());
    let mut w = Vec::new();
    p.tx.write(ContentType::Alert, &[1, 0], &mut w).unwrap();
    c.handle_input(&w).unwrap();
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::Closed]);
    // In the middle of the handshake too.
    let (mut c, _p, wire) = client12(TestAuth::default());
    c.handle_input(&wire[..10]).unwrap();
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::TruncatedClose]);
    assert!(c.is_closed());
    // Our own close_notify unanswered is no clean close either.
    let (mut c, _p) = connect12(TestAuth::default());
    c.close().unwrap();
    drain12(&mut c);
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::TruncatedClose]);

    // TLS 1.3.
    let (mut c, _s, _w) = connect13(Ec13);
    c.transport_closed();
    assert_eq!(drain13(&mut c), [tls13::Event::TruncatedClose]);
    assert!(c.is_dead() && !c.is_connected());
    assert!(c.send_application_data(b"x").is_err());
    assert!(
        c.take_output().is_empty(),
        "nothing is sent to a transport that is gone"
    );
    c.transport_closed();
    assert!(c.poll_event().is_none());
    let (mut c, _s, mut w) = connect13(Ec13);
    let mut out = Vec::new();
    w.tx.write(ContentType::Alert, &[1, 0], &mut out).unwrap();
    c.handle_input(&out).unwrap();
    c.transport_closed();
    assert_eq!(drain13(&mut c), [tls13::Event::PeerClosed]);
    let (mut c, _s, _w, wire) = client13(Ec13);
    c.handle_input(&wire[..20]).unwrap();
    c.transport_closed();
    assert_eq!(drain13(&mut c), [tls13::Event::TruncatedClose]);
}

// ================================================================ M9 N12: HelloRequest by policy

#[test]
fn hello_request_is_refused_not_ignored() {
    let hello_request = hs(0, &[]);
    // Established, default policy: a warning no_renegotiation (100), the connection carries on.
    let (mut c, mut p) = connect12(TestAuth::default());
    let mut w = Vec::new();
    p.tx.write(ContentType::Handshake, &hello_request, &mut w)
        .unwrap();
    c.handle_input(&w).unwrap();
    let out = c.take_output();
    let (r, n) = p.rx.read(&out).unwrap();
    assert_eq!(n, out.len());
    assert_eq!((r.content_type, r.data), (ContentType::Alert, vec![1, 100]));
    assert!(c.is_established() && !c.is_closed());
    assert_eq!(
        drain12(&mut c),
        [tls12::Event::AlertSent(Alert::Unknown(100))]
    );
    let mut w = Vec::new();
    p.tx.write(ContentType::ApplicationData, b"still here", &mut w)
        .unwrap();
    c.handle_input(&w).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(tls12::Event::ApplicationData(b"still here".to_vec()))
    );
    // Policy Ignore: silence.
    let (mut c, mut p) = connect12(TestAuth::default());
    c.set_hello_request_policy(HelloRequestPolicy::Ignore);
    let mut w = Vec::new();
    p.tx.write(ContentType::Handshake, &hello_request, &mut w)
        .unwrap();
    c.handle_input(&w).unwrap();
    assert!(c.take_output().is_empty() && c.poll_event().is_none() && c.is_established());

    // In the middle of the handshake (before the ServerHello and between flight messages): refused with the
    // warning, the message is not hashed, and the handshake still completes.
    for policy in [
        HelloRequestPolicy::RefuseWithNoRenegotiation,
        HelloRequestPolicy::Ignore,
    ] {
        let (mut c, mut p, _) = client12(TestAuth::default());
        c.set_hello_request_policy(policy);
        // Rebuild the flight with HelloRequests interleaved (the scripted server was already given the hello).
        let mut flight = Vec::new();
        p.tx.write(ContentType::Handshake, &hello_request, &mut flight)
            .unwrap();
        for m in p.server.hello_parts() {
            p.tx.write(ContentType::Handshake, &m, &mut flight).unwrap();
            p.tx.write(ContentType::Handshake, &hello_request, &mut flight)
                .unwrap();
        }
        c.handle_input(&flight).unwrap();
        let (alerts, reply) = finish12(&mut c, &mut p);
        let expected = usize::from(policy == HelloRequestPolicy::RefuseWithNoRenegotiation);
        // One refusal per HelloRequest delivered before the client's flight was written (all of them here).
        assert_eq!(alerts.len(), expected * 5, "{policy:?}");
        assert!(alerts.iter().all(|a| a == &[1, 100]));
        c.handle_input(&reply).unwrap();
        assert!(c.is_established(), "{policy:?}");
    }
    // A HelloRequest with a body is malformed under either policy.
    let (mut c, mut p) = connect12(TestAuth::default());
    c.set_hello_request_policy(HelloRequestPolicy::Ignore);
    let mut w = Vec::new();
    p.tx.write(ContentType::Handshake, &hs(0, &[1]), &mut w)
        .unwrap();
    assert!(c.handle_input(&w).is_err() && c.is_closed());

    // TLS 1.3 has no HelloRequest: type 0 is not a message of that protocol, so it is unexpected_message.
    let (mut c, _s, mut w) = connect13(Ec13);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &p13::frame(0, &[]), &mut out)
        .unwrap();
    assert_eq!(
        c.handle_input(&out),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert!(c.is_dead());
}

#[test]
#[ignore = "not implemented: one write is one record"]
fn one_write_is_one_record() {}

#[test]
#[ignore = "not implemented: client final flight is one buffer"]
fn client_final_flight_is_one_buffer() {}

#[test]
#[ignore = "not implemented: client negotiates tls12 or tls13"]
fn client_negotiates_tls12_or_tls13() {}

#[test]
#[ignore = "not implemented: offer policy is caller supplied"]
fn offer_policy_is_caller_supplied() {}

#[test]
#[ignore = "not implemented: extended main secret policy and report"]
fn extended_main_secret_policy_and_report() {}

#[test]
#[ignore = "not implemented: resumption disabled per connection"]
fn resumption_disabled_per_connection() {}

#[test]
#[ignore = "not implemented: sni absent for ip literal and alpn optional"]
fn sni_absent_for_ip_literal_and_alpn_optional() {}

#[test]
#[ignore = "not implemented: random source failure is an error"]
fn random_source_failure_is_an_error() {}

#[test]
#[ignore = "not implemented: input split at every octet"]
fn input_split_at_every_octet() {}

#[test]
#[ignore = "not implemented: dtls handshake fits 1132 octet datagrams"]
fn dtls_handshake_fits_1132_octet_datagrams() {}

#[test]
#[ignore = "not implemented: dtls retransmit timeouts are settings"]
fn dtls_retransmit_timeouts_are_settings() {}

#[test]
#[ignore = "not implemented: dtls output is one datagram per item"]
fn dtls_output_is_one_datagram_per_item() {}
