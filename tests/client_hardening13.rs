//! The TLS 1.3 client against a hostile server, through the public API: what a peer can make it write after it has
//! closed, what it still does once it has found handshake octets across a key change, how much work a peer can make
//! it do per octet, and what it does with a `record_size_limit` (RFC 8449).
//!
//! The handshakes are made with the crate's own server; what a test then needs of a hostile server is written here
//! with the record layer and, for a forged `EncryptedExtensions`, the published key schedule (RFC 9846 sections 4.5.3
//! and 7.1), so no test depends on what the crate's server is willing to send.

#![allow(clippy::assert_is_empty, clippy::doc_markdown)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tlskit::aead::Aead;
use tlskit::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientCredential, ClientSigner, ServerAuth,
    SignatureScheme, Verdict,
};
use tlskit::gcm::Aes128Gcm;
use tlskit::hash::Hash;
use tlskit::hkdf;
use tlskit::hmac::Hmac;
use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
use tlskit::sha2::Sha256;
use tlskit::tls13::{
    Action, Client, ClientExtension, ClientInputs, Config, Event, Handshake, Server, ServerConfig,
    ServerHandshake, ServerInputs, Signer,
};
use tlskit::{Alert, Error, Result};

/// The client never verifies the server's signature itself (the Authenticator does), so any octets will do.
struct DummySigner;

impl Signer for DummySigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }

    fn sign(&mut self, _content: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![0x30; 70])
    }
}

struct AcceptAll;

impl Authenticator for AcceptAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }

    fn authenticate_client(&mut self, _: &ClientAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
}

/// A client key that counts how often it is asked to sign.
struct CountingSigner(Arc<AtomicUsize>);

impl ClientSigner for CountingSigner {
    fn schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::ECDSA_SECP256R1_SHA256]
    }

    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> Result<Vec<u8>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![0x30; 70])
    }
}

fn server_config() -> ServerConfig {
    ServerConfig {
        certificate_chain: vec![vec![0x30; 100]],
        ..ServerConfig::default()
    }
}

fn server_with(cfg: ServerConfig) -> Server<DummySigner> {
    let inputs = ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    Server::new(cfg, inputs, DummySigner).expect("server")
}

fn client_config() -> Config {
    Config {
        server_name: Some("example.test".into()),
        ..Config::default()
    }
}

fn client_inputs() -> ClientInputs {
    ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    }
}

fn client_with(cfg: Config) -> Client<AcceptAll> {
    Client::new(cfg, client_inputs(), AcceptAll).expect("client")
}

/// The records of `wire`, header included.
fn records(mut wire: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let n = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        out.push(wire[..n].to_vec());
        wire = &wire[n..];
    }
    out
}

fn plain_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![content_type, 3, 3];
    r.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    r.extend_from_slice(payload);
    r
}

fn frame(typ: u8, body: &[u8]) -> Vec<u8> {
    let n = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut m = vec![typ, n[1], n[2], n[3]];
    m.extend_from_slice(body);
    m
}

/// The handshake messages of `stream`, header included.
fn messages(mut stream: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !stream.is_empty() {
        let n = 4 + usize::from(u16::from_be_bytes([stream[2], stream[3]]));
        assert_eq!(stream[1], 0, "a message under 64 KiB");
        out.push(stream[..n].to_vec());
        stream = &stream[n..];
    }
    out
}

fn suite_of(c: &Client<AcceptAll>) -> Tls13Suite {
    let suite = Tls13Suite::from_code(c.handshake().cipher_suite().expect("suite").0).unwrap();
    assert_eq!(suite.hash_len(), 32, "the forgeries below use SHA-256");
    suite
}

/// A completed handshake with the crate's server, and then the server's side of the record layer in the test's hands.
struct Established {
    client: Client<AcceptAll>,
    /// Protects what the "server" sends.
    send: Tls13Sender,
    /// Reads what the client sends.
    recv: Tls13Receiver,
}

fn established_with(cfg: Config, credentials: Vec<ClientCredential>) -> Established {
    let mut s = server_with(server_config());
    let mut c = client_with(cfg);
    c.set_client_credentials(credentials);
    s.handle_input(&c.take_output()).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    s.handle_input(&c.take_output()).unwrap();
    assert!(s.is_connected());
    assert!(c.take_output().is_empty());
    let suite = suite_of(&c);
    let secrets = c.handshake().secrets();
    let mut send = Tls13Sender::new();
    send.install(suite, secrets.server_application_traffic_secret().unwrap())
        .unwrap();
    let mut recv = Tls13Receiver::new();
    recv.install(suite, secrets.client_application_traffic_secret().unwrap())
        .unwrap();
    Established {
        client: c,
        send,
        recv,
    }
}

fn established() -> Established {
    established_with(client_config(), Vec::new())
}

impl Established {
    /// One `KeyUpdate` with `update_requested`, under the current key; the sender then ratchets.
    fn key_update_request(&mut self) -> Vec<u8> {
        let mut wire = Vec::new();
        self.send
            .write(ContentType::Handshake, &[24, 0, 0, 1, 1], &mut wire)
            .unwrap();
        self.send.key_update().unwrap();
        wire
    }

    /// A post-handshake `CertificateRequest` with this context, asking for an ECDSA P-256 signature.
    fn certificate_request(&mut self, context: u8) -> Vec<u8> {
        // certificate_request_context<0..2^8-1>, then extensions<2..2^16-1> holding signature_algorithms (13).
        let body = [1, context, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3];
        let mut wire = Vec::new();
        self.send
            .write(ContentType::Handshake, &frame(13, &body), &mut wire)
            .unwrap();
        wire
    }

    /// The plaintext of each record the client has queued.
    fn read(&mut self) -> Vec<(ContentType, Vec<u8>)> {
        records(&self.client.take_output())
            .iter()
            .map(|r| {
                let rec = self.recv.read(r).unwrap().0.unwrap();
                (rec.content_type, rec.data)
            })
            .collect()
    }
}

// ------------------------------------------------------------------ queued output and closure

#[test]
fn key_update_requests_while_the_client_is_silent_are_answered_once() {
    // RFC 9846 section 4.7.3: several requests received while silent get a single update. Otherwise a caller that
    // does not (or cannot) write holds one queued record for every request the peer sends.
    let mut e = established();
    for _ in 0..50 {
        let wire = e.key_update_request();
        e.client.handle_input(&wire).unwrap();
    }
    e.client.send_application_data(b"EHLO\r\n").unwrap();
    let out = records(&e.client.take_output());
    assert_eq!(out.len(), 2, "one KeyUpdate, then the data");
    let answer = e.recv.read(&out[0]).unwrap().0.unwrap();
    assert_eq!(answer.data, [24, 0, 0, 1, 0]);
    e.recv.key_update().unwrap();
    let data = e.recv.read(&out[1]).unwrap().0.unwrap();
    assert_eq!(data.data, b"EHLO\r\n");
    // A later request is answered again, by the call that hands the octets out when nothing else is written.
    for _ in 0..3 {
        let wire = e.key_update_request();
        e.client.handle_input(&wire).unwrap();
    }
    let out = e.read();
    assert_eq!(out, [(ContentType::Handshake, vec![24, 0, 0, 1, 0])]);
    e.recv.key_update().unwrap();
    // And as a flight of its own.
    let wire = e.key_update_request();
    e.client.handle_input(&wire).unwrap();
    let flight = e.client.take_flight().expect("the answer");
    assert_eq!(records(&flight).len(), 1);
    assert_eq!(
        e.recv.read(&flight).unwrap().0.unwrap().data,
        [24, 0, 0, 1, 0]
    );
    assert_eq!(e.client.take_flight(), None);
    assert!(e.client.take_output().is_empty());
}

#[test]
fn nothing_is_written_after_close_notify() {
    // RFC 9846 section 6.1: after close_notify the sender sends no more messages.
    let mut e = established();
    e.client.close();
    assert_eq!(e.read(), [(ContentType::Alert, vec![1, 0])]);
    let wire = e.key_update_request();
    e.client.handle_input(&wire).unwrap();
    assert!(e.client.take_output().is_empty(), "a KeyUpdate answer");
    assert_eq!(e.client.take_flight(), None);
    // The read side is still open.
    let mut data = Vec::new();
    e.send
        .write(ContentType::ApplicationData, b"bye", &mut data)
        .unwrap();
    e.client.handle_input(&data).unwrap();
    assert_eq!(
        e.client.poll_event(),
        Some(Event::ApplicationData(b"bye".to_vec()))
    );
    // Not an error alert either.
    let mut bad = Vec::new();
    e.send
        .write(ContentType::Handshake, &[4, 0, 0, 0], &mut bad)
        .unwrap();
    assert!(e.client.handle_input(&bad).is_err());
    assert!(e.client.is_dead());
    assert!(e.client.take_output().is_empty(), "an alert");
    assert_eq!(e.client.poll_event(), None, "no alert was sent");
}

#[test]
fn a_key_update_owed_at_close_is_dropped() {
    // A request that was not answered before `close` is not answered after it, and the sending secret stays where
    // the peer believes it is.
    let mut e = established();
    let wire = e.key_update_request();
    e.client.handle_input(&wire).unwrap();
    let secret = |c: &Client<AcceptAll>| {
        let s = c.handshake().secrets();
        s.client_application_traffic_secret().unwrap().to_vec()
    };
    let before = secret(&e.client);
    e.client.close();
    assert_eq!(e.read(), [(ContentType::Alert, vec![1, 0])]);
    assert!(e.client.take_output().is_empty());
    assert_eq!(e.client.take_flight(), None);
    assert_eq!(secret(&e.client), before);
}

#[test]
fn a_certificate_request_after_close_is_not_answered() {
    // RFC 9846 section 4.7.2 and 6.1: a client that offered post_handshake_auth answers a CertificateRequest with
    // Certificate, CertificateVerify and Finished; after its close_notify it sends nothing, and signs nothing.
    let signed = Arc::new(AtomicUsize::new(0));
    let mut cfg = client_config();
    cfg.extensions.push(ClientExtension::PostHandshakeAuth);
    let credential = ClientCredential::new(
        vec![vec![0x30; 80]],
        Box::new(CountingSigner(signed.clone())),
    );
    let mut e = established_with(cfg, vec![credential]);
    let wire = e.certificate_request(1);
    e.client.handle_input(&wire).unwrap();
    let answer: Vec<u8> = e.read().into_iter().flat_map(|(_, d)| d).collect();
    let types: Vec<u8> = messages(&answer).iter().map(|m| m[0]).collect();
    assert_eq!(types, [11, 15, 20], "the request is answered while open");
    assert_eq!(signed.load(Ordering::SeqCst), 1);

    e.client.close();
    assert_eq!(e.read(), [(ContentType::Alert, vec![1, 0])]);
    let wire = e.certificate_request(2);
    e.client.handle_input(&wire).unwrap();
    // Requests that are not answered are not counted against the limit on untaken answers.
    for n in 3..30 {
        let wire = e.certificate_request(n);
        e.client.handle_input(&wire).unwrap();
    }
    assert!(e.client.take_output().is_empty(), "an answer after close");
    assert_eq!(signed.load(Ordering::SeqCst), 1, "a signature after close");
    assert!(!e.client.is_dead());
}

#[test]
fn a_server_cannot_make_the_client_hold_any_number_of_authentication_answers() {
    // RFC 9846 section 4.7.2: each CertificateRequest is answered with a chain and a signature. Eight answers may
    // wait to be taken; the ninth request ends the connection, unsigned.
    let signed = Arc::new(AtomicUsize::new(0));
    let mut cfg = client_config();
    cfg.extensions.push(ClientExtension::PostHandshakeAuth);
    let credential = ClientCredential::new(
        vec![vec![0x30; 80]],
        Box::new(CountingSigner(signed.clone())),
    );
    let mut e = established_with(cfg, vec![credential]);
    let answers = |e: &mut Established| {
        let plain: Vec<u8> = e.read().into_iter().flat_map(|(_, d)| d).collect();
        messages(&plain).iter().filter(|m| m[0] == 20).count()
    };
    // Taking the output, at once or as flights, starts the count again.
    let mut n = 0;
    for _ in 0..3 {
        for _ in 0..8 {
            n += 1;
            let wire = e.certificate_request(n);
            e.client.handle_input(&wire).unwrap();
        }
        assert_eq!(answers(&mut e), 8);
    }
    for _ in 0..8 {
        n += 1;
        let wire = e.certificate_request(n);
        e.client.handle_input(&wire).unwrap();
    }
    while let Some(flight) = e.client.take_flight() {
        for r in records(&flight) {
            e.recv.read(&r).unwrap();
        }
    }
    for _ in 0..8 {
        n += 1;
        let wire = e.certificate_request(n);
        e.client.handle_input(&wire).unwrap();
    }
    assert!(!e.client.is_dead());
    let signatures = signed.load(Ordering::SeqCst);
    assert_eq!(signatures, 40);
    let wire = e.certificate_request(n + 1);
    assert_eq!(
        e.client.handle_input(&wire),
        Err(Error::Alert(Alert::GeneralError))
    );
    assert!(e.client.is_dead());
    assert_eq!(signed.load(Ordering::SeqCst), signatures);
    let out = e.read();
    assert_eq!(out.last(), Some(&(ContentType::Alert, vec![2, 117])));
}

#[test]
fn close_before_the_server_flight_is_the_last_thing_written() {
    // Compatibility mode, so that the flight that is not written would have begun with a ChangeCipherSpec; and the
    // server asks for a certificate, so that it would have held a signature made with the caller's key.
    let signed = Arc::new(AtomicUsize::new(0));
    let mut cfg = client_config();
    cfg.compatibility_mode = true;
    let mut inputs = client_inputs();
    inputs.legacy_session_id = vec![0x44; 32];
    let mut server = server_config();
    server.client_auth = Some(ClientAuthConfig::required());
    let mut s = server_with(server).with_client_authenticator(Box::new(AcceptAll));
    let mut c = Client::new(cfg, inputs, AcceptAll).expect("client");
    c.set_client_credentials(vec![ClientCredential::new(
        vec![vec![0x30; 80]],
        Box::new(CountingSigner(signed.clone())),
    )]);
    s.handle_input(&c.take_output()).unwrap();
    c.close();
    assert_eq!(c.take_output(), plain_record(21, &[1, 0]));
    let flight = s.take_output();
    assert_eq!(records(&flight)[1], plain_record(20, &[1]));
    // The handshake ended with the close_notify: its Finished can no longer be sent, so the server's flight is not
    // read. No completion is reported, no key is kept and nothing is signed.
    assert_eq!(
        c.handle_input(&flight),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert_eq!(c.poll_event(), None, "HandshakeComplete or an alert");
    assert_eq!(signed.load(Ordering::SeqCst), 0, "a CertificateVerify");
    assert!(c.take_output().is_empty(), "a flight after close_notify");
    assert_eq!(c.take_flight(), None);
    assert!(!c.is_connected());
    let secrets = c.handshake().secrets();
    assert!(secrets.client_handshake_traffic_secret().is_none());
    assert!(secrets.client_application_traffic_secret().is_none());
    assert!(secrets.server_application_traffic_secret().is_none());
}

#[test]
fn the_engine_ends_the_handshake_at_its_close_notify() {
    // The same for a caller that drives `Handshake` with a record layer of its own: after close() before completion
    // the engine reads no handshake message and queues nothing, whatever the caller does with what it would have
    // been told to send.
    let signed = Arc::new(AtomicUsize::new(0));
    let mut c = Handshake::new(client_config(), client_inputs(), AcceptAll).expect("client");
    c.set_client_credentials(vec![ClientCredential::new(
        vec![vec![0x30; 80]],
        Box::new(CountingSigner(signed.clone())),
    )]);
    let inputs = ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut server = server_config();
    server.client_auth = Some(ClientAuthConfig::required());
    let mut s = ServerHandshake::new(server, inputs, DummySigner)
        .expect("server")
        .with_client_authenticator(Box::new(AcceptAll));
    for m in sent(|| c.poll()) {
        s.handle_message(&m).unwrap();
    }
    let flight = sent(|| s.poll());
    let types: Vec<u8> = flight.iter().map(|m| m[0]).collect();
    assert_eq!(types, [2, 8, 13, 11, 15, 20]);
    // The ServerHello is read; the close comes in the middle of the server's flight.
    c.handle_message(&flight[0]).unwrap();
    while c.poll().is_some() {}
    c.close();
    assert!(matches!(c.poll(), Some(Action::Alert(Alert::CloseNotify))));
    assert!(c.poll().is_none());
    for m in &flight[1..] {
        assert_eq!(
            c.handle_message(m),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
        assert!(c.poll().is_none(), "an action after close_notify");
    }
    assert!(!c.is_connected());
    assert_eq!(signed.load(Ordering::SeqCst), 0, "a CertificateVerify");
    assert!(c.secrets().client_handshake_traffic_secret().is_none());
    assert!(c.secrets().client_application_traffic_secret().is_none());
}

/// The handshake messages among the actions `poll` yields until it has none.
fn sent(mut poll: impl FnMut() -> Option<Action>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(action) = poll() {
        if let Action::SendHandshake { message, .. } = action {
            out.push(message);
        }
    }
    out
}

#[test]
fn the_engine_queues_no_key_update_after_its_close_notify() {
    // The same rule for a caller that drives `Handshake` with a record layer of its own (and answers each request at
    // once, as the engine does when it is not told otherwise): message level, no records.
    let mut c = Handshake::new(client_config(), client_inputs(), AcceptAll).expect("client");
    let inputs = ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut s = ServerHandshake::new(server_config(), inputs, DummySigner).expect("server");
    for m in sent(|| c.poll()) {
        s.handle_message(&m).unwrap();
    }
    for m in sent(|| s.poll()) {
        c.handle_message(&m).unwrap();
    }
    for m in sent(|| c.poll()) {
        s.handle_message(&m).unwrap();
    }
    assert!(c.is_connected() && s.is_connected());
    // Open: a request is answered at once.
    c.handle_message(&[24, 0, 0, 1, 1]).unwrap();
    assert_eq!(sent(|| c.poll()), [vec![24, 0, 0, 1, 0]]);
    c.close();
    assert!(matches!(c.poll(), Some(Action::Alert(Alert::CloseNotify))));
    c.handle_message(&[24, 0, 0, 1, 1]).unwrap();
    let after: Vec<Action> = core::iter::from_fn(|| c.poll()).collect();
    assert!(
        matches!(after.as_slice(), [Action::SetReadKeys { .. }]),
        "the receiving keys still change; nothing is sent"
    );
}

// ------------------------------------------------------------------ handshake data across a key change

/// A handshake up to the server's flight, which the test takes apart: the ServerHello record as sent, and the
/// protected handshake messages in the clear.
struct ServerFlight {
    client: Client<AcceptAll>,
    client_hello: Vec<u8>,
    server_hello_record: Vec<u8>,
    messages: Vec<Vec<u8>>,
    suite: Tls13Suite,
    server_handshake_secret: Vec<u8>,
    client_handshake_secret: Vec<u8>,
}

fn server_flight(
    cfg: Config,
    server: ServerConfig,
    credentials: Vec<ClientCredential>,
) -> ServerFlight {
    let mut s = server_with(server).with_client_authenticator(Box::new(AcceptAll));
    let mut c = client_with(cfg);
    c.set_client_credentials(credentials);
    let hello = c.take_output();
    s.handle_input(&hello).unwrap();
    let flight = records(&s.take_output());
    let suite = Tls13Suite::from_code(s.handshake().cipher_suite().unwrap().0).unwrap();
    assert_eq!(suite.hash_len(), 32, "the forgeries below use SHA-256");
    let secrets = s.handshake().secrets();
    let server_handshake_secret = secrets.server_handshake_traffic_secret().unwrap().to_vec();
    let client_handshake_secret = secrets.client_handshake_traffic_secret().unwrap().to_vec();
    let mut rx = Tls13Receiver::new();
    rx.install(suite, &server_handshake_secret).unwrap();
    let mut stream = Vec::new();
    for r in &flight[1..] {
        assert_eq!(r[0], 23, "no compatibility ChangeCipherSpec here");
        stream.extend(rx.read(r).unwrap().0.unwrap().data);
    }
    ServerFlight {
        client: c,
        client_hello: hello[5..].to_vec(),
        server_hello_record: flight[0].clone(),
        messages: messages(&stream),
        suite,
        server_handshake_secret,
        client_handshake_secret,
    }
}

impl ServerFlight {
    /// The ServerHello record and `stream` as one record under the server's handshake key.
    fn wire(&self, stream: &[u8]) -> Vec<u8> {
        let mut tx = Tls13Sender::new();
        tx.install(self.suite, &self.server_handshake_secret)
            .unwrap();
        let mut wire = self.server_hello_record.clone();
        tx.write(ContentType::Handshake, stream, &mut wire).unwrap();
        wire
    }

    /// The server's flight with its EncryptedExtensions replaced by one that holds `extensions` alone, and a
    /// Finished that fits (RFC 9846 section 4.5.3: an HMAC under the `finished` key of the server's handshake secret
    /// over the transcript hash). The CertificateVerify is left as it was: the test's Authenticator accepts anything.
    fn with_encrypted_extensions(&self, extensions: &[u8]) -> Vec<u8> {
        let mut body = u16::try_from(extensions.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        body.extend_from_slice(extensions);
        let types: Vec<u8> = self.messages.iter().map(|m| m[0]).collect();
        assert_eq!(types, [8, 11, 15, 20]);
        let mut stream = frame(8, &body);
        stream.extend_from_slice(&self.messages[1]);
        stream.extend_from_slice(&self.messages[2]);
        let mut transcript = self.client_hello.clone();
        transcript.extend_from_slice(&self.server_hello_record[5..]);
        transcript.extend_from_slice(&stream);
        let mut key = [0u8; 32];
        hkdf::expand_label::<Sha256>(&self.server_handshake_secret, b"finished", b"", &mut key)
            .unwrap();
        let verify = Hmac::<Sha256>::mac(&key, Sha256::digest(&transcript).as_bytes());
        stream.extend(frame(20, verify.as_bytes()));
        self.wire(&stream)
    }
}

#[test]
fn a_finished_followed_by_octets_in_its_record_sends_no_client_flight() {
    // RFC 9846 section 5.1: the message before a key change ends its record. The server asked for a certificate, so
    // the flight that must not be sent holds a signature made with the caller's key.
    let signed = Arc::new(AtomicUsize::new(0));
    let credential = ClientCredential::new(
        vec![vec![0x30; 80]],
        Box::new(CountingSigner(signed.clone())),
    );
    let mut server = server_config();
    server.client_auth = Some(ClientAuthConfig::required());
    let mut f = server_flight(client_config(), server, vec![credential]);
    let types: Vec<u8> = f.messages.iter().map(|m| m[0]).collect();
    assert_eq!(
        types,
        [8, 13, 11, 15, 20],
        "a CertificateRequest is in the flight"
    );
    let mut stream = f.messages.concat();
    stream.push(24);
    let wire = f.wire(&stream);
    assert_eq!(
        f.client.handle_input(&wire),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert!(f.client.is_dead());
    assert!(!f.client.is_connected());
    assert_eq!(
        f.client.poll_event(),
        Some(Event::AlertSent(Alert::UnexpectedMessage))
    );
    assert_eq!(f.client.poll_event(), None, "no HandshakeComplete");
    // The alert alone, under the key in force: the client's handshake key.
    let out = records(&f.client.take_output());
    assert_eq!(out.len(), 1, "the alert alone");
    let mut rx = Tls13Receiver::new();
    rx.install(f.suite, &f.client_handshake_secret).unwrap();
    let alert = rx.read(&out[0]).unwrap().0.unwrap();
    assert_eq!(alert.content_type, ContentType::Alert);
    assert_eq!(alert.data, [2, Alert::UnexpectedMessage.to_u8()]);
    // And the Finished was not read: no signature was made for a flight that is not sent.
    assert_eq!(signed.load(Ordering::SeqCst), 0, "a CertificateVerify");
}

#[test]
fn the_same_flight_without_the_trailing_octet_is_answered() {
    // The control for the test above: the dissected and re-sealed flight is a good one.
    let signed = Arc::new(AtomicUsize::new(0));
    let credential = ClientCredential::new(
        vec![vec![0x30; 80]],
        Box::new(CountingSigner(signed.clone())),
    );
    let mut server = server_config();
    server.client_auth = Some(ClientAuthConfig::required());
    let mut f = server_flight(client_config(), server, vec![credential]);
    let wire = f.wire(&f.messages.concat());
    f.client.handle_input(&wire).unwrap();
    assert_eq!(f.client.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(signed.load(Ordering::SeqCst), 1);
    let mut rx = Tls13Receiver::new();
    rx.install(f.suite, &f.client_handshake_secret).unwrap();
    let stream: Vec<u8> = records(&f.client.take_output())
        .iter()
        .flat_map(|r| rx.read(r).unwrap().0.unwrap().data)
        .collect();
    let types: Vec<u8> = messages(&stream).iter().map(|m| m[0]).collect();
    assert_eq!(types, [11, 15, 20]);
}

// ------------------------------------------------------------------ work per octet

fn time(f: impl FnOnce()) -> Duration {
    let t = Instant::now();
    f();
    t.elapsed()
}

/// The quickest of three runs, so that a busy machine does not look like a quadratic one.
fn assert_about_linear(small: usize, run: impl Fn(usize) -> Duration) {
    let best = |n| (0..3).map(|_| run(n)).min().unwrap();
    let (a, b) = (best(small), best(small * 8));
    assert!(
        b < a * 20 + Duration::from_millis(20),
        "eight times the input cost {b:?} against {a:?}"
    );
}

#[test]
fn many_small_records_in_one_input_cost_linear_time() {
    // The same work at two sizes, eight times apart: linear work grows about eightfold, quadratic work about
    // sixty-fourfold.
    let run = |n: usize| {
        let mut c = client_with(client_config());
        assert!(!c.take_output().is_empty());
        // RFC 9846 section 5: the dummy change_cipher_spec is dropped, any number of times before the Finished.
        let flood = plain_record(20, &[1]).repeat(n);
        time(|| c.handle_input(&flood).unwrap())
    };
    assert_about_linear(10_000, run);
}

#[test]
fn records_after_a_partial_one_are_read_across_calls() {
    // The read position is kept between calls: a record cut anywhere, and several records in one call.
    let mut e = established();
    let mut wire = Vec::new();
    for word in [&b"one"[..], b"two", b"three"] {
        e.send
            .write(ContentType::ApplicationData, word, &mut wire)
            .unwrap();
    }
    let (a, b) = wire.split_at(wire.len() / 2);
    for part in [&a[..7], &a[7..], &b[..1], &b[1..]] {
        e.client.handle_input(part).unwrap();
    }
    for word in [&b"one"[..], b"two", b"three"] {
        assert_eq!(
            e.client.poll_event(),
            Some(Event::ApplicationData(word.to_vec()))
        );
    }
    assert_eq!(e.client.poll_event(), None);
}

// ------------------------------------------------------------------ record_size_limit

fn limit_config(value: u16) -> Config {
    let mut cfg = client_config();
    cfg.extensions.push(ClientExtension::Raw {
        typ: 28,
        data: value.to_be_bytes().to_vec(),
    });
    cfg
}

/// `record_size_limit` (28) with this value, as one extension.
fn limit_extension(value: u16) -> Vec<u8> {
    let v = value.to_be_bytes();
    vec![0, 28, 0, 2, v[0], v[1]]
}

#[test]
fn a_record_size_limit_in_range_is_offered_and_one_out_of_range_refused() {
    // RFC 8449 section 4: 64 (paragraph 10) to 2^14 + 1, the maximum of TLS 1.3 (paragraph 6).
    for value in [0, 63, 0x4002] {
        assert!(
            matches!(
                Client::new(limit_config(value), client_inputs(), AcceptAll),
                Err(Error::Invalid(_))
            ),
            "{value}"
        );
    }
    let mut odd = limit_config(0x4001);
    odd.extensions.pop();
    odd.extensions.push(ClientExtension::Raw {
        typ: 28,
        data: vec![0x40, 0x01, 0],
    });
    assert!(matches!(
        Client::new(odd, client_inputs(), AcceptAll),
        Err(Error::Invalid(_))
    ));
    for value in [64, 512, 0x4001] {
        let hello = client_with(limit_config(value)).take_output();
        let wanted = limit_extension(value);
        assert!(hello.windows(wanted.len()).any(|w| w == wanted.as_slice()));
    }
}

#[test]
fn a_record_over_the_smaller_advertised_limit_is_record_overflow() {
    // RFC 8449 section 4 paragraph 8: 512 octets of TLSInnerPlaintext are taken and 513 are not.
    for (content, over) in [(511, false), (512, true)] {
        let f = server_flight(limit_config(512), server_config(), Vec::new());
        let wire = f.with_encrypted_extensions(&limit_extension(0x4001));
        let mut c = f.client;
        c.handle_input(&wire).unwrap();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        let _ = c.take_output();
        let secret = c
            .handshake()
            .secrets()
            .server_application_traffic_secret()
            .unwrap()
            .to_vec();
        let mut inner = vec![7u8; content];
        inner.push(23);
        let r = c.handle_input(&seal_first_record(&secret, inner));
        if over {
            assert_eq!(r, Err(Error::Alert(Alert::RecordOverflow)));
        } else {
            assert_eq!(r, Ok(()));
        }
    }
}

#[test]
fn the_servers_record_size_limit_bounds_every_record_the_client_sends() {
    // RFC 8449 section 4: no protected record may hold more plaintext than the peer's limit, which in TLS 1.3 counts
    // the whole TLSInnerPlaintext, content type octet included.
    let f = server_flight(limit_config(0x4001), server_config(), Vec::new());
    let wire = f.with_encrypted_extensions(&limit_extension(64));
    let mut c = f.client;
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(c.handshake().peer_record_size_limit(), Some(64));
    let finished = records(&c.take_output());
    assert_eq!(finished.len(), 1, "a Finished of 36 octets fits");
    let mut recv = Tls13Receiver::new();
    recv.install(
        suite_of(&c),
        c.handshake()
            .secrets()
            .client_application_traffic_secret()
            .unwrap(),
    )
    .unwrap();
    let data: Vec<u8> = (0..200u8).collect();
    c.send_application_data(&data).unwrap();
    let out = records(&c.take_output());
    let mut got = Vec::new();
    let mut sizes = Vec::new();
    for r in &out {
        // content, the content type octet and the 16-octet tag
        assert!(r.len() - 5 <= 64 + 16, "a record of {} octets", r.len() - 5);
        let rec = recv.read(r).unwrap().0.unwrap();
        assert_eq!(rec.content_type, ContentType::ApplicationData);
        sizes.push(rec.data.len());
        got.extend(rec.data);
    }
    assert_eq!(sizes, [63, 63, 63, 11]);
    assert_eq!(got, data);
}

#[test]
fn a_handshake_without_the_servers_answer_keeps_full_records() {
    // The control: the same forged flight without the extension, and records of 2^14 octets.
    let f = server_flight(limit_config(0x4001), server_config(), Vec::new());
    let wire = f.with_encrypted_extensions(&[]);
    let mut c = f.client;
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(c.handshake().peer_record_size_limit(), None);
    let _ = c.take_output();
    c.send_application_data(&[7; 200]).unwrap();
    assert_eq!(records(&c.take_output()).len(), 1);
    // And the largest value changes nothing.
    let f = server_flight(limit_config(0x4001), server_config(), Vec::new());
    let wire = f.with_encrypted_extensions(&limit_extension(0x4001));
    let mut c = f.client;
    c.handle_input(&wire).unwrap();
    assert_eq!(c.handshake().peer_record_size_limit(), Some(0x4001));
    let _ = c.take_output();
    c.send_application_data(&[7; 0x4000]).unwrap();
    assert_eq!(records(&c.take_output()).len(), 1);
}

#[test]
fn a_record_size_limit_out_of_range_from_the_server_is_illegal_parameter() {
    // RFC 8449 section 4: a value below 64 must be answered with illegal_parameter; a client may do the same for a
    // value above the maximum of the negotiated version, and this one does.
    for value in [0, 63, 0x4002, 0xffff] {
        let f = server_flight(limit_config(0x4001), server_config(), Vec::new());
        let wire = f.with_encrypted_extensions(&limit_extension(value));
        let mut c = f.client;
        assert_eq!(
            c.handle_input(&wire),
            Err(Error::Alert(Alert::IllegalParameter)),
            "{value}"
        );
        assert!(c.is_dead());
        assert_eq!(c.handshake().peer_record_size_limit(), None);
    }
    // Not `uint16`: one octet, and three.
    for body in [&[0, 28, 0, 1, 64][..], &[0, 28, 0, 3, 0, 64, 0]] {
        let f = server_flight(limit_config(0x4001), server_config(), Vec::new());
        let wire = f.with_encrypted_extensions(body);
        let mut c = f.client;
        assert_eq!(c.handle_input(&wire), Err(Error::Alert(Alert::DecodeError)));
        assert!(c.is_dead());
    }
    // An answer to an extension the client did not offer is refused as before.
    let f = server_flight(client_config(), server_config(), Vec::new());
    let wire = f.with_encrypted_extensions(&limit_extension(64));
    let mut c = f.client;
    assert_eq!(
        c.handle_input(&wire),
        Err(Error::Alert(Alert::UnsupportedExtension))
    );
}

#[test]
fn an_answer_with_both_max_fragment_length_and_record_size_limit_is_illegal_parameter() {
    // RFC 8449 section 5: a client treats receipt of both as a fatal error. A caller can offer both as raw
    // extensions (max_fragment_length is type 1, RFC 6066 section 4; the value 1 is 2^9).
    let both = || {
        let mut cfg = limit_config(0x4001);
        cfg.extensions.push(ClientExtension::Raw {
            typ: 1,
            data: vec![1],
        });
        cfg
    };
    let fragment_length = [0, 1, 0, 1, 1];
    for limit_first in [false, true] {
        let answer = if limit_first {
            [&limit_extension(64)[..], &fragment_length].concat()
        } else {
            [&fragment_length[..], &limit_extension(64)].concat()
        };
        let f = server_flight(both(), server_config(), Vec::new());
        let wire = f.with_encrypted_extensions(&answer);
        let mut c = f.client;
        assert_eq!(
            c.handle_input(&wire),
            Err(Error::Alert(Alert::IllegalParameter))
        );
        assert!(c.is_dead());
        assert_eq!(c.handshake().peer_record_size_limit(), None);
        assert_eq!(
            c.poll_event(),
            Some(Event::AlertSent(Alert::IllegalParameter))
        );
    }
    // The controls: either one alone, offered the same way, is an answer the engine takes.
    let f = server_flight(both(), server_config(), Vec::new());
    let wire = f.with_encrypted_extensions(&limit_extension(64));
    let mut c = f.client;
    c.handle_input(&wire).unwrap();
    assert_eq!(c.handshake().peer_record_size_limit(), Some(64));
    let f = server_flight(both(), server_config(), Vec::new());
    let wire = f.with_encrypted_extensions(&fragment_length);
    let mut c = f.client;
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(c.handshake().peer_record_size_limit(), None);
}

/// One protected record under `secret` (TLS_AES_128_GCM_SHA256) with this TLSInnerPlaintext, which the crate's sender
/// would not write: key and IV by RFC 9846 section 7.3, the nonce of the first record by section 5.3.
fn seal_first_record(secret: &[u8], mut inner: Vec<u8>) -> Vec<u8> {
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    hkdf::expand_label::<Sha256>(secret, b"key", b"", &mut key).unwrap();
    hkdf::expand_label::<Sha256>(secret, b"iv", b"", &mut iv).unwrap();
    let mut record = vec![23, 3, 3];
    record.extend_from_slice(&u16::try_from(inner.len() + 16).unwrap().to_be_bytes());
    inner.extend_from_slice(&[0u8; 16]);
    Aes128Gcm::new(&key)
        .unwrap()
        .seal(&iv, &record, &mut inner)
        .unwrap();
    record.extend_from_slice(&inner);
    record
}

/// A client that advertised 2^14 + 1, was answered, and completed; and the server's application traffic secret.
fn limit_advertised() -> (Client<AcceptAll>, Vec<u8>) {
    let f = server_flight(limit_config(0x4001), server_config(), Vec::new());
    assert_eq!(f.suite, Tls13Suite::Aes128GcmSha256);
    let wire = f.with_encrypted_extensions(&limit_extension(0x4001));
    let mut c = f.client;
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let _ = c.take_output();
    let secret = c
        .handshake()
        .secrets()
        .server_application_traffic_secret()
        .unwrap()
        .to_vec();
    (c, secret)
}

#[test]
fn a_full_record_within_the_advertised_limit_is_read() {
    // The control for the test below: the hand-sealed record is a good one. 2^14 octets of content and the
    // content type octet are 2^14 + 1 octets of TLSInnerPlaintext, the limit this client advertised.
    let (mut c, secret) = limit_advertised();
    let mut inner = vec![7u8; 1 << 14];
    inner.push(23);
    c.handle_input(&seal_first_record(&secret, inner)).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(vec![7u8; 1 << 14]))
    );
}

#[test]
fn a_padded_record_over_the_advertised_record_size_limit_is_record_overflow() {
    // RFC 8449 section 4: the limit counts the whole TLSInnerPlaintext, padding included (paragraph 5), and a TLS
    // endpoint that receives a record over the limit it advertised answers with record_overflow (paragraph 8). Here:
    // 2^14 octets of content, the content type octet and one octet of padding, 2^14 + 2 in all.
    let (mut c, secret) = limit_advertised();
    let mut inner = vec![7u8; 1 << 14];
    inner.extend_from_slice(&[23, 0]);
    assert_eq!(
        c.handle_input(&seal_first_record(&secret, inner)),
        Err(Error::Alert(Alert::RecordOverflow))
    );
    assert_eq!(
        c.poll_event(),
        Some(Event::AlertSent(Alert::RecordOverflow))
    );
}
