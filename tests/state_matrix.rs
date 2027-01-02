//! State matrix (audit W3-J): each handshake message type, and each non-handshake content type, delivered to every
//! engine in every state a scripted handshake reaches.
//!
//! The legal sets and the expected alert are written from the specifications, not read from the engines
//! (`docs/sources.md`, "State matrix"): a handshake message in an unexpected order ends the connection with
//! `unexpected_message` (RFC 9846 section 4; RFC 5246 sections 7.4 and 7.2.2; RFC 2246 sections 7.4 and 7.2.2;
//! RFC 9147 section 5.2 and RFC 6347 section 4.2.2 give the `message_seq` at which a DTLS message is processed at all).
//!
//! A state is a prefix of the inputs a real peer sends. Each probe gets a fresh engine, replays the prefix, and then
//! delivers one message. A message of a type the state permits is only required not to be refused as out of order.

// Test code: casts of small fixed lengths and protocol names in prose.
#![allow(clippy::pedantic)]

mod common;
mod dtls13_support;
mod dtls_support;
mod legacy_support;
mod tls12_support;

use tlskit::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientCredential, ClientSigner, ServerAuth,
    SignatureScheme, Verdict,
};
use tlskit::resume::Policy12;
use tlskit::rsa::RsaPublicKey;
use tlskit::tls12::{self, Output, Resume12};
use tlskit::tls12_msg::{CipherSuite as Cs12, NamedGroup as Ng12};
use tlskit::tls12_server as s12;
use tlskit::tls12_server_resume::Resumption12;
use tlskit::tls13::{self, Action, ClientExtension, PskConfig, ResumeConfig};
use tlskit::tls13_server_resume::{
    EarlyDataPolicy, ReplayDefence, ReplayState, Resumption13, TicketKey,
};
use tlskit::{Alert, Error};

const UM: Alert = Alert::UnexpectedMessage;

/// A handshake message of type `t` with an empty body.
fn empty(t: u8) -> Vec<u8> {
    vec![t, 0, 0, 0]
}

fn all_types() -> Vec<u8> {
    (0..=255).collect()
}

/// The types worth replaying an expensive handshake for: every defined one, and some that are not.
fn some_types() -> Vec<u8> {
    vec![
        0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 21, 22, 23, 24, 25, 67, 254, 255,
    ]
}

// ====================================================================================================== message level

/// One input of the engine under test.
#[derive(Clone, Debug)]
enum In {
    Hs(Vec<u8>),
    /// The peer's ChangeCipherSpec (TLS 1.2).
    Ccs,
    /// The caller answers a deferred authentication (TLS 1.3 client).
    Resolve,
    /// The caller asks for post-handshake authentication (TLS 1.3 server).
    Request,
}

trait Machine {
    /// Delivers a genuine input.
    fn input(&mut self, i: &In) -> Result<(), Error>;
    /// Delivers a handshake message; returns the result and the alerts the engine queued.
    fn probe(&mut self, m: &[u8]) -> (Result<(), Error>, Vec<Alert>);
    /// The engine reports itself dead and holds nothing usable.
    fn dead(&mut self) -> Result<(), String>;
}

/// Replays `inputs[..k]` into a fresh engine.
fn at<M: Machine>(build: &dyn Fn() -> M, inputs: &[In], k: usize, what: &str) -> M {
    let mut m = build();
    for (n, i) in inputs[..k].iter().enumerate() {
        m.input(i)
            .unwrap_or_else(|e| panic!("{what}: replaying input {n}: {e:?}"));
    }
    m
}

struct Table<'a> {
    name: &'a str,
    inputs: &'a [In],
    /// For each state `k` (after `k` inputs, so one more entry than inputs): the types the specification permits.
    legal: &'a [&'a [u8]],
    /// Types judged elsewhere (TLS 1.2 `HelloRequest`).
    ignored: &'a [u8],
    /// `(state, type)` pairs that are not judged.
    skip: &'a [(usize, u8)],
}

/// Every probe of `types` (empty body) and of `pool` (genuine messages) at every state. Returns the failures.
fn matrix<M: Machine>(
    t: &Table<'_>,
    build: &dyn Fn() -> M,
    types: &[u8],
    pool: &[Vec<u8>],
    failures: &mut Vec<String>,
) -> usize {
    assert_eq!(
        t.legal.len(),
        t.inputs.len() + 1,
        "{}: one legal set per state",
        t.name
    );
    let mut probes: Vec<(Vec<u8>, bool)> = types.iter().map(|&x| (empty(x), false)).collect();
    probes.extend(pool.iter().map(|m| (m.clone(), true)));
    let mut n = 0;
    for (k, legal) in t.legal.iter().enumerate() {
        for (p, genuine) in &probes {
            let ty = p[0];
            if t.ignored.contains(&ty)
                || t.skip.contains(&(k, ty))
                || (*genuine && legal.contains(&ty))
            {
                continue;
            }
            n += 1;
            let what = format!(
                "{} state {k} type {ty}{}",
                t.name,
                if *genuine { " (genuine body)" } else { "" }
            );
            let mut m = at(build, t.inputs, k, &what);
            let (r, alerts) = m.probe(p);
            if legal.contains(&ty) {
                if r.is_err() && alerts == [UM] {
                    failures.push(format!(
                        "{what}: a permitted type was refused as out of order"
                    ));
                }
                continue;
            }
            if r.is_ok() || alerts != [UM] {
                failures.push(format!("{what}: got {r:?}, alerts {alerts:?}"));
                continue;
            }
            if let Err(e) = m.dead() {
                failures.push(format!("{what}: {e}"));
                continue;
            }
            // Nothing is taken afterwards, and no second alert is queued.
            let next = match t.inputs.get(k) {
                Some(In::Hs(x)) => x.clone(),
                _ => empty(20),
            };
            let (r, alerts) = m.probe(&next);
            if r.is_ok() || !alerts.is_empty() {
                failures.push(format!(
                    "{what}: after the refusal {r:?}, alerts {alerts:?}"
                ));
            }
        }
    }
    n
}

fn report(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{} failures, first ones:\n{}",
        failures.len(),
        failures[..failures.len().min(25)].join("\n")
    );
}

// ------------------------------------------------------------------------------------------------- shared TLS 1.3 parts

const T0: u64 = 1_000_000;
const T1: u64 = T0 + 5_000;
const SIGNATURE: &[u8] = &[0x30, 6, 2, 1, 2, 2, 1, 2];
const PHA_CONTEXT: &[u8] = b"pha-context-0001";

/// Signs nothing: the peers accept any signature, and the Finished covers it.
struct Cheap13;

impl tls13::Signer for Cheap13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(SIGNATURE.to_vec())
    }
}

#[derive(Default)]
struct Auth {
    defer: bool,
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        if self.defer {
            Verdict::Defer
        } else {
            Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
        }
    }
    fn authenticate_client(&mut self, _: &ClientAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
    fn authenticate_rsa_key_transport(
        &mut self,
        _: Option<&str>,
        _: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        Ok(tls12_support::rsa_public())
    }
}

struct CheapClient([SignatureScheme; 1]);

impl ClientSigner for CheapClient {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.0
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(SIGNATURE.to_vec())
    }
}

fn credential() -> ClientCredential {
    ClientCredential::new(
        vec![vec![0x30, 3, 2, 1, 7]],
        Box::new(CheapClient([SignatureScheme::ECDSA_SECP256R1_SHA256])),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum F13 {
    Plain,
    Retry,
    ClientAuth,
    Declined,
    PostAuth,
    Deferred,
    Resumed,
    Early,
    EarlyRejected,
}

struct Counter(u64);

impl tlskit::tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

fn resumption13(now: u64) -> Resumption13 {
    let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), Box::new(Counter(0x77)));
    r.now_ms = now;
    r.tickets = 1;
    r
}

fn early_policy() -> EarlyDataPolicy {
    let replay = ReplayState::new(20_000, 64, 0);
    let mut p = EarlyDataPolicy::new(4096, ReplayDefence::ClientHelloRecording(Box::new(replay)));
    p.freshness_window_ms = 5_000;
    p
}

fn server_cfg13(f: F13) -> tls13::ServerConfig {
    tls13::ServerConfig::default()
        .with_cipher_suites(vec![tls13::CipherSuite(0x1301)])
        .with_groups(vec![if f == F13::Retry {
            tls13::NamedGroup(0x0017)
        } else {
            tls13::NamedGroup(0x001d)
        }])
        .with_certificate_chain(common::tls13_peer::fake_chain())
        .with_client_auth(match f {
            F13::ClientAuth => Some(ClientAuthConfig::required()),
            F13::Declined => Some(ClientAuthConfig::optional()),
            F13::PostAuth => {
                let mut c = ClientAuthConfig::required();
                c.post_handshake_only = true;
                Some(c)
            }
            _ => None,
        })
}

fn server_inputs13() -> tls13::ServerInputs {
    tls13::ServerInputs::new([0x5a; 32])
        .with_x25519_secret(Some([0x21; 32]))
        .with_p256_secret(Some([0x22; 32]))
        .with_p384_secret(Some([0x23; 48]))
}

fn server13(f: F13, now: u64) -> tls13::ServerHandshake<Cheap13> {
    let mut s = tls13::ServerHandshake::new(server_cfg13(f), server_inputs13(), Cheap13)
        .unwrap()
        .with_client_authenticator(Box::new(Auth::default()));
    if matches!(f, F13::Resumed | F13::Early | F13::EarlyRejected) {
        s = s.with_resumption(resumption13(now)).unwrap();
    }
    if f == F13::Early {
        s = s.with_early_data(early_policy()).unwrap();
    }
    s.set_time(now);
    s
}

fn config13(f: F13) -> tls13::Config {
    let mut cfg = tls13::Config::default()
        .with_server_name(Some("example.test".into()))
        .with_cipher_suites(vec![tls13::CipherSuite(0x1301)])
        .with_key_share_groups(vec![tls13::NamedGroup(0x001d)])
        .with_compatibility_mode(false);
    if matches!(f, F13::Resumed | F13::Early | F13::EarlyRejected) {
        cfg.extensions
            .push(ClientExtension::PskKeyExchangeModes(vec![1]));
    }
    if f == F13::PostAuth {
        cfg.extensions.push(ClientExtension::PostHandshakeAuth);
    }
    cfg
}

fn client_inputs13() -> tls13::ClientInputs {
    tls13::ClientInputs::new([0x31; 32], Vec::new())
        .with_x25519_secret(Some([0x32; 32]))
        .with_p256_secret(Some([0x33; 32]))
        .with_p384_secret(Some([0x34; 48]))
}

fn client13(f: F13) -> tls13::Handshake<Auth> {
    let auth = Auth {
        defer: f == F13::Deferred,
    };
    let mut c = if matches!(f, F13::Resumed | F13::Early | F13::EarlyRejected) {
        // The ticket of a full handshake, 0-RTT allowed when this shape offers it.
        let mut first = tls13::Handshake::new_with_resumption(
            config13(f),
            client_inputs13(),
            Auth::default(),
            ResumeConfig::off().with_now_ms(T0).with_store_tickets(true),
        )
        .unwrap();
        let issuer = if f == F13::Early {
            F13::Early
        } else {
            F13::Resumed
        };
        ferry13(&mut first, &mut server13(issuer, T0), false);
        let ticket = first.take_tickets().pop().expect("a ticket");
        let psk = PskConfig::default().with_early_data(f != F13::Resumed);
        let resume = ResumeConfig::off()
            .with_ticket(Some(ticket))
            .with_now_ms(T1)
            .with_store_tickets(true);
        tls13::Handshake::new_with_psks(config13(f), client_inputs13(), auth, resume, psk).unwrap()
    } else {
        tls13::Handshake::new(config13(f), client_inputs13(), auth).unwrap()
    };
    if matches!(f, F13::ClientAuth | F13::PostAuth) {
        c.set_client_credentials(vec![credential()]);
    }
    c
}

/// Runs the two engines against each other; returns what the server received and what the client received.
fn ferry13(
    c: &mut tls13::Handshake<Auth>,
    s: &mut tls13::ServerHandshake<Cheap13>,
    post_auth: bool,
) -> (Vec<In>, Vec<In>) {
    let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
    let (mut done, mut asked) = (false, false);
    for _ in 0..16 {
        let mut moved = false;
        while let Some(a) = c.poll() {
            if let Action::SendHandshake { message, .. } = a {
                s.handle_message(&message).unwrap();
                to_s.push(In::Hs(message));
                moved = true;
            }
        }
        while let Some(a) = s.poll() {
            match a {
                Action::SendHandshake { message, .. } => {
                    let cv = message[0] == 15;
                    c.handle_message(&message).unwrap();
                    to_c.push(In::Hs(message));
                    if cv
                        && c.resolve_authentication(Verdict::Accept(
                            tlskit::auth::Proof::dangerously_assume_signature_verified(),
                        ))
                        .is_ok()
                    {
                        to_c.push(In::Resolve);
                    }
                    moved = true;
                }
                Action::Complete => done = true,
                _ => {}
            }
        }
        if !moved {
            if done && post_auth && !asked {
                s.request_client_authentication(PHA_CONTEXT).unwrap();
                to_s.push(In::Request);
                asked = true;
                continue;
            }
            break;
        }
    }
    assert!(done, "the handshake did not complete");
    (to_s, to_c)
}

fn script13(f: F13) -> (Vec<In>, Vec<In>) {
    let mut c = client13(f);
    let mut s = server13(f, T1);
    let (mut to_s, mut to_c) = ferry13(&mut c, &mut s, f == F13::PostAuth);
    assert_eq!(
        s.is_resumed(),
        matches!(f, F13::Resumed | F13::Early | F13::EarlyRejected),
        "{f:?}"
    );
    // A KeyUpdate that asks for nothing back, so a state after one is visited too.
    to_s.push(In::Hs(vec![24, 0, 0, 1, 0]));
    to_c.push(In::Hs(vec![24, 0, 0, 1, 0]));
    (to_s, to_c)
}

fn alerts_of(acts: &[Action]) -> Vec<Alert> {
    acts.iter()
        .filter_map(|a| match a {
            Action::Alert(a) => Some(*a),
            _ => None,
        })
        .collect()
}

struct C13(tls13::Handshake<Auth>);

impl Machine for C13 {
    fn input(&mut self, i: &In) -> Result<(), Error> {
        match i {
            In::Hs(m) => self.0.handle_message(m)?,
            In::Resolve => self.0.resolve_authentication(Verdict::Accept(
                tlskit::auth::Proof::dangerously_assume_signature_verified(),
            ))?,
            _ => unreachable!(),
        }
        while self.0.poll().is_some() {}
        Ok(())
    }
    fn probe(&mut self, m: &[u8]) -> (Result<(), Error>, Vec<Alert>) {
        while self.0.poll().is_some() {}
        let r = self.0.handle_message(m);
        let acts: Vec<_> = std::iter::from_fn(|| self.0.poll()).collect();
        (r, alerts_of(&acts))
    }
    fn dead(&mut self) -> Result<(), String> {
        let s = self.0.secrets();
        if !self.0.is_failed() || self.0.is_connected() {
            return Err("not failed".into());
        }
        if s.early_secret().is_some()
            || s.handshake_secret().is_some()
            || s.master_secret().is_some()
            || s.client_application_traffic_secret().is_some()
            || s.server_application_traffic_secret().is_some()
            || s.exporter_secret().is_some()
            || s.resumption_secret().is_some()
        {
            return Err("secrets kept".into());
        }
        Ok(())
    }
}

struct S13(tls13::ServerHandshake<Cheap13>);

impl Machine for S13 {
    fn input(&mut self, i: &In) -> Result<(), Error> {
        match i {
            In::Hs(m) => self.0.handle_message(m)?,
            In::Request => self.0.request_client_authentication(PHA_CONTEXT)?,
            _ => unreachable!(),
        }
        while self.0.poll().is_some() {}
        Ok(())
    }
    fn probe(&mut self, m: &[u8]) -> (Result<(), Error>, Vec<Alert>) {
        while self.0.poll().is_some() {}
        let r = self.0.handle_message(m);
        let acts: Vec<_> = std::iter::from_fn(|| self.0.poll()).collect();
        (r, alerts_of(&acts))
    }
    fn dead(&mut self) -> Result<(), String> {
        let s = self.0.secrets();
        if !self.0.is_failed() || self.0.is_connected() {
            return Err("not failed".into());
        }
        if s.early_secret().is_some()
            || s.handshake_secret().is_some()
            || s.master_secret().is_some()
            || s.client_application_traffic_secret().is_some()
            || s.server_application_traffic_secret().is_some()
            || s.exporter_secret().is_some()
            || s.resumption_secret().is_some()
        {
            return Err("secrets kept".into());
        }
        Ok(())
    }
}

fn pool_of(scripts: &[(Vec<In>, Vec<In>)]) -> Vec<Vec<u8>> {
    let mut pool: Vec<Vec<u8>> = Vec::new();
    for (a, b) in scripts {
        for i in a.iter().chain(b) {
            if let In::Hs(m) = i {
                if !pool.iter().any(|p| p[0] == m[0]) {
                    pool.push(m.clone());
                }
            }
        }
    }
    pool
}

fn pool13() -> Vec<Vec<u8>> {
    pool_of(&[F13::Retry, F13::PostAuth, F13::Early, F13::Resumed].map(script13))
}

// ------------------------------------------------------------------------------------------------------- TLS 1.3 client

#[test]
fn tls13_client_state_matrix() {
    // RFC 9846 section 2 (the flights), section 4 (order), section 4.6 (a client refuses EndOfEarlyData), section
    // 4.7.2 (a CertificateRequest after the handshake only when post_handshake_auth was sent).
    let cases: [(F13, &[&[u8]]); 9] = [
        (
            F13::Plain,
            &[&[2], &[8], &[11, 13], &[15], &[20], &[4, 24], &[4, 24]],
        ),
        (
            F13::Retry,
            &[
                &[2],
                &[2],
                &[8],
                &[11, 13],
                &[15],
                &[20],
                &[4, 24],
                &[4, 24],
            ],
        ),
        (
            F13::ClientAuth,
            &[
                &[2],
                &[8],
                &[11, 13],
                &[11],
                &[15],
                &[20],
                &[4, 24],
                &[4, 24],
            ],
        ),
        (
            F13::Declined,
            &[
                &[2],
                &[8],
                &[11, 13],
                &[11],
                &[15],
                &[20],
                &[4, 24],
                &[4, 24],
            ],
        ),
        (
            F13::PostAuth,
            &[
                &[2],
                &[8],
                &[11, 13],
                &[15],
                &[20],
                &[4, 13, 24],
                &[4, 13, 24],
                &[4, 13, 24],
            ],
        ),
        (
            F13::Deferred,
            &[&[2], &[8], &[11, 13], &[15], &[], &[20], &[4, 24], &[4, 24]],
        ),
        (
            F13::Resumed,
            &[&[2], &[8], &[20], &[4, 24], &[4, 24], &[4, 24]],
        ),
        (
            F13::Early,
            &[&[2], &[8], &[20], &[4, 24], &[4, 24], &[4, 24]],
        ),
        (
            F13::EarlyRejected,
            &[&[2], &[8], &[20], &[4, 24], &[4, 24], &[4, 24]],
        ),
    ];
    let pool = pool13();
    let mut failures = Vec::new();
    for (f, legal) in cases {
        let (_, to_client) = script13(f);
        let name = format!("tls13 client {f:?}");
        // While the verdict is pending the server's Finished is in order on the wire; the message API refuses it as
        // a matter of its own contract.
        let table = Table {
            name: &name,
            inputs: &to_client,
            legal,
            ignored: &[],
            skip: if f == F13::Deferred { &[(4, 20)] } else { &[] },
        };
        let types = if f == F13::Plain {
            all_types()
        } else {
            some_types()
        };
        matrix(&table, &|| C13(client13(f)), &types, &pool, &mut failures);
    }
    report(&failures);
}

// ------------------------------------------------------------------------------------------------------- TLS 1.3 server

#[test]
fn tls13_server_state_matrix() {
    // RFC 9846 sections 2, 4, 4.6 and 4.7: after the handshake only KeyUpdate, and the authentication messages while
    // a CertificateRequest is outstanding (section 4.7.2: a response's messages are consecutive, others may come
    // before it).
    let cases: [(F13, &[&[u8]]); 8] = [
        (F13::Plain, &[&[1], &[20], &[24], &[24]]),
        (F13::Retry, &[&[1], &[1], &[20], &[24], &[24]]),
        (F13::ClientAuth, &[&[1], &[11], &[15], &[20], &[24], &[24]]),
        (F13::Declined, &[&[1], &[11], &[20], &[24], &[24]]),
        (
            F13::PostAuth,
            &[&[1], &[20], &[24], &[11, 24], &[15], &[20], &[24], &[24]],
        ),
        (F13::Resumed, &[&[1], &[20], &[24], &[24]]),
        (F13::Early, &[&[1], &[5], &[20], &[24], &[24]]),
        (F13::EarlyRejected, &[&[1], &[20], &[24], &[24]]),
    ];
    let pool = pool13();
    let mut failures = Vec::new();
    for (f, legal) in cases {
        let (to_server, _) = script13(f);
        let name = format!("tls13 server {f:?}");
        let table = Table {
            name: &name,
            inputs: &to_server,
            legal,
            ignored: &[],
            skip: &[],
        };
        let types = if f == F13::Plain {
            all_types()
        } else {
            some_types()
        };
        matrix(
            &table,
            &|| S13(server13(f, T1)),
            &types,
            &pool,
            &mut failures,
        );
    }
    report(&failures);
}

// ------------------------------------------------------------------------------------------------------------- TLS 1.2

struct Cheap12(Vec<SignatureScheme>);

impl s12::Signer for Cheap12 {
    fn kind(&self) -> s12::SignerKind {
        s12::SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.0
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(SIGNATURE.to_vec())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum F12 {
    Full,
    ClientAuth,
    Declined,
    /// A full handshake that issues a session ticket.
    Issue,
    /// An abbreviated handshake by that ticket.
    Ticket,
    RsaTransport,
}

fn server_cfg12(f: F12) -> s12::ServerConfig {
    let ec = s12::Credential::ecdhe(
        tls12_support::chain(),
        Box::new(Cheap12(vec![SignatureScheme(0x0403)])),
    );
    let mut rsa = tls12_support::TestSigner::rsa();
    rsa.schemes.truncate(1);
    let rsa = s12::Credential::ecdhe(vec![b"\x30\x05rsa!!".to_vec()], Box::new(rsa))
        .with_rsa_decryption_key(tls12_support::rsa_private());
    let mut c = s12::ServerConfig::new(vec![ec, rsa]).with_rsa_key_transport();
    c.client_auth = match f {
        F12::ClientAuth => Some(ClientAuthConfig::required()),
        F12::Declined => Some(ClientAuthConfig::optional()),
        _ => None,
    };
    c
}

fn server12(f: F12, now: u64) -> s12::ServerHandshake {
    let mut s = s12::ServerHandshake::new(server_cfg12(f), tls12_support::random(9))
        .unwrap()
        .with_client_authenticator(Box::new(Auth::default()));
    if matches!(f, F12::Issue | F12::Ticket) {
        s = s.with_resumption(
            Resumption12::default()
                .with_now_ms(now)
                .with_ticket_keys(Some(TicketKey::new([0x7e; 32]).into())),
        );
    }
    s
}

fn config12(f: F12) -> tls12::Config {
    let suite = if f == F12::RsaTransport {
        0x009c
    } else {
        0xc02b
    };
    tls12::Config::default()
        .with_server_name(Some("example.test".into()))
        .with_cipher_suites(vec![Cs12(suite)])
        .with_groups(vec![Ng12(0x001d)])
        .with_allow_rsa_key_transport(f == F12::RsaTransport)
}

/// The client engine and its ClientHello.
fn client12(f: F12) -> (tls12::Handshake, Vec<u8>) {
    let rng = tls12_support::random(1);
    let resume = |now| Resume12::new(Policy12::default(), now).with_tickets(true);
    let (mut c, ch) = match f {
        F12::Issue => tls12::Handshake::new_resuming(config12(f), rng, resume(T0)).unwrap(),
        F12::Ticket => {
            let (mut first, ch) =
                tls12::Handshake::new_resuming(config12(f), rng, resume(T0)).unwrap();
            ferry12(&mut first, ch, &mut server12(F12::Issue, T0));
            let session = first.session().expect("a session");
            tls12::Handshake::new_resuming(
                config12(f),
                tls12_support::random(1),
                resume(T1).with_session(session),
            )
            .unwrap()
        }
        _ => tls12::Handshake::new(config12(f), rng).unwrap(),
    };
    if f == F12::ClientAuth {
        c.set_client_credentials(vec![credential()]);
    }
    (c, ch)
}

/// Runs the two engines against each other; returns what the server received and what the client received.
fn ferry12(
    c: &mut tls12::Handshake,
    hello: Vec<u8>,
    s: &mut s12::ServerHandshake,
) -> (Vec<In>, Vec<In>) {
    let mut auth = Auth::default();
    let mut to_s = vec![In::Hs(hello.clone())];
    let mut to_c = Vec::new();
    let mut for_client = s.handle_handshake(&hello).unwrap();
    let mut established = false;
    for _ in 0..4 {
        let mut for_server = Vec::new();
        for o in std::mem::take(&mut for_client) {
            match o {
                Output::Handshake(m) => {
                    for_server.extend(c.handle_handshake(&m, &mut auth).unwrap());
                    to_c.push(In::Hs(m));
                }
                Output::ChangeCipherSpec => {
                    for_server.extend(c.handle_change_cipher_spec(&[1]).unwrap());
                    to_c.push(In::Ccs);
                }
                Output::Established => established = true,
                _ => {}
            }
        }
        for o in for_server {
            match o {
                Output::Handshake(m) => {
                    for_client.extend(s.handle_handshake(&m).unwrap());
                    to_s.push(In::Hs(m));
                }
                Output::ChangeCipherSpec => {
                    for_client.extend(s.handle_change_cipher_spec(&[1]).unwrap());
                    to_s.push(In::Ccs);
                }
                _ => {}
            }
        }
        if for_client.is_empty() {
            break;
        }
    }
    assert!(established, "the handshake did not complete");
    (to_s, to_c)
}

fn script12(f: F12) -> (Vec<In>, Vec<In>) {
    let (mut c, ch) = client12(f);
    let mut s = server12(f, T1);
    let out = ferry12(&mut c, ch, &mut s);
    assert_eq!(s.resumed(), f == F12::Ticket, "{f:?}");
    out
}

struct C12(tls12::Handshake, Auth);

fn c12(f: F12) -> C12 {
    C12(client12(f).0, Auth::default())
}

impl Machine for C12 {
    fn input(&mut self, i: &In) -> Result<(), Error> {
        match i {
            In::Hs(m) => self.0.handle_handshake(m, &mut self.1).map(drop),
            In::Ccs => self.0.handle_change_cipher_spec(&[1]).map(drop),
            _ => unreachable!(),
        }
    }
    fn probe(&mut self, m: &[u8]) -> (Result<(), Error>, Vec<Alert>) {
        let r = self.0.handle_handshake(m, &mut self.1);
        let mut alerts: Vec<Alert> = self.0.take_alert().into_iter().collect();
        let r = r.map(|out| {
            alerts.extend(out.iter().filter_map(|o| match o {
                Output::Alert { alert, .. } => Some(*alert),
                _ => None,
            }));
        });
        (r, alerts)
    }
    fn dead(&mut self) -> Result<(), String> {
        if !self.0.is_closed() || self.0.accepts_application_data() {
            return Err("not closed".into());
        }
        Ok(())
    }
}

struct S12(s12::ServerHandshake);

impl Machine for S12 {
    fn input(&mut self, i: &In) -> Result<(), Error> {
        match i {
            In::Hs(m) => self.0.handle_handshake(m).map(drop),
            In::Ccs => self.0.handle_change_cipher_spec(&[1]).map(drop),
            _ => unreachable!(),
        }
    }
    fn probe(&mut self, m: &[u8]) -> (Result<(), Error>, Vec<Alert>) {
        let r = self.0.handle_handshake(m);
        let mut alerts: Vec<Alert> = self.0.take_alert().into_iter().collect();
        let r = r.map(|out| {
            alerts.extend(out.iter().filter_map(|o| match o {
                Output::Alert { alert, .. } => Some(*alert),
                _ => None,
            }));
        });
        (r, alerts)
    }
    fn dead(&mut self) -> Result<(), String> {
        if !self.0.is_closed() || self.0.accepts_application_data() {
            return Err("not closed".into());
        }
        Ok(())
    }
}

fn pool12() -> Vec<Vec<u8>> {
    pool_of(&[F12::ClientAuth, F12::Issue].map(script12))
}

/// The alert a TLS 1.2 engine has queued.
trait Alerted {
    fn alert(&mut self) -> Option<Alert>;
}

impl Alerted for C12 {
    fn alert(&mut self) -> Option<Alert> {
        self.0.take_alert()
    }
}

impl Alerted for S12 {
    fn alert(&mut self) -> Option<Alert> {
        self.0.take_alert()
    }
}

/// A `ChangeCipherSpec` where none is due is as inappropriate as a message out of order (RFC 5246 section 7.2.2).
fn stray_ccs<M: Machine + Alerted>(
    name: &str,
    build: &dyn Fn() -> M,
    inputs: &[In],
    ccs: &dyn Fn(&mut M) -> Result<(), Error>,
    failures: &mut Vec<String>,
) {
    for k in 0..=inputs.len() {
        if matches!(inputs.get(k), Some(In::Ccs)) {
            continue;
        }
        let what = format!("{name} state {k} ChangeCipherSpec");
        let mut m = at(build, inputs, k, &what);
        let r = ccs(&mut m);
        if r.is_ok() || m.alert() != Some(UM) {
            failures.push(format!("{what}: got {r:?}"));
        } else if let Err(e) = m.dead() {
            failures.push(format!("{what}: {e}"));
        }
    }
}

#[test]
fn tls12_client_state_matrix() {
    // RFC 5246 section 7.3 (the flights) and 7.4 (order; a HelloRequest during a handshake is ignored). RFC 5077
    // section 3.3 puts NewSessionTicket before the server's ChangeCipherSpec.
    let cases: [(F12, &[&[u8]]); 6] = [
        (F12::Full, &[&[2], &[11], &[12], &[13, 14], &[], &[20], &[]]),
        (
            F12::ClientAuth,
            &[&[2], &[11], &[12], &[13, 14], &[14], &[], &[20], &[]],
        ),
        (
            F12::Declined,
            &[&[2], &[11], &[12], &[13, 14], &[14], &[], &[20], &[]],
        ),
        (
            F12::RsaTransport,
            &[&[2], &[11], &[13, 14], &[], &[20], &[]],
        ),
        (
            F12::Issue,
            &[&[2], &[11], &[12], &[13, 14], &[4], &[], &[20], &[]],
        ),
        // This server renews no ticket, so its ServerHello has no SessionTicket extension and a NewSessionTicket must
        // not follow (RFC 5077 section 3.3).
        (F12::Ticket, &[&[2], &[], &[20], &[]]),
    ];
    let pool = pool12();
    let mut failures = Vec::new();
    for (f, legal) in cases {
        let (_, to_client) = script12(f);
        let name = format!("tls12 client {f:?}");
        // After the handshake a HelloRequest may be answered or ignored; it is not out of order.
        let table = Table {
            name: &name,
            inputs: &to_client,
            legal,
            ignored: &[0],
            skip: &[],
        };
        let types = if f == F12::Full {
            all_types()
        } else {
            some_types()
        };
        matrix(&table, &|| c12(f), &types, &pool, &mut failures);
        stray_ccs(
            &name,
            &|| c12(f),
            &to_client,
            &|m: &mut C12| m.0.handle_change_cipher_spec(&[1]).map(drop),
            &mut failures,
        );
    }
    report(&failures);
}

/// RFC 5246 section 7.4.1.1: a HelloRequest that arrives in the middle of a handshake is ignored by the client. The
/// default policy departs from that on purpose (`ROADMAP.md` D14, `rdp_needs::hello_request_is_refused_not_ignored`);
/// `HelloRequestPolicy::Ignore` follows it in every state.
#[test]
fn tls12_client_with_the_ignore_policy_ignores_a_hello_request_during_the_handshake() {
    let (_, to_client) = script12(F12::Full);
    let mut failures = Vec::new();
    let build = || {
        let mut c = c12(F12::Full);
        c.0.set_hello_request_policy(tls12::HelloRequestPolicy::Ignore);
        c
    };
    // Every state before the last input: the handshake is still being negotiated.
    for k in 0..to_client.len() {
        let mut m = at(&build, &to_client, k, "hello request");
        let (r, alerts) = m.probe(&empty(0));
        if r.is_err() || !alerts.is_empty() {
            failures.push(format!("state {k}: {r:?}, alerts {alerts:?}"));
        }
    }
    report(&failures);
}

/// What holds today: the HelloRequest of every state is not fatal and the handshake completes afterwards.
#[test]
fn tls12_client_hello_request_is_never_fatal() {
    let (_, to_client) = script12(F12::Full);
    for k in 0..=to_client.len() {
        let mut m = at(&|| c12(F12::Full), &to_client, k, "hello request");
        let (r, alerts) = m.probe(&empty(0));
        assert_eq!(r, Ok(()), "state {k}");
        assert!(
            alerts.iter().all(|a| *a == Alert::NoRenegotiation),
            "state {k}: {alerts:?}"
        );
        for i in &to_client[k..] {
            m.input(i).unwrap_or_else(|e| panic!("state {k}: {e:?}"));
        }
    }
}

#[test]
fn tls12_server_state_matrix() {
    // RFC 5246 sections 7.3 and 7.4. A ClientHello on an established connection asks for renegotiation, which may be
    // refused with a no_renegotiation warning (section 7.2.2): judged apart.
    let cases: [(F12, &[&[u8]]); 6] = [
        (F12::Full, &[&[1], &[16], &[], &[20], &[1]]),
        (
            F12::ClientAuth,
            &[&[1], &[11], &[16], &[15], &[], &[20], &[1]],
        ),
        (F12::Declined, &[&[1], &[11], &[16], &[], &[20], &[1]]),
        (F12::RsaTransport, &[&[1], &[16], &[], &[20], &[1]]),
        (F12::Issue, &[&[1], &[16], &[], &[20], &[1]]),
        (F12::Ticket, &[&[1], &[], &[20], &[1]]),
    ];
    let pool = pool12();
    let mut failures = Vec::new();
    for (f, legal) in cases {
        let (to_server, _) = script12(f);
        let name = format!("tls12 server {f:?}");
        let table = Table {
            name: &name,
            inputs: &to_server,
            legal,
            ignored: &[],
            skip: &[],
        };
        let types = if f == F12::Full {
            all_types()
        } else {
            some_types()
        };
        matrix(
            &table,
            &|| S12(server12(f, T1)),
            &types,
            &pool,
            &mut failures,
        );
        stray_ccs(
            &name,
            &|| S12(server12(f, T1)),
            &to_server,
            &|m: &mut S12| m.0.handle_change_cipher_spec(&[1]).map(drop),
            &mut failures,
        );
    }
    report(&failures);
}

// ======================================================================================================= record level

/// A stream engine under test.
trait Stream {
    fn feed(&mut self, r: &[u8]) -> Result<(), Error>;
    fn out(&mut self) -> Vec<u8>;
    fn over(&self) -> bool;
}

macro_rules! stream {
    ($t:ty, $over:ident) => {
        impl Stream for $t {
            fn feed(&mut self, r: &[u8]) -> Result<(), Error> {
                self.handle_input(r)
            }
            fn out(&mut self) -> Vec<u8> {
                self.take_output()
            }
            fn over(&self) -> bool {
                self.$over()
            }
        }
    };
}

stream!(tls13::Client<Auth>, is_dead);
stream!(tls13::Server<Cheap13>, is_dead);
stream!(tls12::Client<Auth>, is_closed);
stream!(s12::Server, is_closed);
stream!(tlskit::tls10::Client<legacy_support::Auth>, is_closed);
stream!(tlskit::tls10_server::Server, is_closed);

fn split_records(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while b.len() >= 5 {
        let n = 5 + usize::from(u16::from_be_bytes([b[3], b[4]]));
        v.push(b[..n].to_vec());
        b = &b[n..];
    }
    assert!(b.is_empty(), "a whole number of records");
    v
}

/// The records each side receives in a handshake between the two.
fn record_script(c: &mut dyn Stream, s: &mut dyn Stream) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
    for _ in 0..10 {
        let a = c.out();
        for r in split_records(&a) {
            s.feed(&r).unwrap();
            to_s.push(r);
        }
        let b = s.out();
        for r in split_records(&b) {
            c.feed(&r).unwrap();
            to_c.push(r);
        }
        if a.is_empty() && b.is_empty() {
            return (to_s, to_c);
        }
    }
    panic!("the handshake did not settle");
}

fn record(ct: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![ct, 3, 3, 0, u8::try_from(body.len()).unwrap()];
    r.extend_from_slice(body);
    r
}

/// Delivers `probe` after `inputs[..k]`; it must be refused with `unexpected_message` and leave the engine over, with
/// one alert record. When `clear` the peer is still unprotected there; an alert the engine sends in the clear is read,
/// one it sends under its own keys is only counted.
fn refused_record(
    build: &dyn Fn() -> Box<dyn Stream>,
    inputs: &[Vec<u8>],
    k: usize,
    probe: &[u8],
    clear: bool,
) -> Result<(), String> {
    let mut e = build();
    for r in &inputs[..k] {
        e.feed(r).map_err(|x| format!("replay: {x:?}"))?;
    }
    e.out();
    let r = e.feed(probe);
    if r.is_ok() || (!clear && r != Err(Error::Alert(UM))) {
        return Err(format!("got {r:?}"));
    }
    let out = e.out();
    if clear {
        let recs = split_records(&out);
        if recs.len() != 1
            || recs[0][0] != 21
            || (recs[0].len() == 7 && recs[0][5..] != [2, UM.to_u8()])
        {
            return Err(format!("alert records {recs:02x?}"));
        }
    }
    if !e.over() {
        return Err("not over".into());
    }
    Ok(())
}

/// The content types no TLS version here defines a record for, `heartbeat` (24, not negotiated) among them.
const UNKNOWN_TYPES: [u8; 6] = [0, 19, 24, 25, 99, 255];

/// TLS 1.3 record types out of place (RFC 9846 section 5). `plain` is the number of leading states whose peer records
/// are still unprotected.
fn content_types13(
    name: &str,
    build: &dyn Fn() -> Box<dyn Stream>,
    inputs: &[Vec<u8>],
    plain: usize,
    ccs_dropped_from: usize,
    failures: &mut Vec<String>,
) {
    let mut check = |k: usize, what: &str, probe: Vec<u8>, clear: bool| {
        if let Err(e) = refused_record(build, inputs, k, &probe, clear) {
            failures.push(format!("{name} state {k} {what}: {e}"));
        }
    };
    for k in 0..plain {
        for ct in UNKNOWN_TYPES {
            check(k, &format!("content type {ct}"), record(ct, &[1]), true);
        }
        check(k, "application_data", record(23, b"x"), true);
    }
    for k in 0..ccs_dropped_from {
        check(
            k,
            "ChangeCipherSpec before the first ClientHello",
            record(20, &[1]),
            true,
        );
    }
    // Between the first ClientHello and the peer's Finished a CCS of one octet 1 is dropped; any other is refused.
    for k in ccs_dropped_from..inputs.len() {
        let mut e = build();
        for r in &inputs[..k] {
            e.feed(r).unwrap();
        }
        e.out();
        let r = e.feed(&record(20, &[1]));
        if r != Ok(()) || !e.out().is_empty() {
            failures.push(format!("{name} state {k} CCS: not dropped, {r:?}"));
        }
        for r in &inputs[k..] {
            if let Err(x) = e.feed(r) {
                failures.push(format!("{name} state {k} CCS: then {x:?}"));
                break;
            }
        }
        check_value(build, inputs, k, name, failures);
    }
    // After the peer's Finished a CCS is an unexpected record type.
    if let Err(e) = refused_record(build, inputs, inputs.len(), &record(20, &[1]), false) {
        failures.push(format!("{name} connected, ChangeCipherSpec: {e}"));
    }
}

fn check_value(
    build: &dyn Fn() -> Box<dyn Stream>,
    inputs: &[Vec<u8>],
    k: usize,
    name: &str,
    failures: &mut Vec<String>,
) {
    for body in [&[0u8][..], &[2], &[1, 1]] {
        if let Err(e) = refused_record(build, inputs, k, &record(20, body), false) {
            failures.push(format!("{name} state {k} CCS {body:02x?}: {e}"));
        }
    }
}

fn record_client13() -> tls13::Client<Auth> {
    tls13::Client::new(config13(F13::Plain), client_inputs13(), Auth::default()).unwrap()
}

fn record_server13() -> tls13::Server<Cheap13> {
    tls13::Server::new(server_cfg13(F13::Plain), server_inputs13(), Cheap13).unwrap()
}

#[test]
fn tls13_record_content_type_matrix() {
    let (to_s, to_c) = record_script(&mut record_client13(), &mut record_server13());
    let mut failures = Vec::new();
    // The client has sent its ClientHello: it drops a CCS from the start. Only its first state reads in the clear.
    content_types13(
        "tls13 client",
        &|| {
            let mut c = record_client13();
            c.take_output();
            Box::new(c)
        },
        &to_c,
        1,
        0,
        &mut failures,
    );
    content_types13(
        "tls13 server",
        &|| Box::new(record_server13()),
        &to_s,
        1,
        1,
        &mut failures,
    );
    report(&failures);
}

/// The content types before the peer's ChangeCipherSpec, and every handshake type in the clear, for the engines of
/// TLS 1.2 and earlier (RFC 5246 sections 6 and 7.4; RFC 2246 sections 7.2.2 and 7.4). TLS 1.2 requires
/// `unexpected_message` for an unknown record type; TLS 1.0 and 1.1 say to ignore one, a documented departure (W3-J-5).
fn record_matrix_clear(
    name: &str,
    build: &dyn Fn() -> Box<dyn Stream>,
    inputs: &[Vec<u8>],
    legal: &[&[u8]],
    version: u8,
    ignored: &[u8],
    failures: &mut Vec<String>,
) {
    let clear = inputs
        .iter()
        .position(|r| r[0] == 20)
        .expect("a ChangeCipherSpec");
    assert!(
        legal.len() > clear,
        "{name}: a legal set for each clear state"
    );
    for (k, allowed) in legal.iter().enumerate().take(clear + 1) {
        let mut check = |what: String, mut probe: Vec<u8>| {
            probe[2] = version;
            if let Err(e) = refused_record(build, inputs, k, &probe, true) {
                failures.push(format!("{name} state {k} {what}: {e}"));
            }
        };
        if version == 3 {
            for ct in UNKNOWN_TYPES {
                check(format!("content type {ct}"), record(ct, &[1]));
            }
        }
        check("application_data".into(), record(23, b"x"));
        // The state just before the peer's ChangeCipherSpec is the one that takes it.
        // A client that offered TLS 1.3 drops a ChangeCipherSpec before it knows the version (RFC 9846 section 5).
        if k < clear && !(k == 0 && name.starts_with("tls::Client")) {
            check("ChangeCipherSpec".into(), record(20, &[1]));
        }
        for t in all_types() {
            if !allowed.contains(&t) && !ignored.contains(&t) {
                check(format!("handshake type {t}"), record(22, &empty(t)));
            }
        }
    }
}

fn record_client12() -> tls12::Client<Auth> {
    tls12::Client::new(
        config12(F12::Full),
        tls12_support::random(1),
        Auth::default(),
    )
    .unwrap()
}

fn record_server12() -> s12::Server {
    s12::Server::new(server_cfg12(F12::Full), tls12_support::random(9)).unwrap()
}

#[test]
fn tls12_record_matrix_before_change_cipher_spec() {
    let (to_s, to_c) = record_script(&mut record_client12(), &mut record_server12());
    let mut failures = Vec::new();
    // The server's flight may share a record: the legal set of a state follows the first message of the next record.
    let legal_of = |records: &[Vec<u8>]| -> Vec<Vec<u8>> {
        records
            .iter()
            .map(|r| if r[0] == 22 { vec![r[5]] } else { vec![] })
            .collect()
    };
    let mut lc = legal_of(&to_c);
    for set in &mut lc {
        // A CertificateRequest or ServerHelloDone may follow the ServerKeyExchange (RFC 5246 section 7.3).
        if *set == [14] {
            set.push(13);
        }
    }
    let ls = legal_of(&to_s);
    let lc: Vec<&[u8]> = lc.iter().map(Vec::as_slice).collect();
    let ls: Vec<&[u8]> = ls.iter().map(Vec::as_slice).collect();
    record_matrix_clear(
        "tls12 client",
        &|| {
            let mut c = record_client12();
            c.take_output();
            Box::new(c)
        },
        &to_c,
        &lc,
        3,
        &[0],
        &mut failures,
    );
    record_matrix_clear(
        "tls12 server",
        &|| Box::new(record_server12()),
        &to_s,
        &ls,
        3,
        &[],
        &mut failures,
    );
    report(&failures);
}

fn legacy_client(v: tlskit::tls10::LegacyVersion) -> tlskit::tls10::Client<legacy_support::Auth> {
    tlskit::tls10::Client::new(
        legacy_support::client_config(v, v),
        legacy_support::random(1),
        legacy_support::Auth::default(),
    )
    .unwrap()
}

/// RFC 2246 section 6 and RFC 4346 section 6 say an unknown record type should be ignored. The engines depart from
/// that on purpose and fail closed, as RFC 5246 section 6 requires of TLS 1.2 (`ROADMAP.md`, W3-J-5).
#[test]
fn tls10_and_tls11_end_the_connection_on_an_unknown_record_type() {
    for (v, minor) in [
        (tlskit::tls10::LegacyVersion::Tls10, 1),
        (tlskit::tls10::LegacyVersion::Tls11, 2),
    ] {
        let mut probe = record(99, &[1]);
        probe[2] = minor;
        let mut s = legacy_server(v);
        assert_eq!(
            s.feed(&probe),
            Err(Error::Alert(Alert::UnexpectedMessage)),
            "server {v:?}"
        );
        let mut c = legacy_client(v);
        c.take_output();
        assert_eq!(
            c.feed(&probe),
            Err(Error::Alert(Alert::UnexpectedMessage)),
            "client {v:?}"
        );
    }
}

fn legacy_server(v: tlskit::tls10::LegacyVersion) -> tlskit::tls10_server::Server {
    tlskit::tls10_server::Server::new(
        legacy_support::server_config(false, v, v),
        legacy_support::random(2),
    )
    .unwrap()
}

#[test]
fn tls10_and_tls11_record_matrix_before_change_cipher_spec() {
    use tlskit::tls10::LegacyVersion as V;
    let mut failures = Vec::new();
    for (v, octet) in [(V::Tls10, 1), (V::Tls11, 2)] {
        let (to_s, to_c) = record_script(&mut legacy_client(v), &mut legacy_server(v));
        // Records may hold several messages: the legal set of a state is the first type of the next record.
        let legal_of = |records: &[Vec<u8>]| -> Vec<Vec<u8>> {
            records
                .iter()
                .map(|r| match (r[0], r.get(5)) {
                    (22, Some(14)) => vec![13, 14],
                    (22, Some(&t)) => vec![t],
                    _ => vec![],
                })
                .collect()
        };
        let (lc, ls) = (legal_of(&to_c), legal_of(&to_s));
        let lc: Vec<&[u8]> = lc.iter().map(Vec::as_slice).collect();
        let ls: Vec<&[u8]> = ls.iter().map(Vec::as_slice).collect();
        record_matrix_clear(
            &format!("{v:?} client"),
            &|| {
                let mut c = legacy_client(v);
                c.take_output();
                Box::new(c)
            },
            &to_c,
            &lc,
            octet,
            &[0],
            &mut failures,
        );
        record_matrix_clear(
            &format!("{v:?} server"),
            &|| Box::new(legacy_server(v)),
            &to_s,
            &ls,
            octet,
            &[],
            &mut failures,
        );
    }
    report(&failures);
}

// =============================================================================================================== DTLS

/// Whether a datagram is the unprotected fatal `unexpected_message` alert record.
fn clear_alert(d: &[u8]) -> bool {
    d.len() == 15 && d[0] == 21 && d[3..5] == [0, 0] && d[13..] == [2, UM.to_u8()]
}

mod dtls12 {
    use super::{UM, clear_alert, report, some_types};
    use crate::dtls_support::{DtlsServer, client_with, dtls_config, records_of};
    use crate::dtls13_support::{dtls_fragment, plain_record};
    use crate::tls12_support::TestAuth;
    use tlskit::dtls::Client;
    use tlskit::record::ContentType;

    const SUITE: u16 = 0xc02b;
    const GROUP: u16 = 0x001d;

    fn split(datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        for d in datagrams {
            let mut b = &d[..];
            while !b.is_empty() {
                let n = 13 + usize::from(u16::from_be_bytes([b[11], b[12]]));
                v.push(b[..n].to_vec());
                b = &b[n..];
            }
        }
        v
    }

    /// The client, the scripted server and the server's records not yet delivered.
    struct Pair {
        c: Client<TestAuth>,
        s: DtlsServer,
        queue: Vec<Vec<u8>>,
        /// The `message_seq` the client expects next.
        next_seq: u16,
    }

    impl Pair {
        fn new() -> Self {
            let mut s = DtlsServer::new(SUITE, GROUP);
            // One record for each message, so a state is a number of records.
            s.set_pmtu(16_000);
            s.cookie_rounds = 1;
            Self {
                c: client_with(dtls_config(SUITE, GROUP, 1400), 1),
                s,
                queue: Vec::new(),
                next_seq: 0,
            }
        }

        /// Carries the client's datagrams to the server once everything it said has been delivered.
        fn carry(&mut self) {
            if self.queue.is_empty() {
                for d in self.c.take_datagrams() {
                    self.s.handle_datagram(&d);
                }
                self.queue = split(&self.s.take_output());
            }
        }

        /// Delivers one record of the server's; false when the server has nothing more to say.
        fn step(&mut self) -> Result<bool, tlskit::Error> {
            self.carry();
            if self.queue.is_empty() {
                return Ok(false);
            }
            assert!(self.queue[0].len() < 16_000);
            let r = self.queue.remove(0);
            let (header, body) = records_of(&r).remove(0);
            if r[0] == 22 && header.epoch == 0 {
                self.next_seq = u16::from_be_bytes([body[4], body[5]]) + 1;
            } else if r[0] == 22 {
                self.next_seq += 1;
            }
            self.c.handle_datagram(0, &r)?;
            Ok(true)
        }
    }

    #[test]
    fn dtls12_client_state_matrix() {
        // RFC 6347 section 4.2.4 (the flights) with the order of RFC 5246 section 7.4; a server may answer the second
        // ClientHello with another HelloVerifyRequest (section 4.2.1). States: before the
        // HelloVerifyRequest, then after each record: HVR, SH, Certificate, SKE, ServerHelloDone,
        // ChangeCipherSpec, Finished. An unprotected record may also be dropped with no effect (section 4.1.2.7).
        let legal: [&[u8]; 8] = [&[2, 3], &[2, 3], &[11], &[12], &[13, 14], &[], &[20], &[]];
        let mut failures = Vec::new();
        // State 7, established, is the next test's.
        for (k, allowed) in legal.iter().enumerate().take(7) {
            for t in some_types() {
                // HelloRequest is ignored or refused with a warning (RFC 5246 section 7.4.1.1).
                if t == 0 || allowed.contains(&t) {
                    continue;
                }
                let mut p = Pair::new();
                for _ in 0..k {
                    assert_eq!(p.step(), Ok(true), "the script is shorter than state {k}");
                }
                let protected = k >= 6;
                if k == 0 {
                    // The ClientHello goes out before anything can come in.
                    p.carry();
                }
                let f = dtls_fragment(t, 0, p.next_seq, 0, &[]);
                let d = if protected {
                    p.s.seal(1, ContentType::Handshake, &f)
                } else {
                    plain_record(22, 0xFEFD, 0x1000, &f)
                };
                let r = p.c.handle_datagram(0, &d);
                let what = format!("state {k} type {t}");
                if r.is_ok() && !protected && !p.c.is_closed() {
                    for _ in 0..16 {
                        if p.step() != Ok(true) {
                            break;
                        }
                    }
                    if !p.c.is_established() {
                        failures.push(format!("{what}: dropped, then no handshake"));
                    }
                    continue;
                }
                // In the clear, or under the client's keys once its own ChangeCipherSpec has gone out.
                let out = p.c.take_datagrams();
                let alerted = out.iter().any(|d| clear_alert(d)) || {
                    for d in &out {
                        p.s.handle_datagram(d);
                    }
                    p.s.alerts_received == [(2, UM.to_u8())]
                };
                if r.is_ok() || !alerted || !p.c.is_closed() || p.c.is_established() {
                    failures.push(format!("{what}: {r:?}, alerted {alerted}"));
                } else if p.c.send_application_data(b"x").is_ok() {
                    failures.push(format!("{what}: still sends data"));
                }
            }
        }
        report(&failures);
    }

    /// The client against the crate's own server, which asks for a certificate: the flights delivered one record at a
    /// time. `answers` gives the client a credential.
    fn requested(
        answers: bool,
        records: usize,
    ) -> (Client<TestAuth>, Vec<Vec<u8>>, tlskit::dtls_server::Server) {
        use tlskit::dtls_server::{Config, Server};
        let mut tls =
            tlskit::tls12_server::ServerConfig::new(vec![tlskit::tls12_server::Credential::ecdhe(
                crate::tls12_support::chain(),
                Box::new(crate::tls12_support::TestSigner::ecdsa_p256()),
            )]);
        tls.cipher_suites = vec![tlskit::tls12_msg::CipherSuite(SUITE)];
        tls.groups = vec![tlskit::tls12_msg::NamedGroup(GROUP)];
        tls.client_auth = Some(tlskit::auth::ClientAuthConfig::optional());
        let mut c = Config::new(tls, b"198.51.100.7:50123".to_vec(), [0x5a; 32]);
        c.pmtu = 16_000;
        let mut s = Server::new(c, crate::tls12_support::random(9))
            .unwrap()
            .with_client_authenticator(Box::new(super::Auth::default()));
        let mut client = client_with(dtls_config(SUITE, GROUP, 1400), 1);
        if answers {
            client.set_client_credentials(vec![super::credential()]);
        }
        let (mut queue, mut given) = (Vec::new(), 0);
        while given < records {
            if queue.is_empty() {
                for d in client.take_datagrams() {
                    s.handle_datagram(0, &d).unwrap();
                }
                queue = split(&std::iter::from_fn(|| s.poll_transmit()).collect::<Vec<_>>());
                assert!(!queue.is_empty(), "the script is shorter than {records}");
            }
            client.handle_datagram(0, &queue.remove(0)).unwrap();
            given += 1;
        }
        if queue.is_empty() {
            for d in client.take_datagrams() {
                s.handle_datagram(0, &d).unwrap();
            }
            queue = split(&std::iter::from_fn(|| s.poll_transmit()).collect::<Vec<_>>());
        }
        (client, queue, s)
    }

    #[test]
    fn dtls12_client_state_matrix_with_a_certificate_request() {
        // RFC 5246 sections 7.3 and 7.4.4: the CertificateRequest between the ServerKeyExchange and the
        // ServerHelloDone, whether the client has a certificate or not. States: before the HelloVerifyRequest, then
        // after each record: HVR, SH, Certificate, SKE, CertificateRequest, ServerHelloDone, ChangeCipherSpec.
        let legal: [&[u8]; 8] = [&[2, 3], &[2, 3], &[11], &[12], &[13, 14], &[14], &[], &[20]];
        let mut failures = Vec::new();
        for answers in [false, true] {
            for (k, allowed) in legal.iter().enumerate() {
                for t in some_types() {
                    if t == 0 || allowed.contains(&t) {
                        continue;
                    }
                    let (mut c, mut queue, mut s) = requested(answers, k);
                    // HelloVerifyRequest is message 0, the ServerHello 1, and so on up to the Finished.
                    let seq = u16::try_from(k.min(6)).unwrap();
                    let d = plain_record(22, 0xFEFD, 0x1000, &dtls_fragment(t, 0, seq, 0, &[]));
                    let r = c.handle_datagram(0, &d);
                    let what = format!("answers {answers} state {k} type {t}");
                    if r.is_ok() && !c.is_closed() {
                        for _ in 0..8 {
                            for r in std::mem::take(&mut queue) {
                                c.handle_datagram(0, &r).unwrap();
                            }
                            for d in c.take_datagrams() {
                                s.handle_datagram(0, &d).unwrap();
                            }
                            queue = split(
                                &std::iter::from_fn(|| s.poll_transmit()).collect::<Vec<_>>(),
                            );
                        }
                        if !c.is_established() {
                            failures.push(format!("{what}: dropped, then no handshake"));
                        }
                        continue;
                    }
                    // Once the client's ChangeCipherSpec has gone out its alert is under its keys.
                    let out = c.take_datagrams();
                    let alerted = if k >= 6 {
                        out.iter().any(|d| {
                            let _ = s.handle_datagram(0, d);
                            s.is_closed()
                        })
                    } else {
                        out.iter().any(|d| clear_alert(d))
                    };
                    if r.is_ok() || !alerted || !c.is_closed() || c.is_established() {
                        failures.push(format!("{what}: {r:?}, alerted {alerted}"));
                    }
                }
            }
        }
        report(&failures);
    }

    /// After the handshake a message at the next `message_seq` (RFC 6347 section 4.2.2) under the server's keys is
    /// processed, and only a HelloRequest is in order (RFC 5246 section 7.4).
    #[test]
    fn dtls12_established_client_refuses_a_handshake_message() {
        let mut p = Pair::new();
        for _ in 0..7 {
            assert_eq!(p.step(), Ok(true));
        }
        assert!(p.c.is_established());
        let f = dtls_fragment(2, 0, p.next_seq, 0, &[]);
        let d = p.s.seal(1, ContentType::Handshake, &f);
        assert!(p.c.handle_datagram(0, &d).is_err());
        assert!(p.c.is_closed());
    }
}

mod dtls12_server {
    use super::{all_types, clear_alert, report};
    use crate::dtls_support::{big_chain, client_with, dtls_config};
    use crate::dtls13_support::{dtls_fragment, plain_record};
    use crate::tls12_support::{TestAuth, TestSigner, random};
    use tlskit::auth::ClientAuthConfig;
    use tlskit::dtls::Client;
    use tlskit::dtls_cookie::HelloVerifyRequest;
    use tlskit::dtls_frag::{Fragment, transcript_form};
    use tlskit::dtls_server::{Config, Server};
    use tlskit::record::{
        ContentType, DtlsReceiver, DtlsSender, Tls12Protection, Tls12WriteKeys, split_datagram,
    };
    use tlskit::tls12::{self, Output};
    use tlskit::tls12_msg::{CipherSuite, NamedGroup};
    use tlskit::tls12_server::{Credential, ServerConfig};

    fn server() -> Server {
        let mut tls = ServerConfig::new(vec![Credential::ecdhe(
            big_chain(),
            Box::new(TestSigner::ecdsa_p256()),
        )]);
        tls.cipher_suites = vec![CipherSuite(0xc02b)];
        tls.groups = vec![NamedGroup(0x001d)];
        let mut c = Config::new(tls, b"198.51.100.7:50123".to_vec(), [0x5a; 32]);
        c.pmtu = 1400;
        Server::new(c, random(9)).unwrap()
    }

    /// The server after the cookie exchange, with `records` records of the client's last flight taken
    /// (ClientKeyExchange, ChangeCipherSpec), the client and the records still to come.
    fn at(records: usize) -> (Server, Client<TestAuth>, Vec<Vec<u8>>) {
        let mut c = client_with(dtls_config(0xc02b, 0x001d, 1400), 1);
        let mut s = server();
        for _ in 0..2 {
            for d in c.take_datagrams() {
                s.handle_datagram(0, &d).unwrap();
            }
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(0, &d).unwrap();
            }
        }
        let mut flight = Vec::new();
        for d in c.take_datagrams() {
            let mut b = &d[..];
            while !b.is_empty() {
                let n = 13 + usize::from(u16::from_be_bytes([b[11], b[12]]));
                flight.push(b[..n].to_vec());
                b = &b[n..];
            }
        }
        assert_eq!(flight.len(), 3, "ClientKeyExchange, CCS, Finished");
        for r in &flight[..records] {
            s.handle_datagram(0, r).unwrap();
        }
        let rest = flight.split_off(records);
        (s, c, rest)
    }

    #[test]
    fn dtls12_server_state_matrix_in_the_clear() {
        // RFC 6347 section 4.2.4 with the order of RFC 5246 section 7.4: the ClientKeyExchange is awaited, then the
        // ChangeCipherSpec, which is not a handshake message. An unprotected record may also be dropped with no
        // effect (RFC 6347 sections 4.1.2.7 and 4.2.8).
        let legal: [&[u8]; 2] = [&[16], &[]];
        let mut failures = Vec::new();
        for (k, allowed) in legal.iter().enumerate() {
            for t in all_types() {
                if allowed.contains(&t) {
                    continue;
                }
                let (mut s, _c, rest) = at(k);
                // The ClientHellos are messages 0 and 1, the ClientKeyExchange 2.
                let seq = 2 + u16::from(k > 0);
                let d = plain_record(22, 0xFEFD, 0x1000, &dtls_fragment(t, 0, seq, 0, &[]));
                let r = s.handle_datagram(0, &d);
                let what = format!("state {k} type {t}");
                if r.is_ok() && !s.is_closed() {
                    for r in &rest {
                        let _ = s.handle_datagram(0, r);
                    }
                    if !s.is_established() {
                        failures.push(format!("{what}: dropped, then no handshake"));
                    }
                    continue;
                }
                let alerted = std::iter::from_fn(|| s.poll_transmit()).any(|d| clear_alert(&d));
                if r.is_ok() || !alerted || !s.is_closed() || s.is_established() {
                    failures.push(format!("{what}: {r:?}, alerted {alerted}"));
                }
            }
        }
        report(&failures);
    }

    // ---- after the client's ChangeCipherSpec, and the client-authentication shapes ----------------------------------

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Shape {
        Plain,
        ClientAuth,
        Declined,
    }

    /// The client's side of a handshake with the server under test, made of the crate's TLS 1.2 handshake in DTLS mode
    /// and its own record layer, so records can be sealed under the client's keys.
    struct Scripted {
        s: Server,
        tx: DtlsSender,
        rx: DtlsReceiver,
        tls: tls12::Handshake,
        /// The records of the client's last flight, not yet delivered, with the message type (0 for the CCS).
        flight: Vec<(Vec<u8>, u8)>,
        /// The `message_seq` of each record (of the next message for the CCS).
        seqs: Vec<u16>,
        /// The server's last flight, read by nobody yet.
        answer: Vec<Vec<u8>>,
        /// The body of the `ClientHello` that carried the cookie.
        hello: Vec<u8>,
    }

    fn scripted(shape: Shape) -> Scripted {
        let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
            big_chain(),
            Box::new(TestSigner::ecdsa_p256()),
        )]);
        cfg.cipher_suites = vec![CipherSuite(0xc02b)];
        cfg.groups = vec![NamedGroup(0x001d)];
        cfg.client_auth = match shape {
            Shape::Plain => None,
            Shape::ClientAuth => Some(ClientAuthConfig::required()),
            Shape::Declined => Some(ClientAuthConfig::optional()),
        };
        let mut c = Config::new(cfg, b"198.51.100.7:50123".to_vec(), [0x5a; 32]);
        c.pmtu = 16_000;
        let mut s = Server::new(c, random(9))
            .unwrap()
            .with_client_authenticator(Box::new(super::Auth::default()));
        let mut tls =
            tls12::Handshake::new_dtls(dtls_config(0xc02b, 0x001d, 1400).tls, random(1)).unwrap();
        if shape == Shape::ClientAuth {
            tls.set_client_credentials(vec![super::credential()]);
        }
        let mut tx = DtlsSender::new();
        tx.set_pmtu(Some(16_000));
        let mut auth = TestAuth::default();
        let seal = |tx: &mut DtlsSender, ct, data: &[u8]| {
            let mut d = Vec::new();
            let epoch = tx.current_epoch();
            tx.write(epoch, ct, data, &mut d).unwrap();
            d
        };
        let hello0 = tls.dtls_client_hello(&[], 0).unwrap();
        let d = seal(&mut tx, ContentType::Handshake, &hello0);
        s.handle_datagram(0, &d).unwrap();
        let hvr = s.poll_transmit().expect("HelloVerifyRequest");
        let cookie = HelloVerifyRequest::parse(&hvr[25..]).unwrap().cookie;
        let hello1 = tls.dtls_client_hello(cookie, 1).unwrap();
        let d = seal(&mut tx, ContentType::Handshake, &hello1);
        s.handle_datagram(0, &d).unwrap();
        let mut outs = Vec::new();
        while let Some(d) = s.poll_transmit() {
            for r in split_datagram(&d) {
                let (_, mut body) = r.unwrap();
                while !body.is_empty() {
                    let f = Fragment::parse(body).unwrap();
                    assert_eq!(f.body.len(), f.length as usize, "one fragment each");
                    let form =
                        transcript_form(f.msg_type, f.message_seq, f.body).expect("a message");
                    outs.extend(tls.handle_handshake(&form, &mut auth).unwrap());
                    body = &body[12 + f.body.len()..];
                }
            }
        }
        let (mut flight, mut seqs) = (Vec::new(), Vec::new());
        for o in outs {
            match o {
                Output::Handshake(m) => {
                    let f = Fragment::parse(&m).unwrap();
                    seqs.push(f.message_seq);
                    flight.push((seal(&mut tx, ContentType::Handshake, &m), f.msg_type));
                }
                Output::ChangeCipherSpec => {
                    seqs.push(seqs.last().unwrap() + 1);
                    flight.push((seal(&mut tx, ContentType::ChangeCipherSpec, &[1]), 0));
                }
                Output::WriteKeys(k) => {
                    tx.advance_epoch(&write_keys(&k)).unwrap();
                }
                _ => {}
            }
        }
        Scripted {
            s,
            tx,
            rx: DtlsReceiver::new(),
            tls,
            flight,
            seqs,
            answer: Vec::new(),
            hello: hello1[12..].to_vec(),
        }
    }

    fn write_keys(k: &tls12::TrafficKeys) -> Tls12WriteKeys {
        Tls12WriteKeys::new(
            Tls12Protection::AesGcm128,
            k.mac_key(),
            k.key(),
            k.fixed_iv(),
        )
        .unwrap()
    }

    impl Scripted {
        fn deliver(&mut self, from: usize, to: usize) {
            for (d, _) in &self.flight[from..to] {
                self.s.handle_datagram(0, d).unwrap();
            }
        }

        /// The keys the server writes with, installed once it has answered.
        fn read_answer(&mut self) {
            self.answer = std::iter::from_fn(|| self.s.poll_transmit()).collect();
            for o in self.tls.handle_change_cipher_spec(&[1]).unwrap() {
                if let Output::ReadKeys(k) = o {
                    self.rx.advance_epoch(&write_keys(&k)).unwrap();
                }
            }
            for d in &self.answer {
                self.rx.open_datagram(d);
            }
        }

        fn seal(&mut self, epoch: u16, ct: ContentType, data: &[u8]) -> Vec<u8> {
            let mut d = Vec::new();
            self.tx.write(epoch, ct, data, &mut d).unwrap();
            d
        }

        /// The alerts the server has queued: in the clear before its `ChangeCipherSpec`, else under its keys.
        fn alerts(&mut self) -> Vec<Vec<u8>> {
            let out: Vec<_> = std::iter::from_fn(|| self.s.poll_transmit()).collect();
            out.iter()
                .flat_map(|d| {
                    if d[0] == 21 && d[3..5] == [0, 0] {
                        vec![d[13..].to_vec()]
                    } else {
                        self.rx
                            .open_datagram(d)
                            .records
                            .into_iter()
                            .filter(|r| r.content_type == ContentType::Alert)
                            .map(|r| r.data)
                            .collect()
                    }
                })
                .collect()
        }

        fn refused(&mut self, r: Result<(), tlskit::Error>) -> Result<(), String> {
            let got = self.alerts();
            if r.is_ok()
                || got != [vec![2, super::UM.to_u8()]]
                || !self.s.is_closed()
                || self.s.is_established()
                || self.s.send_application_data(b"x").is_ok()
            {
                return Err(format!("{r:?}, alerts {got:?}"));
            }
            Ok(())
        }
    }

    #[test]
    fn dtls12_server_state_matrix_by_shape() {
        // RFC 6347 section 4.2.4 with the order of RFC 5246 sections 7.3 and 7.4. States: after each record of the
        // client's flight 5. A Finished comes immediately after the ChangeCipherSpec (section 7.4.9), under the new
        // keys; after the handshake only a ClientHello is in order (renegotiation, sections 7.4.1.2 and 7.2.2). An
        // unprotected record may also be dropped with no effect (RFC 6347 section 4.1.2.7).
        let cases: [(Shape, &[&[u8]]); 3] = [
            (Shape::Plain, &[&[16], &[], &[20]]),
            (Shape::ClientAuth, &[&[11], &[16], &[15], &[], &[20]]),
            (Shape::Declined, &[&[11], &[16], &[], &[20]]),
        ];
        let mut failures = Vec::new();
        for (shape, legal) in cases {
            let n = scripted(shape).flight.len();
            assert_eq!(
                legal.len(),
                n,
                "{shape:?}: a legal set for each state before the end"
            );
            // Unprotected probes in every state before the Finished.
            for (k, allowed) in legal.iter().enumerate() {
                for t in all_types() {
                    if allowed.contains(&t) {
                        continue;
                    }
                    let mut p = scripted(shape);
                    p.deliver(0, k);
                    let f = dtls_fragment(t, 0, p.seqs[k], 0, &[]);
                    let d = plain_record(22, 0xFEFD, 0x1000, &f);
                    let r = p.s.handle_datagram(0, &d);
                    let what = format!("{shape:?} state {k} type {t} unprotected");
                    if r.is_ok() && !p.s.is_closed() {
                        p.deliver(k, n);
                        if !p.s.is_established() {
                            failures.push(format!("{what}: dropped, then no handshake"));
                        }
                    } else if let Err(e) = p.refused(r) {
                        failures.push(format!("{what}: {e}"));
                    }
                }
            }
            // Protected probes: after the ChangeCipherSpec, then after the handshake.
            for established in [false, true] {
                for t in all_types() {
                    let allowed: u8 = if established { 1 } else { 20 };
                    if t == allowed {
                        continue;
                    }
                    let mut p = scripted(shape);
                    p.deliver(0, n - 1);
                    let seq = p.seqs[n - 1] + u16::from(established);
                    if established {
                        p.deliver(n - 1, n);
                        assert!(p.s.is_established(), "{shape:?}");
                        p.read_answer();
                    }
                    let f = dtls_fragment(t, 0, seq, 0, &[]);
                    let d = p.seal(1, ContentType::Handshake, &f);
                    let r = p.s.handle_datagram(0, &d);
                    if let Err(e) = p.refused(r) {
                        let state = if established {
                            "established"
                        } else {
                            "Finished awaited"
                        };
                        failures.push(format!("{shape:?} {state} type {t}: {e}"));
                    }
                }
            }
        }
        report(&failures);
    }

    /// RFC 6347 section 4.2.4: application data of the new epoch is discarded or buffered until the Finished. RFC 5246
    /// section 7.2.2: a renegotiation is refused with a `no_renegotiation` warning, and the connection goes on.
    #[test]
    fn dtls12_server_holds_data_until_the_finished_and_warns_on_renegotiation() {
        let mut p = scripted(Shape::Plain);
        p.deliver(0, 2);
        let d = p.seal(1, ContentType::ApplicationData, b"early");
        assert!(p.s.handle_datagram(0, &d).is_ok());
        assert_eq!(p.s.poll_event(), None);
        p.deliver(2, 3);
        assert!(p.s.is_established());
        while p.s.poll_event().is_some() {}
        p.read_answer();
        // A new handshake numbers its ClientHello 0 again (RFC 6347 section 4.2.2), whatever the first one's was.
        let hello = p.hello.clone();
        let f = dtls_fragment(1, hello.len(), 0, 0, &hello);
        let d = p.seal(1, ContentType::Handshake, &f);
        assert_eq!(p.s.handle_datagram(0, &d), Ok(()));
        assert_eq!(p.alerts(), [vec![1, 100]]);
        assert!(p.s.is_established());
    }

    /// Before a valid cookie the server holds nothing (RFC 6347 section 4.2.1).
    #[test]
    fn dtls12_server_keeps_no_state_for_a_message_before_the_client_hello() {
        for t in all_types() {
            if t == 1 {
                continue;
            }
            let mut s = server();
            let d = plain_record(22, 0xFEFD, 0, &dtls_fragment(t, 0, 0, 0, &[]));
            let _ = s.handle_datagram(0, &d);
            assert!(!s.is_established(), "type {t}");
            if !s.is_closed() {
                assert!(s.is_stateless(), "type {t}");
            }
        }
    }
}

// =========================================================================================================== DTLS 1.3

mod dtls13 {
    use super::{UM, all_types, clear_alert, report, some_types};
    use crate::dtls13_support::{
        Auth, ClientOpts, DTLS, ScriptedClient, ScriptedServer, ServerOpts, client_cfg,
        dtls_fragment, finished_mac, new_client, new_server, open, plain_record, random,
        server_cfg, sha256, tls_msg,
    };
    use tlskit::auth::ClientAuthConfig;
    use tlskit::dtls13::ContentType13;
    use tlskit::dtls13_client::Client;
    use tlskit::dtls13_psk::{PskOffer, ServerPsk};
    use tlskit::dtls13_server::Server;
    use tlskit::resume::{EarlyDataParams, ExternalPsk, KdfHash, MemoryPskStore};
    use tlskit::sha2::Sha256;
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls13_server_resume::{
        EarlyDataPolicy, ExternalPskConfig, ReplayDefence, ReplayState,
    };

    /// The client after `k` datagrams of the scripted server's flight (ServerHello, EncryptedExtensions,
    /// [CertificateRequest], Certificate, CertificateVerify, Finished), and the rest of the flight.
    fn client_at(k: usize, request: bool) -> (Client<Auth>, ScriptedServer, Vec<Vec<u8>>) {
        let mut c = new_client(client_cfg(1400), 1);
        let mut s = ScriptedServer::new(ServerOpts {
            request_certificate: request,
            ..ServerOpts::default()
        });
        let ch = c.poll_transmit().expect("ClientHello");
        let mut flight = s.on_client_hello(&ch);
        assert_eq!(flight.len(), 5 + usize::from(request), "one message each");
        for d in &flight[..k] {
            c.handle_datagram(0, d).unwrap();
        }
        let rest = flight.split_off(k);
        (c, s, rest)
    }

    /// The protected alerts in `datagrams`, read with the peer's keys.
    fn alerts(rx: &mut tlskit::dtls13::Dtls13Receiver, datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
        datagrams
            .iter()
            .flat_map(|d| open(rx, d))
            .filter(|r| r.2 == ContentType13::Alert)
            .map(|r| r.3)
            .collect()
    }

    #[test]
    fn dtls13_client_state_matrix() {
        // RFC 9147 section 5 with the order of RFC 9846 section 4. NewConnectionId and RequestConnectionId without a
        // negotiated connection ID are unexpected_message (RFC 9147 section 9). An unprotected record may also be
        // dropped with no effect (RFC 9147 section 4.5.2).
        let plain: &[&[u8]] = &[&[2], &[8], &[11, 13], &[15], &[20], &[4, 24]];
        let requested: &[&[u8]] = &[&[2], &[8], &[11, 13], &[11], &[15], &[20], &[4, 24]];
        let mut failures = Vec::new();
        for (request, legal) in [(false, plain), (true, requested)] {
            for (k, allowed) in legal.iter().enumerate() {
                for t in some_types() {
                    if allowed.contains(&t) {
                        continue;
                    }
                    let (mut c, mut s, rest) = client_at(k, request);
                    let epoch = match k {
                        0 => 0,
                        k if k == legal.len() - 1 => 3,
                        _ => 2,
                    };
                    let seq = u16::try_from(k).unwrap();
                    let mut r = Ok(());
                    for d in s.send(epoch, t, seq, &[]) {
                        r = c.handle_datagram(0, &d);
                    }
                    let what = format!("request {request} state {k} type {t}");
                    if r.is_ok() && epoch == 0 && !c.is_closed() {
                        for d in &rest {
                            let _ = c.handle_datagram(0, d);
                        }
                        if !c.is_established() {
                            failures.push(format!("{what}: dropped, then no handshake"));
                        }
                        continue;
                    }
                    let out: Vec<_> = std::iter::from_fn(|| c.poll_transmit()).collect();
                    let alerted = if epoch == 0 {
                        out.iter().any(|d| clear_alert(d))
                    } else {
                        alerts(&mut s.wire.rx, &out) == [vec![2, UM.to_u8()]]
                    };
                    if r.is_ok() || !alerted || !c.is_closed() || c.is_established() {
                        failures.push(format!("{what}: {r:?}, alerted {alerted}"));
                    } else if c.send_application_data(0, b"x").is_ok() {
                        failures.push(format!("{what}: still sends data"));
                    }
                }
            }
        }
        report(&failures);
    }

    /// The server with the scripted client's Finished still to be delivered.
    fn server_awaiting_finished() -> (Server<EcdsaSigner>, ScriptedClient, Vec<Vec<u8>>) {
        let mut sv = new_server(server_cfg(1400), 7);
        let mut c = ScriptedClient::new(ClientOpts::default());
        sv.handle_datagram(0, &c.send_client_hello()).unwrap();
        let mut finished = Vec::new();
        for _ in 0..4 {
            let out: Vec<_> = std::iter::from_fn(|| sv.poll_transmit()).collect();
            for d in out {
                let reply = c.on_server_datagram(&d);
                if c.finished_seen {
                    finished.extend(reply);
                } else {
                    for r in reply {
                        sv.handle_datagram(0, &r).unwrap();
                    }
                }
            }
        }
        assert!(c.finished_seen, "the server's flight");
        (sv, c, finished)
    }

    #[test]
    fn dtls13_server_state_matrix() {
        // RFC 9147 section 5 with the order of RFC 9846 section 4, after the cookie exchange: states "Finished
        // awaited" (epoch 2) and "established" (epoch 3).
        let mut failures = Vec::new();
        for established in [false, true] {
            for t in some_types() {
                let allowed: &[u8] = if established { &[24] } else { &[20] };
                if allowed.contains(&t) {
                    continue;
                }
                let (mut sv, mut c, finished) = server_awaiting_finished();
                let (epoch, seq) = if established {
                    for d in &finished {
                        sv.handle_datagram(0, d).unwrap();
                    }
                    assert!(sv.is_established());
                    while sv.poll_transmit().is_some() {}
                    (3, c.next_seq)
                } else {
                    (2, c.next_seq - 1)
                };
                let f = dtls_fragment(t, 0, seq, 0, &[]);
                let d = c.wire.seal(epoch, ContentType13::Handshake, &f);
                let r = sv.handle_datagram(0, &d);
                let what = format!("established {established} type {t}");
                let out: Vec<_> = std::iter::from_fn(|| sv.poll_transmit()).collect();
                let got = alerts(&mut c.wire.rx, &out);
                if r.is_ok()
                    || got != [vec![2, UM.to_u8()]]
                    || !sv.is_closed()
                    || sv.is_established()
                {
                    failures.push(format!("{what}: {r:?}, alerts {got:?}"));
                } else if sv.send_application_data(0, b"x").is_ok() {
                    failures.push(format!("{what}: still sends data"));
                }
            }
        }
        report(&failures);
    }

    // ---- the PSK, early-data and client-authentication shapes ------------------------------------------------------

    const PSK_ID: &[u8] = b"device-17";
    const PSK_KEY: [u8; 32] = [0x42; 32];
    /// Past the replay record's retention, so early data can be accepted.
    const NOW: u64 = 100_000;

    fn external(early: bool) -> ExternalPsk {
        let psk = ExternalPsk::new(PSK_ID, &PSK_KEY, KdfHash::Sha256).unwrap();
        if !early {
            return psk;
        }
        psk.with_early_data(EarlyDataParams::new(1000, 0x1301))
            .unwrap()
    }

    /// As [`client_at`] for a handshake the server resumes from a PSK: ServerHello, EncryptedExtensions, Finished.
    fn psk_client_at(k: usize, early: bool) -> (Client<Auth>, ScriptedServer, Vec<Vec<u8>>) {
        let offer = PskOffer::default()
            .with_external(vec![external(early)])
            .with_early_data(early);
        let mut c =
            Client::new_with_psks(client_cfg(1400), random(1), Auth::default(), 0, offer).unwrap();
        let mut s = ScriptedServer::new(ServerOpts {
            psk: Some(PSK_KEY.to_vec()),
            ee_extensions: if early { vec![0, 42, 0, 0] } else { Vec::new() },
            ..ServerOpts::default()
        });
        let ch = c.poll_transmit().expect("ClientHello");
        let mut flight = s.on_client_hello(&ch);
        assert_eq!(flight.len(), 3, "one message each");
        for d in &flight[..k] {
            c.handle_datagram(0, d).unwrap();
        }
        let rest = flight.split_off(k);
        (c, s, rest)
    }

    #[test]
    fn dtls13_client_state_matrix_with_a_psk() {
        // RFC 9846 section 2.2: a PSK handshake has no Certificate, CertificateVerify or CertificateRequest.
        let legal: [&[u8]; 4] = [&[2], &[8], &[20], &[4, 24]];
        let mut failures = Vec::new();
        for early in [false, true] {
            // The script itself completes.
            let (mut c, _, rest) = psk_client_at(0, early);
            for d in &rest {
                c.handle_datagram(0, d).unwrap();
            }
            assert!(c.is_established(), "early {early}");
            for (k, allowed) in legal.iter().enumerate() {
                for t in some_types() {
                    if allowed.contains(&t) {
                        continue;
                    }
                    let (mut c, mut s, rest) = psk_client_at(k, early);
                    let epoch = match k {
                        0 => 0,
                        3 => 3,
                        _ => 2,
                    };
                    let mut r = Ok(());
                    for d in s.send(epoch, t, u16::try_from(k).unwrap(), &[]) {
                        r = c.handle_datagram(0, &d);
                    }
                    let what = format!("early {early} state {k} type {t}");
                    if r.is_ok() && epoch == 0 && !c.is_closed() {
                        for d in &rest {
                            let _ = c.handle_datagram(0, d);
                        }
                        if !c.is_established() {
                            failures.push(format!("{what}: dropped, then no handshake"));
                        }
                        continue;
                    }
                    let out: Vec<_> = std::iter::from_fn(|| c.poll_transmit()).collect();
                    let alerted = if epoch == 0 {
                        out.iter().any(|d| clear_alert(d))
                    } else {
                        // Records of epoch 1, the early data's, may sit beside the alert.
                        alerts(&mut s.wire.rx, &out) == [vec![2, UM.to_u8()]]
                    };
                    if r.is_ok() || !alerted || !c.is_closed() || c.is_established() {
                        failures.push(format!("{what}: {r:?}, alerted {alerted}"));
                    }
                }
            }
        }
        report(&failures);
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Shape {
        Psk,
        Early,
        ClientAuth,
        Declined,
    }

    /// The client's messages of the handshake after the server's flight, as `(type, body)`, but for the Finished.
    fn before_finished(shape: Shape) -> Vec<(u8, Vec<u8>)> {
        let vec24 = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[1..], b].concat();
        match shape {
            Shape::Psk | Shape::Early => Vec::new(),
            Shape::Declined => vec![(11, [&[0][..], &vec24(&[])].concat())],
            Shape::ClientAuth => {
                let entry = [vec24(&[0x30, 3, 2, 1, 7]), vec![0, 0]].concat();
                let cv = [&[4, 3, 0, 8][..], super::SIGNATURE].concat();
                vec![(11, [&[0][..], &vec24(&entry)].concat()), (15, cv)]
            }
        }
    }

    /// The server after the ClientHello and its own flight, with `taken` of the client's messages delivered.
    fn shaped_server_at(shape: Shape, taken: usize) -> (Server<EcdsaSigner>, ScriptedClient) {
        let mut cfg = server_cfg(1400);
        // A HelloRetryRequest rules early data out (RFC 9846 section 4.3.10), so this shape has no cookie exchange.
        cfg.require_cookie = shape != Shape::Early;
        let mut sv = new_server(cfg, 7);
        let mut opts = ClientOpts::default();
        match shape {
            Shape::Psk | Shape::Early => {
                let early = shape == Shape::Early;
                let mut store = MemoryPskStore::default();
                store.insert(external(early));
                let mut psk = ServerPsk::default()
                    .with_external(Some(ExternalPskConfig::new(Box::new(store))));
                if early {
                    psk.early_data = Some(EarlyDataPolicy::new(
                        1000,
                        ReplayDefence::ClientHelloRecording(Box::new(ReplayState::new(
                            20_000, 64, 0,
                        ))),
                    ));
                }
                sv = sv.with_psks(psk);
                opts.psk = Some((PSK_ID.to_vec(), PSK_KEY.to_vec()));
                opts.early_data = early;
            }
            Shape::ClientAuth => {
                sv = sv.with_client_auth(
                    ClientAuthConfig::required(),
                    Box::new(super::Auth::default()),
                );
            }
            Shape::Declined => {
                sv = sv.with_client_auth(
                    ClientAuthConfig::optional(),
                    Box::new(super::Auth::default()),
                );
            }
        }
        let mut c = ScriptedClient::new(opts);
        sv.handle_datagram(NOW, &c.send_client_hello()).unwrap();
        for _ in 0..4 {
            let out: Vec<_> = std::iter::from_fn(|| sv.poll_transmit()).collect();
            for d in out {
                let reply = c.on_server_datagram(&d);
                if !c.finished_seen {
                    for r in reply {
                        sv.handle_datagram(NOW, &r).unwrap();
                    }
                }
            }
        }
        assert!(c.finished_seen, "{shape:?}: the server's flight");
        assert_eq!(sv.early_data_accepted(), shape == Shape::Early, "{shape:?}");
        // The Finished the script made is not sent: the messages before it change what it must cover.
        let first = c.next_seq - 1;
        let mut msgs = before_finished(shape);
        for (t, b) in &msgs {
            c.transcript.extend_from_slice(&tls_msg(*t, b));
        }
        let c_hs = &c.hs.as_ref().unwrap().c_hs;
        let fin = finished_mac::<Sha256>(DTLS, c_hs, &sha256(&c.transcript));
        msgs.push((20, fin));
        for (i, (t, b)) in msgs.iter().enumerate().take(taken) {
            let f = dtls_fragment(*t, b.len(), first + i as u16, 0, b);
            let d = c.wire.seal(2, ContentType13::Handshake, &f);
            sv.handle_datagram(NOW, &d).unwrap();
        }
        c.next_seq = first + taken as u16;
        (sv, c)
    }

    #[test]
    fn dtls13_server_state_matrix_by_shape() {
        // RFC 9846 sections 2 and 4.5 (a client that was asked for a certificate answers with Certificate, then
        // CertificateVerify unless the Certificate is empty, then Finished); RFC 9147 section 5.6 (no EndOfEarlyData
        // in DTLS 1.3). The last state of each shape is "established".
        let cases: [(Shape, &[u8]); 4] = [
            (Shape::Psk, &[20, 24]),
            (Shape::Early, &[20, 24]),
            (Shape::ClientAuth, &[11, 15, 20, 24]),
            (Shape::Declined, &[11, 20, 24]),
        ];
        let mut failures = Vec::new();
        for (shape, legal) in cases {
            for (k, &allowed) in legal.iter().enumerate() {
                let established = k == legal.len() - 1;
                let (sv, _) = shaped_server_at(shape, k);
                assert_eq!(sv.is_established(), established, "{shape:?} state {k}");
                for t in some_types() {
                    if t == allowed {
                        continue;
                    }
                    let (mut sv, mut c) = shaped_server_at(shape, k);
                    while sv.poll_transmit().is_some() {}
                    let f = dtls_fragment(t, 0, c.next_seq, 0, &[]);
                    let epoch = if established { 3 } else { 2 };
                    let d = c.wire.seal(epoch, ContentType13::Handshake, &f);
                    let r = sv.handle_datagram(NOW, &d);
                    let out: Vec<_> = std::iter::from_fn(|| sv.poll_transmit()).collect();
                    let got = alerts(&mut c.wire.rx, &out);
                    if r.is_ok()
                        || got != [vec![2, UM.to_u8()]]
                        || !sv.is_closed()
                        || sv.is_established()
                    {
                        failures.push(format!("{shape:?} state {k} type {t}: {r:?}, {got:?}"));
                    }
                }
            }
        }
        report(&failures);
    }

    /// Before the cookie exchange the server holds nothing (RFC 9147 section 5.1): a message other than a
    /// ClientHello leaves it so, whether it is dropped or answered.
    #[test]
    fn dtls13_server_keeps_no_state_for_a_message_before_the_client_hello() {
        for t in all_types() {
            if t == 1 {
                continue;
            }
            let mut sv = new_server(server_cfg(1400), 7);
            let d = plain_record(22, 0xFEFD, 0, &dtls_fragment(t, 0, 0, 0, &[]));
            let _ = sv.handle_datagram(0, &d);
            assert!(!sv.is_established(), "type {t}");
            if !sv.is_closed() {
                assert!(sv.is_stateless(), "type {t}");
            }
        }
    }
}

// ====================================================================================== facades, record level

fn facade_client() -> tlskit::tls::Client<Auth> {
    let cfg = tlskit::tls::ConfigBuilder::default()
        .with_server_name(Some("example.test".into()))
        .build()
        .unwrap();
    tlskit::tls::Client::new(cfg, dtls13_support::random(1), Auth::default()).unwrap()
}

fn facade_server(tls13: bool) -> tlskit::tls::Server<Cheap13> {
    let t13 = tls13.then(|| tlskit::tls::ServerTls13::new(server_cfg13(F13::Plain), Cheap13));
    tlskit::tls::Server::new(
        t13,
        Some(server_cfg12(F12::Full)),
        dtls13_support::random(9),
    )
    .unwrap()
}

stream!(tlskit::tls::Client<Auth>, is_closed);
stream!(tlskit::tls::Server<Cheap13>, is_closed);

fn facade_client_sent() -> Box<dyn Stream> {
    let mut c = facade_client();
    c.take_output();
    Box::new(c)
}

/// The record script of a facade pair, and the version they agreed.
fn facade_script(tls13: bool) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut c, mut s) = (facade_client(), facade_server(tls13));
    let script = record_script(&mut c, &mut s);
    let want = if tls13 {
        tlskit::auth::ProtocolVersion::Tls13
    } else {
        tlskit::auth::ProtocolVersion::Tls12
    };
    assert_eq!((c.version(), s.version()), (Some(want), Some(want)));
    script
}

#[test]
fn the_tls13_facades_record_content_type_matrix() {
    let (to_s, to_c) = facade_script(true);
    let mut failures = Vec::new();
    content_types13(
        "tls::Client 1.3",
        &facade_client_sent,
        &to_c,
        1,
        0,
        &mut failures,
    );
    content_types13(
        "tls::Server 1.3",
        &|| Box::new(facade_server(true)),
        &to_s,
        1,
        1,
        &mut failures,
    );
    report(&failures);
}

/// The legal sets of a TLS 1.2 record script: the first message of the record that comes next.
fn legal12(records: &[Vec<u8>]) -> Vec<Vec<u8>> {
    records
        .iter()
        .map(|r| match (r[0], r.get(5)) {
            // A CertificateRequest may come before the ServerHelloDone (RFC 5246 section 7.3).
            (22, Some(14)) => vec![13, 14],
            (22, Some(&t)) => vec![t],
            _ => vec![],
        })
        .collect()
}

#[test]
fn the_tls12_facades_record_matrix_before_change_cipher_spec() {
    let (to_s, to_c) = facade_script(false);
    let (lc, ls) = (legal12(&to_c), legal12(&to_s));
    let lc: Vec<&[u8]> = lc.iter().map(Vec::as_slice).collect();
    let ls: Vec<&[u8]> = ls.iter().map(Vec::as_slice).collect();
    let mut failures = Vec::new();
    record_matrix_clear(
        "tls::Client 1.2",
        &facade_client_sent,
        &to_c,
        &lc,
        3,
        &[0],
        &mut failures,
    );
    record_matrix_clear(
        "tls::Server 1.2",
        &|| Box::new(facade_server(false)),
        &to_s,
        &ls,
        3,
        &[],
        &mut failures,
    );
    report(&failures);
}

// ============================================================================ record level after ChangeCipherSpec

/// The octets of an alert record the engine under test sent, read with its keys after its Finished.
type Opener<'a> = dyn Fn(&[u8], &[u8]) -> Vec<u8> + 'a;

/// Seals records as the peer of the engine under test does: `(content type, plaintext, sequence number, the record the
/// peer sealed before)`.
type Sealer<'a> = dyn Fn(u8, &[u8], u64, &[u8]) -> Vec<u8> + 'a;

/// The states after the peer's ChangeCipherSpec: its Finished awaited, then connected. In the first only the Finished
/// is in order (RFC 5246 section 7.4.9, RFC 2246 section 7.4.9): no other handshake message, no application data, no
/// second ChangeCipherSpec. Once connected a client may be sent a HelloRequest and a server a ClientHello (sections
/// 7.4.1.1 and 7.4.1.2) and nothing else of the handshake. `tls12` says an unknown record type is refused.
#[allow(clippy::too_many_arguments)] // the two directions of one connection
fn record_matrix_protected(
    name: &str,
    build: &dyn Fn() -> Box<dyn Stream>,
    inputs: &[Vec<u8>],
    seal: &Sealer<'_>,
    open: &Opener<'_>,
    own_finished: &[u8],
    server: bool,
    failures: &mut Vec<String>,
) {
    let finished = inputs.len() - 1;
    assert_eq!(
        inputs[finished - 1][0],
        20,
        "{name}: CCS, then the Finished"
    );
    for (k, seq) in [(finished, 0), (inputs.len(), 1)] {
        let connected = k == inputs.len();
        // A server's ChangeCipherSpec goes out only after the client's Finished.
        let clear = server && !connected;
        let mut check = |what: String, ct: u8, body: &[u8]| {
            let probe = seal(ct, body, seq, &inputs[k - 1]);
            let mut e = build();
            for r in &inputs[..k] {
                e.feed(r).unwrap();
            }
            e.out();
            let r = e.feed(&probe);
            let out = e.out();
            let recs = split_records(&out);
            let alert = match recs.as_slice() {
                [a] if a[0] == 21 && clear => a[5..].to_vec(),
                [a] if a[0] == 21 => open(a, own_finished),
                _ => Vec::new(),
            };
            if r.is_ok() || alert != [2, UM.to_u8()] || !e.over() {
                failures.push(format!("{name} state {k} {what}: {r:?}, alert {alert:?}"));
            }
        };
        for t in all_types() {
            let allowed = match (connected, server) {
                (false, _) => t == 20,
                (true, false) => t == 0,
                (true, true) => t == 1,
            };
            // A client ignores or refuses a HelloRequest during a handshake with a warning.
            if !allowed && !(t == 0 && !server) {
                check(format!("handshake type {t}"), 22, &empty(t));
            }
        }
        for ct in UNKNOWN_TYPES {
            check(format!("content type {ct}"), ct, &[1]);
        }
        if !connected {
            check("application_data".into(), 23, b"x");
        }
        check("ChangeCipherSpec".into(), 20, &[1]);
    }
    // The keys are right: application data sealed with them is read once connected.
    let mut e = build();
    for r in inputs {
        e.feed(r).unwrap();
    }
    let data = seal(23, b"x", 1, &inputs[finished]);
    assert_eq!(e.feed(&data), Ok(()), "{name}: the sealer's keys");
}

/// The first octets of a handshake message's body after `legacy_version`: the random of a hello record.
fn random_of(hello: &[u8]) -> [u8; 32] {
    hello[11..43].try_into().unwrap()
}

#[test]
fn tls12_record_matrix_after_change_cipher_spec() {
    use tlskit::record::{
        ContentType, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
    };
    let (to_s, to_c) = record_script(&mut record_client12(), &mut record_server12());
    // The main secret, from a message-level client with the same random source fed the same flight.
    let (mut c, _) = client12(F12::Full);
    let mut auth = Auth::default();
    for r in to_c.iter().take_while(|r| r[0] == 22) {
        let mut b = &r[5..];
        while !b.is_empty() {
            let n = 4 + usize::from(u16::from_be_bytes([b[2], b[3]]));
            c.handle_handshake(&b[..n], &mut auth).unwrap();
            b = &b[n..];
        }
    }
    let master = c.main_secret().expect("after the ServerHelloDone").to_vec();
    let seed = [random_of(&to_c[0]), random_of(&to_s[0])].concat();
    let kb = tls12_support::tls_prf(false, &master, b"key expansion", &seed, 40);
    // client_write_key, server_write_key, client_write_IV, server_write_IV (RFC 5246 section 6.3, RFC 5288 section 3).
    let sealer = |key: Vec<u8>, iv: Vec<u8>| {
        move |ct: u8, body: &[u8], seq: u64, _: &[u8]| {
            let ct = match ct {
                20 => ContentType::ChangeCipherSpec,
                22 => ContentType::Handshake,
                23 => ContentType::ApplicationData,
                // An unknown type is refused at the header, before any protection is looked at.
                _ => return record(ct, body),
            };
            let mut tx = Tls12Sender::new();
            tx.install(&Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &key, &iv).unwrap())
                .unwrap();
            tx.fast_forward_sequence(seq).unwrap();
            let mut out = Vec::new();
            tx.write(ct, body, &mut out).unwrap();
            out
        }
    };
    let opener = |key: Vec<u8>, iv: Vec<u8>| {
        move |alert: &[u8], finished: &[u8]| {
            let mut rx = Tls12Receiver::new();
            rx.install(&Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &key, &iv).unwrap())
                .unwrap();
            rx.read(finished).unwrap();
            rx.read(alert).unwrap().0.data
        }
    };
    let client_writes = sealer(kb[..16].to_vec(), kb[32..36].to_vec());
    let server_writes = sealer(kb[16..32].to_vec(), kb[36..].to_vec());
    let client_reads = opener(kb[..16].to_vec(), kb[32..36].to_vec());
    let server_reads = opener(kb[16..32].to_vec(), kb[36..].to_vec());
    let mut failures = Vec::new();
    record_matrix_protected(
        "tls12 client",
        &|| {
            let mut c = record_client12();
            c.take_output();
            Box::new(c)
        },
        &to_c,
        &server_writes,
        &client_reads,
        &to_s[to_s.len() - 1],
        false,
        &mut failures,
    );
    record_matrix_protected(
        "tls12 server",
        &|| Box::new(record_server12()),
        &to_s,
        &client_writes,
        &server_reads,
        &to_c[to_c.len() - 1],
        true,
        &mut failures,
    );
    report(&failures);
}

/// One TLS 1.0 or 1.1 record under `AES_128_CBC_SHA` (RFC 2246 and RFC 4346 section 6.2.3.2), written here.
fn protect_legacy(
    ct: u8,
    minor: u8,
    content: &[u8],
    seq: u64,
    mac_key: &[u8],
    key: &[u8],
    iv: &[u8],
) -> Vec<u8> {
    use tlskit::hmac::Hmac;
    use tlskit::sha1::Sha1;
    let mut m = Hmac::<Sha1>::new(mac_key);
    m.update(&seq.to_be_bytes());
    m.update(&[ct, 3, minor]);
    m.update(&u16::try_from(content.len()).unwrap().to_be_bytes());
    m.update(content);
    let mut body = content.to_vec();
    body.extend_from_slice(m.finalize().as_bytes());
    let pad = 15 - (body.len() % 16);
    body.extend(std::iter::repeat_n(pad as u8, pad + 1));
    let iv: [u8; 16] = iv.try_into().unwrap();
    let aes = tlskit::aes::Aes::new(key).unwrap();
    tlskit::cbc::encrypt_in_place(&aes, &iv, &mut body).unwrap();
    let explicit: &[u8] = if minor == 2 { &iv } else { &[] };
    let mut out = vec![ct, 3, minor];
    out.extend_from_slice(&((explicit.len() + body.len()) as u16).to_be_bytes());
    out.extend_from_slice(explicit);
    out.extend_from_slice(&body);
    out
}

#[test]
fn tls10_and_tls11_record_matrix_after_change_cipher_spec() {
    use tlskit::tls10::LegacyVersion as V;
    let suite = tlskit::tls12_msg::CipherSuite(0xc009);
    let mut failures = Vec::new();
    for (v, minor) in [(V::Tls10, 1), (V::Tls11, 2)] {
        let client = || {
            let mut cfg = legacy_support::client_config(v, v);
            cfg.cipher_suites = vec![suite];
            tlskit::tls10::Client::new(
                cfg,
                legacy_support::random(1),
                legacy_support::Auth::default(),
            )
            .unwrap()
        };
        let (to_s, to_c) = record_script(&mut client(), &mut legacy_server(v));
        let mut c = client();
        c.take_output();
        for r in to_c.iter().take_while(|r| r[0] == 22) {
            c.handle_input(r).unwrap();
        }
        let master = c.main_secret().expect("after the ServerHelloDone").to_vec();
        let (cr, sr) = (random_of(&to_s[0]), random_of(&to_c[0]));
        let mut kb = [0u8; 104];
        tlskit::tls10::prf(&master, b"key expansion", &[&sr, &cr], &mut kb);
        // MAC keys, keys, then IVs, the client's first of each pair (section 6.3). TLS 1.0 chains the IV from the last
        // block the writer sent; TLS 1.1 puts one in each record.
        let sealer = |mac: std::ops::Range<usize>, key: std::ops::Range<usize>, iv: usize| {
            move |ct: u8, body: &[u8], seq: u64, previous: &[u8]| {
                let iv = if minor == 1 && seq > 0 {
                    previous[previous.len() - 16..].to_vec()
                } else {
                    kb[iv..iv + 16].to_vec()
                };
                protect_legacy(
                    ct,
                    minor,
                    body,
                    seq,
                    &kb[mac.clone()],
                    &kb[key.clone()],
                    &iv,
                )
            }
        };
        // The alert is the first block after the writer's Finished, so its IV is that record's last block (TLS 1.0) or
        // its own explicit one (TLS 1.1).
        let opener = |key: std::ops::Range<usize>| {
            move |alert: &[u8], finished: &[u8]| {
                let (iv, mut body) = if minor == 1 {
                    (
                        finished[finished.len() - 16..].to_vec(),
                        alert[5..].to_vec(),
                    )
                } else {
                    (alert[5..21].to_vec(), alert[21..].to_vec())
                };
                let aes = tlskit::aes::Aes::new(&kb[key.clone()]).unwrap();
                let iv: [u8; 16] = iv.try_into().unwrap();
                tlskit::cbc::decrypt_in_place(&aes, &iv, &mut body).unwrap();
                body[..2].to_vec()
            }
        };
        record_matrix_protected(
            &format!("{v:?} client"),
            &|| {
                let mut c = client();
                c.take_output();
                Box::new(c)
            },
            &to_c,
            &sealer(20..40, 56..72, 88),
            &opener(40..56),
            &to_s[to_s.len() - 1],
            false,
            &mut failures,
        );
        record_matrix_protected(
            &format!("{v:?} server"),
            &|| Box::new(legacy_server(v)),
            &to_s,
            &sealer(0..20, 40..56, 72),
            &opener(56..72),
            &to_c[to_c.len() - 1],
            true,
            &mut failures,
        );
    }
    report(&failures);
}

// ================================================================================================ the dual-stack DTLS

mod dual {
    use super::{clear_alert, report, some_types};
    use crate::dtls13_support::{
        Auth, ECDSA256_SECRET, client_cfg, dtls_fragment, new_server, plain_record, random,
        server_cfg, signer,
    };
    use crate::tls12_support::random as random12;
    use tlskit::dtls_dual::{Client, Config, Server, Version};
    use tlskit::dtls_server::{Config as Config12, Server as Server12};
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls12_server::{Credential, ServerConfig};

    fn client() -> Client<Auth> {
        let mut v13 = client_cfg(1400);
        v13.server_name = Some("example.test".to_owned());
        let mut v12 = tlskit::dtls::Config::default();
        v12.tls.server_name = Some("example.test".to_owned());
        v12.tls.signature_schemes = vec![tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256];
        v12.pmtu = 1400;
        Client::new(
            Config::new(v13, v12),
            random(1),
            random12(2),
            Auth::default(),
            0,
        )
        .unwrap()
    }

    fn server12() -> Server12 {
        let mut tls = ServerConfig::new(vec![Credential::ecdhe(
            crate::dtls13_support::big_chain(),
            Box::new(signer()),
        )]);
        tls.cipher_suites = vec![tlskit::tls12_msg::CipherSuite(0xc02b)];
        let mut c = Config12::new(tls, b"198.51.100.7:50123".to_vec(), ECDSA256_SECRET);
        c.pmtu = 1400;
        Server12::new(c, random12(9)).unwrap()
    }

    fn server(v: Version) -> Server<EcdsaSigner> {
        match v {
            Version::Dtls13 => Server::new(Some(new_server(server_cfg(1400), 7)), Some(server12())),
            Version::Dtls12 => Server::new(None, Some(server12())),
        }
        .unwrap()
    }

    /// Both ends and the datagrams on their way.
    struct Link {
        c: Client<Auth>,
        s: Server<EcdsaSigner>,
        to_c: std::collections::VecDeque<Vec<u8>>,
        to_s: std::collections::VecDeque<Vec<u8>>,
    }

    impl Link {
        fn new(v: Version) -> Self {
            Self {
                c: client(),
                s: server(v),
                to_c: Default::default(),
                to_s: Default::default(),
            }
        }

        fn collect(&mut self) {
            self.to_s
                .extend(std::iter::from_fn(|| self.c.poll_transmit()));
            self.to_c
                .extend(std::iter::from_fn(|| self.s.poll_transmit()));
        }

        /// Delivers one datagram, the server's first. False when nothing is on its way.
        fn step(&mut self) -> Option<bool> {
            self.collect();
            let to_client = !self.to_c.is_empty();
            if to_client {
                let d = self.to_c.pop_front().unwrap();
                let _ = self.c.handle_datagram(0, &d);
            } else {
                let d = self.to_s.pop_front()?;
                let _ = self.s.handle_datagram(0, &d);
            }
            Some(to_client)
        }

        fn finish(&mut self) -> bool {
            for _ in 0..200 {
                if self.step().is_none() {
                    break;
                }
            }
            self.c.is_established() && self.s.is_established()
        }

        /// As [`Link::finish`], keeping what the chosen end sends.
        fn finish_watching(&mut self, client: bool, seen: &mut Vec<Vec<u8>>) -> bool {
            for _ in 0..200 {
                self.collect();
                let q = if client { &self.to_s } else { &self.to_c };
                seen.extend(q.iter().cloned());
                if self.step().is_none() {
                    break;
                }
            }
            self.c.is_established() && self.s.is_established()
        }

        /// Runs until `k` datagrams have reached the chosen end and the next one for it is on its way. The `message_seq`
        /// of that one, when it shows one.
        fn advance(&mut self, client: bool, k: usize) -> Option<(Option<u16>, Option<u8>)> {
            let mut n = 0;
            loop {
                self.collect();
                let next_is_client = !self.to_c.is_empty();
                if n == k && next_is_client == client {
                    let q = if client { &self.to_c } else { &self.to_s };
                    let d = q.front()?;
                    let plain = d[0] == 22 && d[3..5] == [0, 0];
                    return Some((
                        plain.then(|| u16::from_be_bytes([d[17], d[18]])),
                        plain.then(|| d[13]),
                    ));
                }
                if self.step()? == client {
                    n += 1;
                }
            }
        }
    }

    #[test]
    fn the_dual_stack_ends_take_an_unprotected_message_or_refuse_it() {
        // RFC 9147 section 4.5.2 and RFC 6347 section 4.1.2.7: a record that is not protected is anyone's and may be
        // dropped with no effect; an alert for it is unexpected_message (RFC 9846 section 4, RFC 5246
        // section 7.4).
        let mut failures = Vec::new();
        for v in [Version::Dtls12, Version::Dtls13] {
            assert!(Link::new(v).finish(), "{v:?}: the script completes");
            for client in [true, false] {
                let mut seq = 0;
                for k in 0..16 {
                    let Some((next_seq, next_type)) = Link::new(v).advance(client, k) else {
                        break;
                    };
                    seq = next_seq.unwrap_or(seq + 1);
                    for t in some_types() {
                        // The type on its way is permitted here, and so is a HelloRequest to a client.
                        if next_type == Some(t) || (client && t == 0) {
                            continue;
                        }
                        let mut l = Link::new(v);
                        l.advance(client, k).unwrap();
                        let f = dtls_fragment(t, 0, seq, 0, &[]);
                        let d = plain_record(22, 0xFEFD, 0x1000, &f);
                        let r = if client {
                            l.c.handle_datagram(0, &d)
                        } else {
                            l.s.handle_datagram(0, &d)
                        };
                        let closed = if client {
                            l.c.is_closed()
                        } else {
                            l.s.is_closed()
                        };
                        let side = if client { "client" } else { "server" };
                        let what = format!("{v:?} {side} state {k} type {t}");
                        if r.is_ok() && !closed {
                            // Held until the version is known, a message may be refused only then.
                            let mut seen = Vec::new();
                            if !l.finish_watching(client, &mut seen)
                                && !seen.iter().any(|d| clear_alert(d))
                            {
                                failures.push(format!("{what}: dropped, then no handshake"));
                            }
                            continue;
                        }
                        let out: Vec<_> = if client {
                            std::iter::from_fn(|| l.c.poll_transmit()).collect()
                        } else {
                            std::iter::from_fn(|| l.s.poll_transmit()).collect()
                        };
                        if r.is_ok() || !out.iter().any(|d| clear_alert(d)) {
                            failures.push(format!("{what}: {r:?}"));
                        }
                    }
                }
            }
        }
        report(&failures);
    }

    /// One forged datagram reaches the client before anything the server says, and the handshake completes as if it had
    /// not.
    fn survives(v: Version, what: &str, forged: &[u8], failures: &mut Vec<String>) {
        let mut l = Link::new(v);
        l.collect();
        let r = l.c.handle_datagram(0, forged);
        if r.is_err() || !l.finish() || l.c.version() != Some(v) {
            failures.push(format!("{v:?} {what}: {r:?}, version {:?}", l.c.version()));
        }
    }

    #[test]
    fn a_dual_stack_client_ignores_what_no_server_would_answer_with() {
        // RFC 6347 section 4.1.2.7 and RFC 9147 section 4.5.2: an invalid record is discarded.
        let hs = |t, len, seq, offset, body: &[u8]| {
            plain_record(
                22,
                0xFEFD,
                0x1000,
                &dtls_fragment(t, len, seq, offset, body),
            )
        };
        let whole = |t, seq, body: &[u8]| hs(t, body.len(), seq, 0, body);
        // A HelloVerifyRequest and a ServerHello that are well formed, where only the header is wrong.
        let hvr = [0xFE, 0xFF, 4, 1, 2, 3, 4];
        let mut sh = vec![0xFE, 0xFD];
        sh.extend_from_slice(&[7; 32]);
        sh.extend_from_slice(&[0, 0xC0, 0x2B, 0]);
        let mut late_epoch = whole(3, 0, &hvr);
        late_epoch[4] = 1;
        let mut trailing = sh.clone();
        trailing.extend_from_slice(&[0, 0, 0]);
        let mut protected = vec![0x2F, 0, 0, 0, 40];
        protected.extend_from_slice(&[0x5A; 40]);
        let mut cases: Vec<(String, Vec<u8>)> = vec![
            ("empty ServerHello".into(), whole(2, 0, &[])),
            ("cut ServerHello".into(), whole(2, 0, &sh[..20])),
            (
                "ServerHello with a trailing octet".into(),
                whole(2, 0, &trailing),
            ),
            ("ServerHello at message_seq 3".into(), whole(2, 3, &sh)),
            ("ServerHello at epoch 1".into(), {
                let mut d = whole(2, 0, &sh);
                d[4] = 1;
                d
            }),
            (
                "HelloVerifyRequest at message_seq 3".into(),
                whole(3, 3, &hvr),
            ),
            ("HelloVerifyRequest at epoch 1".into(), late_epoch),
            (
                "part of a HelloVerifyRequest".into(),
                hs(3, 40, 0, 0, &hvr[..3]),
            ),
            ("part of a ServerHello".into(), hs(2, 200, 0, 0, &sh[..10])),
            ("a protected record".into(), protected),
            (
                "a fatal alert".into(),
                plain_record(21, 0xFEFD, 0x1000, &[2, 40]),
            ),
            (
                "a ChangeCipherSpec".into(),
                plain_record(20, 0xFEFD, 0x1000, &[1]),
            ),
        ];
        for t in [0, 1, 4, 8, 11, 12, 13, 14, 15, 16, 20, 22, 24] {
            cases.push((format!("empty message of type {t}"), whole(t, 0, &[])));
        }
        let mut failures = Vec::new();
        for v in [Version::Dtls12, Version::Dtls13] {
            for (what, d) in &cases {
                survives(v, what, d, &mut failures);
            }
        }
        report(&failures);
    }

    #[test]
    fn a_forged_piece_does_not_keep_a_fragmented_server_hello_out() {
        let mut l = Link::new(Version::Dtls13);
        l.collect();
        let hello = l.to_s.pop_front().unwrap();
        l.s.handle_datagram(0, &hello).unwrap();
        l.collect();
        // The server's first record, its ServerHello, cut in two.
        let first = l.to_c.pop_front().unwrap();
        let end = 13 + usize::from(u16::from_be_bytes([first[11], first[12]]));
        let (message, body) = (&first[13..end], &first[25..end]);
        assert_eq!(message[0], 2);
        let half = body.len() / 2;
        let piece = |record, len, offset, part: &[u8]| {
            plain_record(22, 0xFEFD, record, &dtls_fragment(2, len, 0, offset, part))
        };
        let forged = piece(0x1000, body.len() + 1, 0, &[0; 8]);
        l.c.handle_datagram(0, &forged).unwrap();
        l.c.handle_datagram(0, &piece(0, body.len(), 0, &body[..half]))
            .unwrap();
        let mut second = piece(1, body.len(), half, &body[half..]);
        second.extend_from_slice(&first[end..]);
        l.c.handle_datagram(0, &second).unwrap();
        assert_eq!(l.c.version(), Some(Version::Dtls13));
        assert!(l.finish());
    }

    #[test]
    fn a_dual_stack_client_takes_a_first_flight_in_any_order() {
        // The ServerHello decides the version; what overtakes it is kept for the engine.
        for v in [Version::Dtls12, Version::Dtls13] {
            let mut l = Link::new(v);
            for _ in 0..200 {
                l.collect();
                let flight: Vec<_> = l.to_c.drain(..).collect();
                for d in flight.iter().rev() {
                    l.c.handle_datagram(0, d).unwrap();
                }
                l.collect();
                let back: Vec<_> = l.to_s.drain(..).collect();
                if flight.is_empty() && back.is_empty() {
                    break;
                }
                for d in &back {
                    l.s.handle_datagram(0, d).unwrap();
                }
            }
            assert!(l.c.is_established() && l.s.is_established(), "{v:?}");
            assert_eq!(l.c.version(), Some(v));
        }
    }
}
