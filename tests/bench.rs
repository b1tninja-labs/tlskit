//! The benchmark harness (`docs/notes/perf.md`): seal and open throughput per suite and record size, handshakes per
//! second, and a pin on the size of each engine. The two measurements are `#[ignore]`d, print their numbers and
//! assert only that the data arrived, never a speed; `engine_sizes_are_pinned` runs in every `cargo test`.
//!
//! ```text
//! cargo test --release --test bench -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `TLSKIT_BENCH_MB` (default 4) is the payload of one round in megabytes, `TLSKIT_BENCH_ROUNDS` (default 3) the rounds
//! of which the best is reported, `TLSKIT_BENCH_HS` (default 20) the handshakes of one round.
//!
//! Both ends are the crate's own engines over in-memory queues, except the TLS 1.2 CBC suites, which no server of the
//! crate selects: those are measured at the record layer.

#![allow(
    clippy::pedantic,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::field_reassign_with_default
)]

mod common;
mod legacy_support;

use std::time::{Duration, Instant};

use common::gen_key;
use common::tls13_peer::fake_chain;
use legacy_support::{EC_SECRET, chain, ec_point, rsa_key, rsa_private, rsa_public};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::rsa::{RsaPrivateKey, RsaPublicKey};
use tlskit::signer::{EcdsaSigner, RsaPssSigner};
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls13_server::Signer as Signer13;
use tlskit::{Alert, p256, record, tls10, tls10_server, tls12, tls12_msg, tls12_server};
use tlskit::{dtls, dtls_server, dtls13_client, dtls13_server};
use tlskit::{tls13, tls13_server_resume};

const NAME: &str = "example.test";
const T0: u64 = 1_000_000;
const X25519: u16 = 0x001d;
const P256: u16 = 0x0017;
const MLKEM768X25519: u16 = 0x11ec;
/// Plaintext sizes of one write: a small message, a kilobyte, a full TLS record.
const STREAM_SIZES: [usize; 3] = [64, 1024, 16384];
/// The DTLS sizes stop at what one datagram of a 1500 octet path holds.
const DATAGRAM_SIZES: [usize; 3] = [64, 1024, 1200];

const TLS13_SUITES: [(u16, &str); 3] = [
    (0x1301, "AES-128-GCM"),
    (0x1302, "AES-256-GCM"),
    (0x1303, "CHACHA20-POLY1305"),
];
const TLS12_AEAD: [(u16, &str); 8] = [
    (0xc02b, "ECDHE-ECDSA-AES128-GCM"),
    (0xc02c, "ECDHE-ECDSA-AES256-GCM"),
    (0xc02f, "ECDHE-RSA-AES128-GCM"),
    (0xc030, "ECDHE-RSA-AES256-GCM"),
    (0xcca8, "ECDHE-RSA-CHACHA20"),
    (0xcca9, "ECDHE-ECDSA-CHACHA20"),
    (0x009c, "RSA-AES128-GCM"),
    (0x009d, "RSA-AES256-GCM"),
];
const TLS10_SUITES: [(u16, &str); 6] = [
    (0xc009, "ECDHE-ECDSA-AES128-SHA"),
    (0xc00a, "ECDHE-ECDSA-AES256-SHA"),
    (0xc013, "ECDHE-RSA-AES128-SHA"),
    (0xc014, "ECDHE-RSA-AES256-SHA"),
    (0x002f, "RSA-AES128-SHA"),
    (0x0035, "RSA-AES256-SHA"),
];

fn knob(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

// ---- credentials and randomness -----------------------------------------------------------------------------------

/// Verifies the server's signature with the known test key, so that a handshake pays for the verification.
#[derive(Default)]
struct Auth {
    rsa: Option<(Vec<u8>, Vec<u8>)>,
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let point = ec_point();
        let key = if a.scheme.0 == 0x0403 {
            PublicKeyMaterial::Ec(&point)
        } else {
            let (n, e) = match &self.rsa {
                Some((n, e)) => (n, e),
                None => (&rsa_key().n, &rsa_key().e),
            };
            PublicKeyMaterial::Rsa {
                modulus: n,
                exponent: e,
            }
        };
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version) {
            Ok(_) => Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified()),
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }

    fn authenticate_rsa_key_transport(
        &mut self,
        _name: Option<&str>,
        _certs: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        Ok(rsa_public())
    }
}

/// Fixed, repeatable octets: the harness measures, it protects nothing.
struct Counter(u64);

impl Counter {
    fn octets(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            *b = (self.0 >> 56) as u8;
        }
    }
}

impl tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        self.octets(out);
        Ok(())
    }
}

fn random12(seed: u64) -> Box<dyn tls12::Random + Send> {
    Box::new(Counter(seed))
}

struct Counter13(Counter);

impl tlskit::tls::Random for Counter13 {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        self.0.octets(out);
        Ok(())
    }
}

fn random13(seed: u64) -> Box<dyn tlskit::tls::Random + Send> {
    Box::new(Counter13(Counter(seed)))
}

fn ecdsa_signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&EC_SECRET).unwrap())
}

// ---- the engines behind two small traits --------------------------------------------------------------------------

trait Stream {
    fn output(&mut self) -> Vec<u8>;
    fn input(&mut self, wire: &[u8]);
    fn send(&mut self, data: &[u8]);
    /// Empties the event queue and returns the application octets in it.
    fn received(&mut self) -> usize;
    fn established(&self) -> bool;
}

macro_rules! stream {
    ([$($gen:tt)*] $engine:ty, $event:path, $done:ident, $input:expr) => {
        impl<$($gen)*> Stream for $engine {
            fn output(&mut self) -> Vec<u8> {
                self.take_output()
            }
            fn input(&mut self, wire: &[u8]) {
                let input: fn(&mut Self, &[u8]) = $input;
                input(self, wire);
            }
            fn send(&mut self, data: &[u8]) {
                self.send_application_data(data).unwrap();
            }
            fn received(&mut self) -> usize {
                let mut n = 0;
                while let Some(e) = self.poll_event() {
                    if let $event(d) = e {
                        n += d.len();
                    }
                }
                n
            }
            fn established(&self) -> bool {
                self.$done()
            }
        }
    };
}

stream!([A: Authenticator] tls13::Client<A>, tls13::Event::ApplicationData, is_connected,
    |c, w| { c.handle_input_at(w, T0).unwrap(); });
stream!([S: Signer13] tls13::Server<S>, tls13::Event::ApplicationData, is_connected,
    |s, w| { s.handle_input(w).unwrap(); });
stream!([A: Authenticator] tls12::Client<A>, tls12::Event::ApplicationData, is_established,
    |c, w| { c.handle_input(w).unwrap(); });
stream!([] tls12_server::Server, tls12::Event::ApplicationData, is_established,
    |s, w| { s.handle_input(w).unwrap(); });
stream!([A: Authenticator] tls10::Client<A>, tls10::Event::ApplicationData, is_established,
    |c, w| { c.handle_input(w).unwrap(); });
stream!([] tls10_server::Server, tls10::Event::ApplicationData, is_established,
    |s, w| { s.handle_input(w).unwrap(); });

fn connect(c: &mut impl Stream, s: &mut impl Stream) {
    for _ in 0..20 {
        let (from_c, from_s) = (c.output(), s.output());
        if from_c.is_empty() && from_s.is_empty() {
            break;
        }
        if !from_c.is_empty() {
            s.input(&from_c);
        }
        if !from_s.is_empty() {
            c.input(&from_s);
        }
    }
    assert!(c.established() && s.established());
}

trait Datagram {
    fn transmit(&mut self) -> Option<Vec<u8>>;
    fn input(&mut self, datagram: &[u8]);
    fn send(&mut self, data: &[u8]);
    fn received(&mut self) -> usize;
    fn established(&self) -> bool;
}

macro_rules! datagram {
    ([$($gen:tt)*] $engine:ty, $event:path, $send:expr) => {
        impl<$($gen)*> Datagram for $engine {
            fn transmit(&mut self) -> Option<Vec<u8>> {
                self.poll_transmit()
            }
            fn input(&mut self, datagram: &[u8]) {
                self.handle_datagram(0, datagram).unwrap();
            }
            fn send(&mut self, data: &[u8]) {
                let send: fn(&mut Self, &[u8]) = $send;
                send(self, data);
            }
            fn received(&mut self) -> usize {
                let mut n = 0;
                while let Some(e) = self.poll_event() {
                    if let $event(d) = e {
                        n += d.len();
                    }
                }
                n
            }
            fn established(&self) -> bool {
                self.is_established()
            }
        }
    };
}

datagram!([A: Authenticator] dtls::Client<A>, dtls::Event::ApplicationData,
    |c, d| c.send_application_data(d).unwrap());
datagram!([] dtls_server::Server, dtls::Event::ApplicationData,
    |s, d| s.send_application_data(d).unwrap());
datagram!([A: Authenticator] dtls13_client::Client<A>, dtls13_client::Event::ApplicationData,
    |c, d| c.send_application_data(0, d).unwrap());
datagram!([S: Signer13] dtls13_server::Server<S>, dtls13_client::Event::ApplicationData,
    |s, d| s.send_application_data(0, d).unwrap());

fn connect_datagram(c: &mut impl Datagram, s: &mut impl Datagram) {
    for _ in 0..20 {
        let mut quiet = true;
        while let Some(d) = c.transmit() {
            s.input(&d);
            quiet = false;
        }
        while let Some(d) = s.transmit() {
            c.input(&d);
            quiet = false;
        }
        if quiet {
            break;
        }
    }
    assert!(c.established() && s.established());
    let _ = (c.received(), s.received());
}

// ---- construction -------------------------------------------------------------------------------------------------

fn client13_config(suite: u16, group: u16, psk: bool) -> tls13::Config {
    let mut cfg = tls13::Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![tls13::CipherSuite(suite)],
        key_share_groups: vec![tls13::NamedGroup(group)],
        ..tls13::Config::default()
    };
    if psk {
        cfg.extensions
            .push(tls13::ClientExtension::PskKeyExchangeModes(vec![1]));
    }
    cfg
}

fn client13(cfg: tls13::Config, auth: Auth, store: &mut MemorySessionStore) -> tls13::Client<Auth> {
    let inputs = tls13::ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    };
    let resume = tls13::ResumeConfig::from_store(store, NAME, T0);
    tls13::Client::new_with_resumption(cfg, inputs, auth, resume).unwrap()
}

fn server13<S: Signer13>(suite: u16, group: u16, signer: S) -> tls13::Server<S> {
    let cfg = tls13::ServerConfig {
        cipher_suites: vec![tls13::CipherSuite(suite)],
        groups: vec![tls13::NamedGroup(group)],
        certificate_chain: fake_chain(),
        ..tls13::ServerConfig::default()
    };
    let inputs = tls13::ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    tls13::Server::new(cfg, inputs, signer).unwrap()
}

fn config12(suite: u16, group: u16) -> tls12::Config {
    let mut cfg = tls12::Config::default().with_rsa_key_transport();
    cfg.server_name = Some(NAME.into());
    cfg.cipher_suites = vec![tls12_msg::CipherSuite(suite)];
    cfg.groups = vec![tls12_msg::NamedGroup(group)];
    cfg
}

fn server12_config() -> tls12_server::ServerConfig {
    tls12_server::ServerConfig::new(vec![
        tls12_server::Credential::ecdhe(chain(), Box::new(ecdsa_signer())),
        tls12_server::Credential::ecdhe(
            chain(),
            Box::new(RsaPssSigner::new(rsa_private(), random13(9))),
        )
        .with_rsa_decryption_key(rsa_private()),
    ])
    .with_rsa_key_transport()
}

fn pair12(suite: u16, group: u16) -> (tls12::Client<Auth>, tls12_server::Server) {
    let c = tls12::Client::new(config12(suite, group), random12(1), Auth::default()).unwrap();
    let s = tls12_server::Server::new(server12_config(), random12(2)).unwrap();
    (c, s)
}

fn pair10(
    version: tls10::LegacyVersion,
    suite: u16,
) -> (tls10::Client<legacy_support::Auth>, tls10_server::Server) {
    let rsa = !matches!(suite, 0xc009 | 0xc00a);
    let mut cfg = legacy_support::client_config(version, version);
    cfg.cipher_suites = vec![tls12_msg::CipherSuite(suite)];
    let c = tls10::Client::new(
        cfg,
        legacy_support::random(1),
        legacy_support::Auth::default(),
    );
    let s = tls10_server::Server::new(
        legacy_support::server_config(rsa, version, version),
        legacy_support::random(2),
    );
    (c.unwrap(), s.unwrap())
}

fn pair_dtls12(suite: u16, group: u16) -> (dtls::Client<Auth>, dtls_server::Server) {
    let cfg = dtls::Config {
        tls: config12(suite, group),
        pmtu: 1500,
        ..dtls::Config::default()
    };
    let c = dtls::Client::new(cfg, random12(1), Auth::default(), 0).unwrap();
    let mut server = server12_config();
    server.cipher_suites = vec![tls12_msg::CipherSuite(suite)];
    server.groups = vec![tls12_msg::NamedGroup(group)];
    let mut cfg = dtls_server::Config::new(server, b"192.0.2.1:4433".to_vec(), [7; 32]);
    cfg.pmtu = 1500;
    let s = dtls_server::Server::new(cfg, random12(2)).unwrap();
    (c, s)
}

fn pair_dtls13(
    suite: u16,
) -> (
    dtls13_client::Client<Auth>,
    dtls13_server::Server<EcdsaSigner>,
) {
    let mut cfg = dtls13_client::Config::default();
    cfg.server_name = Some(NAME.into());
    cfg.cipher_suites = vec![tls13::CipherSuite(suite)];
    cfg.pmtu = 1500;
    let c = dtls13_client::Client::new(cfg, random13(1), Auth::default(), 0).unwrap();
    let mut cfg = dtls13_server::Config::new(fake_chain(), b"192.0.2.1:4433".to_vec(), [7; 32]);
    cfg.cipher_suites = vec![tls13::CipherSuite(suite)];
    cfg.pmtu = 1500;
    let s = dtls13_server::Server::new(cfg, random13(2), ecdsa_signer()).unwrap();
    (c, s)
}

/// A full TLS 1.3 handshake over the hybrid group, which takes its own secret (32 octets of X25519, 64 of ML-KEM seed).
fn hybrid13() -> Duration {
    let extra = |seed: u8| {
        let mut e = tls13::ExtraSecrets::default();
        e.kem_secrets.push((MLKEM768X25519, vec![seed; 96]));
        e
    };
    let t = Instant::now();
    let mut cfg = client13_config(0x1301, MLKEM768X25519, false);
    cfg.supported_groups = vec![MLKEM768X25519];
    let inputs = tls13::ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: None,
        p256_secret: None,
        p384_secret: None,
    };
    let mut c = tls13::Client::new_with_groups(cfg, inputs, extra(0x41), Auth::default()).unwrap();
    let cfg = tls13::ServerConfig {
        cipher_suites: vec![tls13::CipherSuite(0x1301)],
        groups: vec![tls13::NamedGroup(MLKEM768X25519)],
        certificate_chain: fake_chain(),
        ..tls13::ServerConfig::default()
    };
    let inputs = tls13::ServerInputs {
        random: [0x5a; 32],
        x25519_secret: None,
        p256_secret: None,
        p384_secret: None,
    };
    let mut s = tls13::Server::new_with_groups(cfg, inputs, extra(0x51), ecdsa_signer()).unwrap();
    connect(&mut c, &mut s);
    t.elapsed()
}

// ---- throughput ---------------------------------------------------------------------------------------------------

/// Seals and opens `payload` octets in writes of `size`, `rounds` times over; `step` moves one write and returns the
/// time it took to seal and to open. Prints the best round of each.
fn report(label: &str, size: usize, mut step: impl FnMut(&[u8]) -> (Duration, Duration)) {
    let writes = (knob("TLSKIT_BENCH_MB", 4) * 1_000_000).div_ceil(size);
    let data = vec![0x6bu8; size];
    let (mut seal, mut open) = (Duration::MAX, Duration::MAX);
    for _ in 0..knob("TLSKIT_BENCH_ROUNDS", 3) {
        let (mut s, mut o) = (Duration::ZERO, Duration::ZERO);
        for _ in 0..writes {
            let (a, b) = step(&data);
            s += a;
            o += b;
        }
        seal = seal.min(s);
        open = open.min(o);
    }
    let mbs = |d: Duration| (writes * size) as f64 / 1e6 / d.as_secs_f64();
    println!(
        "{label:<40} {size:>6} B   seal {:8.1} MB/s   open {:8.1} MB/s",
        mbs(seal),
        mbs(open)
    );
}

fn stream_bulk(label: &str, mut pair: impl FnMut() -> (Box<dyn Stream>, Box<dyn Stream>)) {
    for size in STREAM_SIZES {
        let (mut c, mut s) = pair();
        report(label, size, |data| {
            let t = Instant::now();
            c.send(data);
            let wire = c.output();
            let seal = t.elapsed();
            let t = Instant::now();
            s.input(&wire);
            let got = s.received();
            let open = t.elapsed();
            assert_eq!(got, data.len(), "{label}");
            (seal, open)
        });
    }
}

fn datagram_bulk(label: &str, mut pair: impl FnMut() -> (Box<dyn Datagram>, Box<dyn Datagram>)) {
    for size in DATAGRAM_SIZES {
        let (mut c, mut s) = pair();
        report(label, size, |data| {
            let t = Instant::now();
            c.send(data);
            let wire = c.transmit().expect("a datagram");
            let seal = t.elapsed();
            let t = Instant::now();
            s.input(&wire);
            let got = s.received();
            let open = t.elapsed();
            assert_eq!(got, data.len(), "{label}");
            (seal, open)
        });
    }
}

/// The record layer alone, for the CBC-HMAC suites (explicit IVs from a counter, not a random source).
fn cbc_bulk(suite: record::Tls12Suite) {
    let label = format!("TLS1.2 record layer {:#06x} CBC", suite.code());
    let protection = suite.protection();
    let (mac, enc, iv) = protection.key_lengths();
    let keys = record::Tls12WriteKeys::new(protection, &vec![1; mac], &vec![2; enc], &vec![3; iv])
        .unwrap();
    for size in STREAM_SIZES {
        let mut tx = record::Tls12Sender::new();
        let mut counter = Counter(3);
        tx.set_entropy(Box::new(move |out: &mut [u8]| {
            counter.octets(out);
            Ok(())
        }));
        tx.install(&keys).unwrap();
        let mut rx = record::Tls12Receiver::new();
        rx.install(&keys).unwrap();
        report(&label, size, |data| {
            let mut wire = Vec::new();
            let t = Instant::now();
            tx.write(record::ContentType::ApplicationData, data, &mut wire)
                .unwrap();
            let seal = t.elapsed();
            let t = Instant::now();
            let (got, used) = rx.read(&wire).unwrap();
            let open = t.elapsed();
            assert_eq!((got.data.len(), used), (data.len(), wire.len()), "{label}");
            (seal, open)
        });
    }
}

#[test]
#[ignore = "benchmark: run in release with --ignored --nocapture (docs/notes/perf.md)"]
fn bulk_throughput() {
    for (suite, name) in TLS13_SUITES {
        stream_bulk(&format!("TLS1.3 {name}"), || {
            let store = &mut MemorySessionStore::new(8, Policy12::default());
            let mut c = client13(
                client13_config(suite, X25519, false),
                Auth::default(),
                store,
            );
            let mut s = server13(suite, X25519, ecdsa_signer());
            connect(&mut c, &mut s);
            let _ = (c.received(), s.received());
            (Box::new(c), Box::new(s))
        });
    }
    for (suite, name) in TLS12_AEAD {
        stream_bulk(&format!("TLS1.2 {name}"), || {
            let (mut c, mut s) = pair12(suite, X25519);
            connect(&mut c, &mut s);
            let _ = (c.received(), s.received());
            (Box::new(c), Box::new(s))
        });
    }
    for &suite in record::Tls12Suite::ALL {
        if matches!(
            suite.protection(),
            record::Tls12Protection::AesCbcHmac { .. }
        ) {
            cbc_bulk(suite);
        }
    }
    for (version, v) in [
        (tls10::LegacyVersion::Tls10, "TLS1.0"),
        (tls10::LegacyVersion::Tls11, "TLS1.1"),
    ] {
        for (suite, name) in TLS10_SUITES {
            stream_bulk(&format!("{v} {name}"), || {
                let (mut c, mut s) = pair10(version, suite);
                connect(&mut c, &mut s);
                let _ = (c.received(), s.received());
                (Box::new(c), Box::new(s))
            });
        }
    }
    for (suite, name) in &TLS12_AEAD[..6] {
        datagram_bulk(&format!("DTLS1.2 {name}"), || {
            let (mut c, mut s) = pair_dtls12(*suite, X25519);
            connect_datagram(&mut c, &mut s);
            (Box::new(c), Box::new(s))
        });
    }
    for (suite, name) in TLS13_SUITES {
        datagram_bulk(&format!("DTLS1.3 {name}"), || {
            let (mut c, mut s) = pair_dtls13(suite);
            connect_datagram(&mut c, &mut s);
            (Box::new(c), Box::new(s))
        });
    }
}

// ---- handshakes ---------------------------------------------------------------------------------------------------

/// `one` makes and completes a handshake and returns the time of the part that counts.
fn rate(label: &str, mut one: impl FnMut() -> Duration) {
    let n = knob("TLSKIT_BENCH_HS", 20) as u32;
    let _ = one();
    let mut best = Duration::MAX;
    for _ in 0..knob("TLSKIT_BENCH_ROUNDS", 3) {
        let total: Duration = (0..n).map(|_| one()).sum();
        best = best.min(total / n);
    }
    println!(
        "{label:<52} {:7.2} ms   {:8.1} handshakes/s",
        best.as_secs_f64() * 1e3,
        1.0 / best.as_secs_f64()
    );
}

fn full13<S: Signer13>(group: u16, signer: impl Fn() -> S, auth: impl Fn() -> Auth) -> Duration {
    let store = &mut MemorySessionStore::new(8, Policy12::default());
    let t = Instant::now();
    let mut c = client13(client13_config(0x1301, group, false), auth(), store);
    let mut s = server13(0x1301, group, signer());
    connect(&mut c, &mut s);
    t.elapsed()
}

fn resumed13() -> Duration {
    let resumption = || {
        let key = tls13_server_resume::TicketKey::new([0x7e; 32]);
        let mut r = tls13_server_resume::Resumption13::new(key, random12(0x77));
        r.now_ms = T0;
        r.tickets = 1;
        r
    };
    let server = || {
        server13(0x1301, X25519, ecdsa_signer())
            .with_resumption(resumption())
            .unwrap()
    };
    let cfg = || client13_config(0x1301, X25519, true);
    let store = &mut MemorySessionStore::new(8, Policy12::default());
    let mut c = client13(cfg(), Auth::default(), store);
    connect(&mut c, &mut server());
    assert_eq!(c.store_tickets(store, T0), 1);
    let t = Instant::now();
    let mut c = client13(cfg(), Auth::default(), store);
    connect(&mut c, &mut server());
    let spent = t.elapsed();
    assert!(c.is_resumed());
    spent
}

#[test]
#[ignore = "benchmark: run in release with --ignored --nocapture (docs/notes/perf.md)"]
fn handshakes_per_second() {
    for (group, name) in [(X25519, "X25519"), (P256, "P-256")] {
        rate(&format!("TLS1.3 {name} + ECDSA-P256"), || {
            full13(group, ecdsa_signer, Auth::default)
        });
    }
    rate("TLS1.3 X25519MLKEM768 + ECDSA-P256", hybrid13);
    for bits in [1024, 2048] {
        let k = gen_key(0x0be7_0000 + bits as u64, bits, 65537);
        rate(&format!("TLS1.3 X25519 + RSA-PSS ({bits}-bit key)"), || {
            full13(
                X25519,
                || {
                    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap();
                    RsaPssSigner::new(key, random13(9))
                },
                || Auth {
                    rsa: Some((k.n.clone(), k.e.clone())),
                },
            )
        });
    }
    rate("TLS1.3 resumption (psk_dhe_ke, X25519)", resumed13);
    for (suite, group, name) in [
        (0xc02b, X25519, "ECDHE-ECDSA X25519"),
        (0xc02b, P256, "ECDHE-ECDSA P-256"),
        (0xc02f, X25519, "ECDHE-RSA X25519 (1024-bit key)"),
        (0x009c, X25519, "RSA key transport (1024-bit key)"),
    ] {
        rate(&format!("TLS1.2 {name}"), || {
            let t = Instant::now();
            let (mut c, mut s) = pair12(suite, group);
            connect(&mut c, &mut s);
            t.elapsed()
        });
    }
    rate("TLS1.1 ECDHE-RSA, default group (1024-bit key)", || {
        let t = Instant::now();
        let (mut c, mut s) = pair10(tls10::LegacyVersion::Tls11, 0xc013);
        connect(&mut c, &mut s);
        t.elapsed()
    });
    rate("DTLS1.2 ECDHE-ECDSA X25519 (with cookie)", || {
        let t = Instant::now();
        let (mut c, mut s) = pair_dtls12(0xc02b, X25519);
        connect_datagram(&mut c, &mut s);
        t.elapsed()
    });
    rate("DTLS1.3 ECDSA-P256, default groups", || {
        let t = Instant::now();
        let (mut c, mut s) = pair_dtls13(0x1301);
        connect_datagram(&mut c, &mut s);
        t.elapsed()
    });
}

// ---- sizes --------------------------------------------------------------------------------------------------------

struct NoAuth;

impl Authenticator for NoAuth {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::InternalError)
    }
}

struct NoSign;

impl Signer13 for NoSign {
    fn scheme(&self) -> tlskit::auth::SignatureScheme {
        tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Err(tlskit::Error::Invalid("no signer"))
    }
}

/// Ceilings, in octets on a 64-bit target, of what one connection holds inline (heap buffers not counted). The
/// authenticator and signer are empty types, so only the crate's own fields count. A size above its ceiling fails:
/// raise the ceiling only for growth that is meant, and lower it when a type shrinks.
#[test]
#[cfg(target_pointer_width = "64")]
fn engine_sizes_are_pinned() {
    macro_rules! pins {
        ($($t:ty => $max:literal,)*) => {
            vec![$((stringify!($t), size_of::<$t>(), $max),)*]
        };
    }
    let sizes = pins![
        tlskit::tls::Client<NoAuth> => 96,
        tlskit::tls::Server<NoSign> => 152,
        tls13::Client<NoAuth> => 2464,
        tls13::Server<NoSign> => 3008,
        tls12::Client<NoAuth> => 1616,
        tls12_server::Server => 1336,
        tls10::Client<NoAuth> => 1160,
        tls10_server::Server => 1048,
        dtls::Client<NoAuth> => 1824,
        dtls_server::Server => 1696,
        dtls13_client::Client<NoAuth> => 3120,
        dtls13_server::Server<NoSign> => 3248,
        tlskit::dtls_dual::Client<NoAuth> => 48,
        tlskit::dtls_dual::Server<NoSign> => 48,
        record::Tls12Sender => 120,
        record::Tls12Receiver => 160,
    ];
    let mut over = Vec::new();
    for (name, size, max) in sizes {
        println!("size_of {name:<44} {size:>6}  (ceiling {max})");
        if size > max {
            over.push(format!("{name}: {size} > {max}"));
        }
    }
    assert!(over.is_empty(), "grown: {over:#?}");
}
