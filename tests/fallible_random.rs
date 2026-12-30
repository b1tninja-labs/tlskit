//! A random source that fails ends every engine that draws from it (`ROADMAP.md` D30): the call returns an error, the
//! peer gets a fatal `internal_error` where one can be sent, nothing computed from the failed draw is queued and no
//! connection results. Each engine is run with a source that fails at its first draw, then its second, and so on until
//! a run needs no more draws.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
use tlskit::rsa::{RsaPrivateKey, RsaPublicKey};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{self, ProtocolVersion, Random, RandomError};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls13_server;
use tlskit::tls13_server_resume::{Resumption13, TicketKey};
use tlskit::{Alert, Error, Result, dtls, dtls_server, dtls13_client, dtls13_psk, dtls13_server};
use tlskit::{p256, tls10, tls10_server, tls12, tls12_server};

const FAILED: Error = Error::Invalid("random source failed");

// ------------------------------------------------------------------------------------------------ the source

/// Fails at draw `at` (counted from 0) and at no other: an engine that carries on would find the source healthy again,
/// so only its own failed state can stop it.
#[derive(Clone)]
struct Source {
    at: usize,
    draws: Arc<AtomicUsize>,
    hit: Arc<AtomicBool>,
}

impl Source {
    fn new(at: usize) -> Self {
        Self {
            at,
            draws: Arc::default(),
            hit: Arc::default(),
        }
    }

    fn healthy() -> Self {
        Self::new(usize::MAX)
    }

    fn boxed(&self) -> Box<dyn Random + Send> {
        Box::new(self.clone())
    }

    fn hit(&self) -> bool {
        self.hit.load(Ordering::Relaxed)
    }
}

impl Random for Source {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
        let n = self.draws.fetch_add(1, Ordering::Relaxed);
        if n == self.at {
            self.hit.store(true, Ordering::Relaxed);
            return Err(RandomError);
        }
        // Distinct per draw, never zero, a valid scalar for every curve used here.
        out.fill(u8::try_from(n % 100).unwrap() + 1);
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------------ the engines

trait Engine {
    fn input(&mut self, data: &[u8]) -> Result<()>;
    /// The queued output: one entry per datagram, or the whole stream output as one.
    fn output(&mut self) -> Vec<Vec<u8>>;
    fn done(&self) -> bool;
    fn send(&mut self) -> Result<()>;
}

macro_rules! stream_engine {
    ($t:ty, $done:ident $(, $g:ident: $b:path)?) => {
        impl$(<$g: $b>)? Engine for $t {
            fn input(&mut self, data: &[u8]) -> Result<()> {
                self.handle_input(data)
            }
            fn output(&mut self) -> Vec<Vec<u8>> {
                let out = self.take_output();
                if out.is_empty() { Vec::new() } else { vec![out] }
            }
            fn done(&self) -> bool {
                self.$done()
            }
            fn send(&mut self) -> Result<()> {
                self.send_application_data(b"x")
            }
        }
    };
}

stream_engine!(tls12::Client<A>, is_established, A: Authenticator);
stream_engine!(tls12_server::Server, is_established);
stream_engine!(tls10::Client<A>, is_established, A: Authenticator);
stream_engine!(tls10_server::Server, is_established);
stream_engine!(tls::Client<A>, is_established, A: Authenticator);
stream_engine!(tls::Server<EcdsaSigner>, is_established);
stream_engine!(tls13_server::Server<EcdsaSigner>, is_connected);

macro_rules! datagram_engine {
    ($t:ty, $done:ident, ($($arg:expr),+) $(, $g:ident: $b:path)?) => {
        impl$(<$g: $b>)? Engine for $t {
            fn input(&mut self, data: &[u8]) -> Result<()> {
                self.handle_datagram(0, data)
            }
            fn output(&mut self) -> Vec<Vec<u8>> {
                std::iter::from_fn(|| self.poll_transmit()).collect()
            }
            fn done(&self) -> bool {
                self.$done()
            }
            fn send(&mut self) -> Result<()> {
                self.send_application_data($($arg),+)
            }
        }
    };
}

datagram_engine!(dtls::Client<A>, is_established, (b"x"), A: Authenticator);
datagram_engine!(dtls_server::Server, is_established, (b"x"));
datagram_engine!(dtls13_client::Client<A>, is_established, (0, b"x"), A: Authenticator);
datagram_engine!(
    dtls13_server::Server<EcdsaSigner>,
    is_established,
    (0, b"x")
);

/// Runs the two until both are silent. The first error ends it: which side (`true`: the client), and what it was.
fn pump(c: &mut impl Engine, s: &mut impl Engine) -> Option<(bool, Error)> {
    for _ in 0..20 {
        let mut moved = false;
        for m in c.output() {
            moved = true;
            if let Err(e) = s.input(&m) {
                return Some((false, e));
            }
        }
        for m in s.output() {
            moved = true;
            if let Err(e) = c.input(&m) {
                return Some((true, e));
            }
        }
        if !moved {
            break;
        }
    }
    None
}

/// What holds of the engine that hit the failure, and of its peer.
fn check_failed(at: usize, failed: &mut impl Engine, peer: &mut impl Engine, e: &Error) {
    // The TLS 1.3 record engine reports every failure as its alert.
    assert!(
        *e == FAILED || *e == Error::Alert(Alert::InternalError),
        "draw {at}: {e:?}"
    );
    let last = failed.output();
    assert!(!failed.done(), "draw {at}: established");
    assert!(failed.send().is_err(), "draw {at}: still usable");
    for m in &last {
        let _ = peer.input(m);
    }
    assert!(!peer.done(), "draw {at}: the peer got a connection");
    assert!(failed.output().is_empty(), "draw {at}: more output");
}

/// Fails the source of one side at every draw it makes in turn; returns how many draws there were. `build` makes the
/// pair, or returns the constructor's error.
fn sweep<C: Engine, S: Engine>(
    fail_client: bool,
    build: impl Fn(&Source, &Source) -> Result<(C, S)>,
) -> usize {
    for at in 0..64 {
        let source = Source::new(at);
        let healthy = Source::healthy();
        let (cr, sr) = if fail_client {
            (&source, &healthy)
        } else {
            (&healthy, &source)
        };
        let (mut c, mut s) = match build(cr, sr) {
            Ok(pair) => pair,
            Err(e) => {
                assert!(source.hit() && e == FAILED, "draw {at}: {e:?}");
                continue;
            }
        };
        let r = pump(&mut c, &mut s);
        if !source.hit() {
            assert!(r.is_none() && c.done() && s.done(), "{r:?}");
            return at;
        }
        let (client_failed, e) = r.unwrap_or_else(|| panic!("draw {at}: nothing failed"));
        assert_eq!(client_failed, fail_client, "draw {at}: {e:?}");
        if client_failed {
            check_failed(at, &mut c, &mut s, &e);
        } else {
            check_failed(at, &mut s, &mut c, &e);
        }
    }
    panic!("the source never stopped being asked");
}

// ------------------------------------------------------------------------------------------------ the fixtures

fn chain() -> Vec<Vec<u8>> {
    vec![b"\x30\x05leaf!".to_vec()]
}

fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap())
}

fn rsa() -> &'static common::TestKey {
    static KEY: std::sync::OnceLock<common::TestKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| common::gen_key(0x5eed_0030, 2048, 65537))
}

/// About the engines, not about trust.
struct Accept;

impl Authenticator for Accept {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }

    fn authenticate_rsa_key_transport(
        &mut self,
        _: Option<&str>,
        _: &[&[u8]],
    ) -> core::result::Result<RsaPublicKey, Alert> {
        RsaPublicKey::from_be_bytes(&rsa().n, &rsa().e).map_err(|_| Alert::InternalError)
    }
}

fn config12() -> tls12::Config {
    tls12::Config {
        server_name: Some("example.test".into()),
        ..tls12::Config::default()
    }
}

fn server_config12(group: u16) -> tls12_server::ServerConfig {
    let mut c = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(
        chain(),
        Box::new(signer()),
    )]);
    c.groups = vec![NamedGroup(group)];
    c
}

fn pair12(
    c: tls12::Config,
    s: tls12_server::ServerConfig,
    cr: &Source,
    sr: &Source,
) -> Result<(tls12::Client<Accept>, tls12_server::Server)> {
    Ok((
        tls12::Client::new(c, cr.boxed(), Accept)?,
        tls12_server::Server::new(s, sr.boxed())?,
    ))
}

// ------------------------------------------------------------------------------------------------ TLS 1.2

/// Server: `ServerHello.random` and the ephemeral key, per group. Client: `ClientHello.random` and its share.
#[test]
fn tls12_engines_fail_closed_at_every_draw() {
    for group in [0x001d, 0x001e, 0x0017, 0x0018, 0x0019] {
        let build = |cr: &Source, sr: &Source| {
            let mut c = config12();
            c.groups = vec![NamedGroup(group)];
            pair12(c, server_config12(group), cr, sr)
        };
        assert_eq!(sweep(true, build), 2, "client, group {group}");
        assert_eq!(sweep(false, build), 2, "server, group {group}");
    }
}

/// A server flight made with a failed draw is never sent: the output is one plaintext fatal `internal_error`.
#[test]
fn a_tls12_server_answers_a_failed_draw_with_internal_error_alone() {
    for at in 0..2 {
        let source = Source::new(at);
        let (mut c, mut s) = pair12(
            config12(),
            server_config12(0x001d),
            &Source::healthy(),
            &source,
        )
        .unwrap();
        for m in c.output() {
            assert_eq!(s.input(&m), Err(FAILED));
        }
        assert_eq!(s.take_output(), [21, 3, 3, 0, 2, 2, 80]);
    }
}

#[test]
fn tls12_rsa_key_transport_fails_closed_at_every_draw() {
    let build = |cr: &Source, sr: &Source| {
        let c = config12().with_rsa_key_transport();
        let key = RsaPrivateKey::from_be_bytes(&rsa().n, &rsa().e, &rsa().d).unwrap();
        let mut s = server_config12(0x001d).with_rsa_key_transport();
        s.credentials = vec![
            tls12_server::Credential::ecdhe(chain(), Box::new(signer()))
                .with_rsa_decryption_key(key),
        ];
        s.cipher_suites = vec![CipherSuite::RSA_AES_128_GCM_SHA256];
        pair12(c, s, cr, sr)
    };
    // Client: random, 46 premaster octets, the padding. Server: random, the fallback premaster.
    assert_eq!(sweep(true, build), 3);
    assert_eq!(sweep(false, build), 2);
}

/// Session ids, tickets and renewed tickets: the server's ticket nonce above all.
#[test]
fn tls12_resumption_fails_closed_at_every_draw() {
    use tlskit::tls12_server_resume::{CacheState12, Resumption12, SessionCache12};
    for ticket in [true, false] {
        let cache = SessionCache12::new(Locked(std::sync::Mutex::new(CacheState12::new(8))));
        let server = |sr: &Source| {
            let s = tls12_server::Server::new(server_config12(0x001d), sr.boxed()).unwrap();
            s.with_resumption(Resumption12 {
                cache: (!ticket).then(|| cache.clone()),
                ticket_keys: ticket.then(|| TicketKey::new([7; 32]).into()),
                renew_tickets: true,
                now_ms: 1,
                ..Resumption12::default()
            })
        };
        let build = |cr: &Source, sr: &Source| {
            Ok((
                tls12::Client::new_resuming(config12(), cr.boxed(), Accept, resume12(None))?,
                server(sr),
            ))
        };
        sweep(true, build);
        // Random, then the ticket nonce or the session id; then the ephemeral key.
        assert_eq!(sweep(false, build), 3, "full, ticket {ticket}");

        let mut store = MemorySessionStore::new(8, Policy12::default());
        let (mut c, mut s) = build(&Source::healthy(), &Source::healthy()).unwrap();
        assert!(pump(&mut c, &mut s).is_none() && c.done());
        c.update_store(&mut store, 1);
        let session = store.get12("example.test", 2).expect("a stored session");
        let resumed = |cr: &Source, sr: &Source| {
            Ok((
                tls12::Client::new_resuming(
                    config12(),
                    cr.boxed(),
                    Accept,
                    resume12(Some(session.clone())),
                )?,
                server(sr),
            ))
        };
        // Client: random and, with a ticket, the session id that shows the resumption.
        assert_eq!(sweep(true, resumed), if ticket { 2 } else { 1 });
        // Server: random and, with a ticket, the nonce of the renewed one.
        assert_eq!(sweep(false, resumed), if ticket { 2 } else { 1 });
    }
}

struct Locked(std::sync::Mutex<tlskit::tls12_server_resume::CacheState12>);

impl tlskit::tls12_server_resume::SharedCache12 for Locked {
    fn with(&self, f: &mut dyn FnMut(&mut tlskit::tls12_server_resume::CacheState12)) {
        f(&mut self.0.lock().unwrap());
    }
}

fn resume12(session: Option<tlskit::resume::Session12>) -> tls12::Resume12 {
    let mut r = tls12::Resume12::new(tlskit::resume::Policy12::default(), 1);
    if let Some(s) = session {
        r = r.with_session(s);
    }
    r
}

// ------------------------------------------------------------------------------------------------ TLS 1.0 and 1.1

/// Both roles draw the CBC explicit IVs (TLS 1.1) from the same source, in the handshake and after it.
#[test]
fn legacy_engines_fail_closed_at_every_draw() {
    use tlskit::tls10::LegacyVersion;
    let build = |cr: &Source, sr: &Source| {
        let c = tls10::Config {
            min_version: LegacyVersion::Tls11,
            max_version: LegacyVersion::Tls11,
            server_name: Some("example.test".into()),
            ..tls10::Config::deprecated_opt_in()
        };
        let s = tls10_server::ServerConfig {
            min_version: LegacyVersion::Tls11,
            max_version: LegacyVersion::Tls11,
            ..tls10_server::ServerConfig::new(tls10_server::Credential {
                chain: chain(),
                key: tls10_server::ServerKey::EcdsaP256(
                    p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap(),
                ),
            })
        };
        Ok((
            tls10::Client::new(c, cr.boxed(), Accept)?,
            tls10_server::Server::new(s, sr.boxed())?,
        ))
    };
    // Client: random, share, the Finished IV.
    assert_eq!(sweep(true, build), 3);
    // Server: random, session id, share, ECDSA nonce, the Finished IV.
    assert_eq!(sweep(false, build), 5);
}

// ------------------------------------------------------------------------------------------------ DTLS 1.2

#[test]
fn dtls12_engines_fail_closed_at_every_draw() {
    let build = |cr: &Source, sr: &Source| {
        let c = dtls::Config {
            tls: config12(),
            ..dtls::Config::default()
        };
        let s = dtls_server::Config::new(server_config12(0x001d), b"peer".to_vec(), [1; 32]);
        Ok((
            dtls::Client::new(c, cr.boxed(), Accept, 0)?,
            dtls_server::Server::new(s, sr.boxed())?,
        ))
    };
    assert_eq!(sweep(true, build), 2);
    assert_eq!(sweep(false, build), 2);
}

// ------------------------------------------------------------------------------------------------ DTLS 1.3

/// The handshake inputs and, on the server, the ticket the issuer seals.
#[test]
fn dtls13_engines_fail_closed_at_every_draw() {
    let build = |cr: &Source, sr: &Source| {
        let c = dtls13_client::Config {
            server_name: Some("example.test".into()),
            ..Default::default()
        };
        let s = dtls13_server::Config::new(chain(), b"peer".to_vec(), [1; 32]);
        let offer = dtls13_psk::PskOffer {
            request_tickets: true,
            ..dtls13_psk::PskOffer::default()
        };
        let psk = dtls13_psk::ServerPsk {
            resumption: Some(Resumption13::new(TicketKey::new([9; 32]), sr.boxed())),
            ..dtls13_psk::ServerPsk::default()
        };
        Ok((
            dtls13_client::Client::new_with_psks(c, cr.boxed(), Accept, 0, offer)?,
            dtls13_server::Server::new(s, sr.boxed(), signer())?.with_psks(psk),
        ))
    };
    assert!(sweep(true, build) >= 2);
    // The last two draws of the server are the ticket's `age_add` and nonce, after its `Finished` has verified the
    // client's: a failure there has to end the association too.
    assert!(sweep(false, build) >= 4);
}

// ------------------------------------------------------------------------------------------------ TLS 1.3 tickets

struct Sessions(std::sync::Mutex<MemorySessionStore>);

impl tls::SharedSessionStore for Sessions {
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
        f(&mut *self.0.lock().unwrap());
        true
    }
}

fn tls13_client(version: ProtocolVersion, rng: &Source) -> Result<tls::Client<Accept>> {
    let mut b = tls::Config::builder();
    b.server_name = Some("example.test".into());
    b.floor = version;
    b.ceiling = version;
    b.signature_schemes = vec![SignatureScheme::ECDSA_SECP256R1_SHA256];
    b.cipher_suites
        .retain(|s| (0x1301..=0x1305).contains(s) == (version == ProtocolVersion::Tls13));
    b.session_store = Some(tls::SessionStoreHandle::new(Sessions(
        std::sync::Mutex::new(MemorySessionStore::new(
            8,
            tlskit::resume::Policy12::default(),
        )),
    )));
    tls::Client::new_at(b.build().unwrap(), rng.boxed(), Accept, 1)
}

/// The facade server and client, both versions. In TLS 1.3 the only draws after construction are those of the ticket
/// issuer: `ticket_age_add` and the AEAD nonce, which must never be zero twice under one key (RFC 8439 section 2.6).
#[test]
fn the_facade_fails_closed_at_every_draw() {
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let build = |cr: &Source, sr: &Source| {
            let server = tls::Server::new(
                Some(tls::ServerTls13::new(
                    tls13_server::ServerConfig {
                        certificate_chain: chain(),
                        ..tls13_server::ServerConfig::default()
                    },
                    signer(),
                )),
                Some(server_config12(0x001d)),
                sr.boxed(),
            )?;
            Ok((tls13_client(version, cr)?, server))
        };
        sweep(true, build);
        sweep(false, build);
    }
}

#[test]
fn a_tls13_ticket_is_not_sealed_without_its_draws() {
    let build = |cr: &Source, sr: &Source| {
        let config = tls13_server::ServerConfig {
            certificate_chain: chain(),
            ..tls13_server::ServerConfig::default()
        };
        let inputs =
            tls13_server::ServerInputs::from_random(&mut Source::healthy(), &config.groups)?;
        let server = tls13_server::Server::new(config, inputs, signer())?
            .with_resumption(Resumption13::new(TicketKey::new([9; 32]), sr.boxed()))?;
        Ok((tls13_client(ProtocolVersion::Tls13, cr)?, server))
    };
    assert_eq!(sweep(false, build), 2);
}
