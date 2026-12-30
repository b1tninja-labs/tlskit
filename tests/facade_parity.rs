//! Parity of the `tls` front end with the engines under it: what `tls::Server` reports and drives (ALPN, the exporter,
//! the client's certificate, KeyUpdate, post-handshake authentication, resumption and its clock) and what `tls::Client`
//! passes through (0-RTT, external PSKs, `max_fragment_length`). The crate's own roles over the record layer in memory;
//! there is no third-party peer.
#![allow(clippy::pedantic, clippy::type_complexity, clippy::too_many_lines)]

mod cache_support;
mod common;
mod facade_support;
mod tls12_support;

use common::sha256;
use common::tls13_peer::{fake_chain, signing_key};
use facade_support::{FAuth, hello_of, rng};
use tlskit::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientCredential, ServerAuth, SignatureScheme,
    Verdict,
};
use tlskit::resume::{ExternalPsk, KdfHash, MemoryPskStore, MemorySessionStore, Policy12, PskKind};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{
    Client, Config, ConfigBuilder, ConfigError, Event, ExtendedMainSecret, ProtocolVersion, Server,
    ServerTls13,
};
use tlskit::tls12_msg::MaxFragmentLength;
use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
use tlskit::tls12_server_resume::Resumption12;
use tlskit::tls13::{
    EarlyDataStatus, Server as Server13, ServerConfig as ServerConfig13, ServerInputs,
};
use tlskit::tls13_server::PostHandshakeAuthOutcome;
use tlskit::tls13_server_resume::{
    EarlyDataPolicy, ExternalPskConfig, ReplayDefence, Resumption13, TicketKey,
};
use tlskit::{Alert, Error, p256};

const NAME: &str = "example.test";
const T0: u64 = 1_000_000;
const V13: ProtocolVersion = ProtocolVersion::Tls13;
const V12: ProtocolVersion = ProtocolVersion::Tls12;
const BOTH: [ProtocolVersion; 2] = [V13, V12];

type Store = std::sync::Arc<common::Locked<MemorySessionStore>>;

fn client_key() -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[0x77; 32]).unwrap()
}

fn client_chain() -> Vec<Vec<u8>> {
    vec![vec![0x30, 0x03, 0x02, 0x01, 0x07], vec![0x30, 0x00]]
}

fn credential() -> ClientCredential {
    ClientCredential::new(client_chain(), Box::new(EcdsaSigner::p256(client_key())))
}

/// The server's judge of a client certificate.
struct JudgeClient;

impl Authenticator for JudgeClient {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::InternalError)
    }

    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        let point = client_key().public_key().to_sec1_uncompressed();
        match sigverify::verify(
            a.scheme,
            &PublicKeyMaterial::Ec(&point),
            a.signed_content,
            a.signature,
            a.version,
        ) {
            Ok(_) => Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified()),
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

// ---- the two ends ----------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Opts {
    post_handshake_only: bool,
    alpn: bool,
    client_auth: bool,
}

fn server13_config(o: &Opts) -> ServerConfig13 {
    ServerConfig13 {
        certificate_chain: fake_chain(),
        alpn: if o.alpn { vec![b"h2".to_vec()] } else { vec![] },
        client_auth: (o.client_auth || o.post_handshake_only).then(|| ClientAuthConfig {
            post_handshake_only: o.post_handshake_only,
            ..ClientAuthConfig::required()
        }),
        ..ServerConfig13::default()
    }
}

fn server_for(version: ProtocolVersion, o: &Opts) -> Server<EcdsaSigner> {
    let (t13, t12) = if version == V13 {
        (
            Some(ServerTls13::new(
                server13_config(o),
                EcdsaSigner::p256(signing_key()),
            )),
            None,
        )
    } else {
        let mut c = ServerConfig12::new(vec![Credential::ecdhe(
            fake_chain(),
            Box::new(EcdsaSigner::p256(signing_key())),
        )]);
        if o.alpn {
            c.alpn = vec![b"h2".to_vec()];
        }
        c.client_auth = o.client_auth.then(ClientAuthConfig::required);
        c.require_extended_master_secret = false;
        (None, Some(c))
    };
    // Each connection draws its own session ids and randoms.
    static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x7700);
    let seed = SEED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let s = Server::new(t13, t12, rng(seed)).unwrap();
    if o.client_auth {
        s.with_client_authenticator(Box::new(JudgeClient))
    } else {
        s
    }
}

fn builder(version: ProtocolVersion) -> ConfigBuilder {
    let mut b = Config::builder();
    b.floor = version;
    b.ceiling = version;
    b.server_name = Some(NAME.into());
    b.cipher_suites
        .retain(|s| (0x1301..=0x1303).contains(s) == (version == V13));
    b
}

fn resuming(version: ProtocolVersion, store: &Store) -> ConfigBuilder {
    let mut b = builder(version);
    b.resumption = true;
    b.session_store = Some(common::Locked::handle(store));
    b
}

fn store() -> Store {
    common::Locked::new(MemorySessionStore::new(8, Policy12::default()))
}

fn client(b: ConfigBuilder, seed: u64) -> Client<FAuth> {
    Client::new_at(b.build().unwrap(), rng(seed), FAuth::default(), T0).expect("client")
}

fn resumption(
    version: ProtocolVersion,
    cache: &tlskit::tls12_server_resume::SessionCache12,
    now: u64,
) -> (Option<Resumption13>, Option<Resumption12>) {
    static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x900);
    let seed = SEED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if version == V13 {
        let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), rng(seed));
        r.now_ms = now;
        (Some(r), None)
    } else {
        let r = Resumption12 {
            cache: Some(cache.clone()),
            now_ms: now,
            ..Resumption12::default()
        };
        (None, Some(r))
    }
}

/// Moves octets until both ends are quiet; the first error either reported.
fn run(c: &mut Client<FAuth>, s: &mut Server<EcdsaSigner>) -> Result<(), Error> {
    let mut first = None;
    for _ in 0..40 {
        let (oc, os) = (c.take_output(), s.take_output());
        if oc.is_empty() && os.is_empty() {
            return first.map_or(Ok(()), Err);
        }
        if let Err(e) = s.handle_input(&oc) {
            first.get_or_insert(e);
        }
        if let Err(e) = c.handle_input(&os) {
            first.get_or_insert(e);
        }
    }
    panic!("never quiet");
}

fn data(events: impl Iterator<Item = Event>) -> Vec<u8> {
    events
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d),
            _ => None,
        })
        .flatten()
        .collect()
}

fn talk(c: &mut Client<FAuth>, s: &mut Server<EcdsaSigner>) {
    c.send_application_data(b"from the client").unwrap();
    s.send_application_data(b"from the server").unwrap();
    run(c, s).unwrap();
    assert_eq!(
        data(std::iter::from_fn(|| s.poll_event())),
        b"from the client"
    );
    assert_eq!(
        data(std::iter::from_fn(|| c.poll_event())),
        b"from the server"
    );
}

// ---- the server ------------------------------------------------------------------------------------------------------

#[test]
fn the_server_reports_alpn_group_resumption_and_the_extended_main_secret() {
    for v in BOTH {
        let o = Opts {
            alpn: true,
            ..Opts::default()
        };
        let mut s = server_for(v, &o);
        assert_eq!(s.alpn_protocol(), None);
        assert_eq!(s.named_group(), None);
        assert_eq!(s.extended_main_secret(), None);
        let mut b = builder(v);
        b.alpn = vec![b"h2".to_vec()];
        let mut c = client(b, 1);
        run(&mut c, &mut s).unwrap();
        assert_eq!(s.alpn_protocol(), Some(b"h2".to_vec()), "{v:?}");
        assert!(s.named_group().is_some());
        assert_eq!(s.named_group(), c.named_group(), "{v:?}");
        assert!(!s.resumed());
        assert_eq!(s.extended_main_secret(), Some(true));
        assert!(s.peer_certificates().is_empty());
        assert!(!s.client_authenticated());
        assert_eq!(s.client_signature_scheme(), None);
    }
}

#[test]
fn the_server_exporter_and_channel_binding_match_the_clients() {
    for v in BOTH {
        let mut s = server_for(v, &Opts::default());
        assert!(s.export_keying_material(b"EXPORTER-x", None, 16).is_err());
        let mut c = client(builder(v), 2);
        run(&mut c, &mut s).unwrap();
        for context in [None, Some(&b"ctx"[..])] {
            assert_eq!(
                s.export_keying_material(b"EXPORTER-x", context, 40)
                    .unwrap(),
                c.export_keying_material(b"EXPORTER-x", context, 40)
                    .unwrap(),
                "{v:?}"
            );
        }
        assert_eq!(
            s.tls_exporter_channel_binding().unwrap(),
            c.tls_exporter_channel_binding().unwrap()
        );
    }
}

#[test]
fn the_server_exporter_needs_the_extended_main_secret_on_tls12() {
    let mut s = server_for(V12, &Opts::default());
    let mut b = builder(V12);
    b.extended_main_secret = ExtendedMainSecret::Off;
    let mut c = client(b, 3);
    run(&mut c, &mut s).unwrap();
    assert_eq!(s.extended_main_secret(), Some(false));
    assert!(matches!(
        s.export_keying_material(b"EXPORTER-x", None, 16),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(
        s.export_keying_material_without_ems(b"EXPORTER-x", None, 16)
            .unwrap(),
        c.export_keying_material_without_ems(b"EXPORTER-x", None, 16)
            .unwrap()
    );
}

#[test]
fn the_server_updates_its_keys_on_tls13_only() {
    let mut s = server_for(V13, &Opts::default());
    assert!(matches!(s.key_update(true), Err(Error::Invalid(_))));
    let mut c = client(builder(V13), 4);
    run(&mut c, &mut s).unwrap();
    s.key_update(true).unwrap();
    let update = s.take_output();
    assert!(!update.is_empty(), "a KeyUpdate record");
    c.handle_input(&update).unwrap();
    let answer = c.take_output();
    assert!(!answer.is_empty(), "the client was asked to update too");
    s.handle_input(&answer).unwrap();
    talk(&mut c, &mut s);

    let mut s = server_for(V12, &Opts::default());
    let mut c = client(builder(V12), 5);
    run(&mut c, &mut s).unwrap();
    assert!(matches!(s.key_update(false), Err(Error::Unsupported(_))));
    assert!(matches!(
        s.request_client_authentication(b"x"),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn the_server_reports_the_client_certificate_and_after_resumption_its_hash() {
    for v in BOTH {
        let o = Opts {
            client_auth: true,
            ..Opts::default()
        };
        let store = store();
        let cache = cache_support::cache12(8);
        for round in 0..2 {
            let (r13, r12) = resumption(v, &cache, T0);
            let mut s = server_for(v, &o).with_resumption(r13, r12).unwrap();
            let mut c = client(resuming(v, &store), 10 + round);
            c.set_client_credentials(vec![credential()]);
            run(&mut c, &mut s).unwrap();
            talk(&mut c, &mut s);
            assert_eq!(s.resumed(), round == 1, "{v:?}");
            if round == 0 {
                assert_eq!(s.peer_certificates(), client_chain());
                assert!(s.client_authenticated());
                assert_eq!(
                    s.client_signature_scheme(),
                    Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
                );
                assert_eq!(s.resumed_client_certificate_sha256(), None);
            } else {
                assert!(s.peer_certificates().is_empty());
                assert!(!s.client_authenticated());
                assert_eq!(
                    s.resumed_client_certificate_sha256(),
                    Some(sha256(&client_chain()[0]).try_into().unwrap()),
                    "{v:?}"
                );
            }
        }
    }
}

#[test]
fn the_server_resumes_only_when_it_is_given_the_settings() {
    for v in BOTH {
        for on in [false, true] {
            let store = store();
            let cache = cache_support::cache12(8);
            let mut last = false;
            for round in 0..2 {
                let mut s = server_for(v, &Opts::default());
                if on {
                    let (r13, r12) = resumption(v, &cache, T0);
                    s = s.with_resumption(r13, r12).unwrap();
                }
                let mut c = client(resuming(v, &store), 20 + round);
                run(&mut c, &mut s).unwrap();
                assert_eq!(c.resumed(), s.resumed());
                last = s.resumed();
            }
            assert_eq!(last, on, "{v:?}");
        }
    }
}

#[test]
fn server_resumption_is_refused_late_or_for_a_version_it_does_not_serve() {
    let cache = cache_support::cache12(8);
    for v in BOTH {
        let other = if v == V13 { V12 } else { V13 };
        let (r13, r12) = resumption(other, &cache, T0);
        assert!(matches!(
            server_for(v, &Opts::default()).with_resumption(r13, r12),
            Err(Error::Invalid(_))
        ));
        let mut s = server_for(v, &Opts::default());
        let mut c = client(builder(v), 30);
        let hello = c.take_output();
        s.handle_input(&hello[..3]).unwrap();
        let (r13, r12) = resumption(v, &cache, T0);
        assert!(matches!(
            s.with_resumption(r13, r12),
            Err(Error::Invalid(_))
        ));
    }
}

#[test]
fn the_servers_clock_ages_tickets_and_sessions() {
    for v in BOTH {
        // One hour is the default lifetime of both; `set_time` two hours on refuses what was issued at T0.
        for (later, want) in [(T0 + 1_000, true), (T0 + 7_200_000, false)] {
            let store = store();
            let cache = cache_support::cache12(8);
            for (round, now) in [(0, T0), (1, later)] {
                let (r13, r12) = resumption(v, &cache, T0);
                let mut s = server_for(v, &Opts::default())
                    .with_resumption(r13, r12)
                    .unwrap();
                s.set_time(now);
                // The client's clock stays at T0, so it still offers what it holds.
                let mut c = client(resuming(v, &store), 40 + round);
                run(&mut c, &mut s).unwrap();
                assert_eq!(s.resumed(), round == 1 && want, "{v:?} {later}");
            }
        }
    }
}

#[test]
fn the_server_asks_for_a_certificate_after_the_handshake() {
    let o = Opts {
        post_handshake_only: true,
        ..Opts::default()
    };
    let mut s = server_for(V13, &o).with_client_authenticator(Box::new(JudgeClient));
    let mut b = builder(V13);
    b.post_handshake_auth = true;
    let mut c = client(b, 50);
    c.set_client_credentials(vec![credential()]);
    assert!(s.request_client_authentication(b"ctx").is_err());
    run(&mut c, &mut s).unwrap();
    assert!(!s.client_authenticated());
    s.request_client_authentication(b"ctx").unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(
        s.post_handshake_auth_outcome(b"ctx"),
        Some(PostHandshakeAuthOutcome::Authenticated)
    );
    assert!(s.client_authenticated());
    assert_eq!(s.peer_certificates(), client_chain());
}

// ---- the client: external PSKs and early data --------------------------------------------------------------------------

fn psk() -> ExternalPsk {
    ExternalPsk::new(b"device-7", &[0x5c; 32], KdfHash::Sha256).unwrap()
}

fn engine13(resume: Option<Resumption13>) -> Server13<EcdsaSigner> {
    let cfg = server13_config(&Opts::default());
    let inputs = ServerInputs::from_random(&mut *rng(60), &cfg.groups).unwrap();
    let s = Server13::new(cfg, inputs, EcdsaSigner::p256(signing_key())).unwrap();
    match resume {
        Some(r) => s.with_resumption(r).unwrap(),
        None => s,
    }
}

fn run13(c: &mut Client<FAuth>, s: &mut Server13<EcdsaSigner>) {
    for _ in 0..40 {
        let (oc, os) = (c.take_output(), s.take_output());
        if oc.is_empty() && os.is_empty() {
            return;
        }
        s.handle_input(&oc).unwrap();
        c.handle_input(&os).unwrap();
    }
    panic!("never quiet");
}

#[test]
fn the_client_offers_external_psks_in_place_of_certificates() {
    for offer in [false, true] {
        let mut m = MemoryPskStore::new();
        m.insert(psk());
        let mut s = engine13(None).with_external_psks(ExternalPskConfig::new(Box::new(m)));
        let mut b = builder(V13);
        if offer {
            b.external_psks = vec![psk()];
        }
        let mut c = client(b, 61);
        assert_eq!(c.accepted_psk(), None);
        run13(&mut c, &mut s);
        assert!(c.is_established());
        assert_eq!(c.accepted_psk(), offer.then_some(PskKind::External));
        assert!(!c.resumed());
        assert_eq!(c.peer_certificates().is_empty(), offer);
        assert_eq!(c.authenticator().unwrap().calls, usize::from(!offer));
    }
}

fn early_server() -> Server13<EcdsaSigner> {
    let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), rng(70));
    r.now_ms = T0;
    r.ledger = Some(cache_support::ledger13(8));
    let mut s = engine13(Some(r))
        .with_early_data(EarlyDataPolicy {
            max_early_data_size: 1024,
            freshness_window_ms: 10_000,
            replay: ReplayDefence::SingleUseTickets,
        })
        .unwrap();
    s.set_time(T0);
    s
}

#[test]
fn the_client_sends_early_data_only_when_asked_to() {
    for on in [false, true] {
        let store = store();
        let mut s = early_server();
        let mut c = client(resuming(V13, &store), 71);
        run13(&mut c, &mut s);
        let mut b = resuming(V13, &store);
        b.early_data = on;
        let mut s = early_server();
        let mut c = client(b, 72);
        if on {
            assert_eq!(c.early_data_status(), EarlyDataStatus::Offered);
            c.send_early_data(b"zero rtt").unwrap();
        } else {
            assert_eq!(c.early_data_status(), EarlyDataStatus::NotOffered);
            assert!(c.send_early_data(b"zero rtt").is_err());
        }
        run13(&mut c, &mut s);
        assert!(c.is_established() && c.resumed());
        assert_eq!(s.poll_early_data(), on.then(|| b"zero rtt".to_vec()));
        assert_eq!(
            c.early_data_status(),
            if on {
                EarlyDataStatus::Accepted
            } else {
                EarlyDataStatus::NotOffered
            }
        );
    }
}

#[test]
fn early_data_the_facade_server_declines_is_reported_and_not_delivered() {
    let store = store();
    let cache = cache_support::cache12(1);
    let mut first = client(resuming(V13, &store), 73);
    run13(&mut first, &mut early_server());
    let (r13, _) = resumption(V13, &cache, T0);
    let mut s = server_for(V13, &Opts::default())
        .with_resumption(r13, None)
        .unwrap();
    let mut b = resuming(V13, &store);
    b.early_data = true;
    let mut c = client(b, 74);
    c.send_early_data(b"declined").unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    assert!(data(std::iter::from_fn(|| s.poll_event())).is_empty());
}

#[test]
fn external_psks_and_early_data_are_refused_where_they_cannot_work() {
    let store = store();
    let mut b = builder(V13);
    b.external_psks = vec![psk()];
    b.floor = V12;
    b.cipher_suites = Config::builder().cipher_suites;
    assert!(matches!(b.build(), Err(ConfigError::ExternalPsk(_))));
    let mut b = builder(V13);
    b.external_psks = vec![psk()];
    b.external_psks_with_certificate = vec![psk()];
    assert!(matches!(b.build(), Err(ConfigError::ExternalPsk(_))));
    let mut b = resuming(V13, &store);
    b.early_data = true;
    b.floor = V12;
    b.cipher_suites = Config::builder().cipher_suites;
    assert!(matches!(b.build(), Err(ConfigError::EarlyData(_))));
    let mut b = builder(V13);
    b.early_data = true;
    assert!(matches!(b.build(), Err(ConfigError::EarlyData(_))));
}

// ---- the client: max_fragment_length -----------------------------------------------------------------------------------

#[test]
fn the_client_asks_tls12_for_a_max_fragment_length() {
    let mut b = builder(V12);
    b.max_fragment_length = Some(MaxFragmentLength::Octets512);
    let mut c = client(b, 80);
    let mut s = server_for(V12, &Opts::default());
    let hello = c.take_output();
    assert_eq!(hello_of(&hello).ext(1), Some(&[1u8][..]));
    assert_eq!(c.max_fragment_length(), None);
    s.handle_input(&hello).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.max_fragment_length(), Some(MaxFragmentLength::Octets512));
    c.send_application_data(&[7; 2000]).unwrap();
    let out = c.take_output();
    assert!(
        facade_support::plain_records(&out).len() >= 4,
        "cut at 512 octets"
    );
    s.handle_input(&out).unwrap();
    assert_eq!(data(std::iter::from_fn(|| s.poll_event())), [7; 2000]);

    // A TLS 1.3 ceiling, with or without TLS 1.2 below it, is refused.
    for floor in [V12, V13] {
        let mut b = builder(V13);
        if floor == V12 {
            b.floor = V12;
            b.cipher_suites = Config::builder().cipher_suites;
        }
        b.max_fragment_length = Some(MaxFragmentLength::Octets512);
        assert_eq!(b.build().unwrap_err(), ConfigError::MaxFragmentLength);
    }
}
