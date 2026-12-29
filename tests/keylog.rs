//! The opt-in key log hook (`tlskit::keylog`, D40): which engine gives which RFC 9850 label, and that both ends of a
//! connection give the same values. The early data labels are in `psk_early.rs` and `dtls13_rest.rs`; that nothing is
//! given without a sink and that no `Debug` shows a secret is in `noleak.rs`.
#![allow(clippy::pedantic, clippy::too_many_lines)]

mod cache_support;
mod common;
mod dtls13_support;
mod facade_support;
mod keylog_support;
mod tls12_support;

use common::sha256;
use common::tls13_peer::{Alg, HmacFor, fake_chain, signing_key};
use dtls13_support::{Net, Sim, client_cfg, new_client, new_server, server_cfg};
use facade_support::{FAuth, rng};
use keylog_support::{Line, Recorder, labels, secret};
use tls12_support::{TestSigner as Signer12, chain, random};
use tlskit::auth::SignatureScheme;
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls::{Client, Config, ProtocolVersion, Server, ServerTls13};
use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
use tlskit::tls12_server_resume::{Resumption12, SessionCache12};
use tlskit::tls13::{ServerConfig as ServerConfig13, Signer as Signer13};
use tlskit::{Result, ecdsa};

const NAME: &str = "example.test";
const HANDSHAKE_13: [&str; 5] = [
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
];

struct Sig13;

impl Signer13 for Sig13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let sig =
            ecdsa::p256::sign_deterministic(&signing_key(), &sha256(content), &HmacFor(Alg::S256))?;
        Ok(ecdsa::p256::encode_der(&sig)?)
    }
}

fn run(c: &mut Client<FAuth>, s: &mut Server<Sig13>) {
    for _ in 0..40 {
        let (oc, os) = (c.take_output(), s.take_output());
        if oc.is_empty() && os.is_empty() {
            return;
        }
        if !oc.is_empty() {
            s.handle_input(&oc).unwrap();
        }
        if !os.is_empty() {
            c.handle_input(&os).unwrap();
        }
    }
    panic!("never quiet");
}

#[test]
fn the_facades_log_tls13_secrets_as_both_ends_derive_them() {
    let (c_log, s_log) = (Recorder::default(), Recorder::default());
    let mut b = Config::builder();
    b.server_name = Some(NAME.into());
    b.key_log = Some(c_log.hook());
    let mut c = Client::new(b.build().unwrap(), rng(1), FAuth::default()).unwrap();
    let cfg = ServerConfig13 {
        certificate_chain: fake_chain(),
        ..ServerConfig13::default()
    };
    let t13 = ServerTls13::new(cfg, Sig13).with_key_log(s_log.hook());
    let mut s = Server::new(Some(t13), None, rng(2)).unwrap();
    run(&mut c, &mut s);
    assert!(c.is_established());
    let lines = c_log.take();
    assert_eq!(labels(&lines), HANDSHAKE_13);
    let mut peer = s_log.take();
    peer.sort();
    let mut mine = lines.clone();
    mine.sort();
    assert_eq!(mine, peer);
    let k = c.tls13_secrets().unwrap();
    for (label, want) in [
        (HANDSHAKE_13[0], k.client_handshake_traffic_secret()),
        (HANDSHAKE_13[1], k.server_handshake_traffic_secret()),
        (HANDSHAKE_13[2], k.client_application_traffic_secret()),
        (HANDSHAKE_13[3], k.server_application_traffic_secret()),
        (HANDSHAKE_13[4], k.exporter_secret()),
    ] {
        assert_eq!(Some(secret(&lines, label)), want, "{label}");
    }
    // RFC 9850 has no label for a later generation: a KeyUpdate logs nothing.
    c.key_update(true).unwrap();
    run(&mut c, &mut s);
    c.send_application_data(b"after").unwrap();
    run(&mut c, &mut s);
    assert!(c_log.take().is_empty() && s_log.take().is_empty());
}

/// One TLS 1.2 connection through the facades; the lines of each side and the client's main secret.
fn tls12(
    store: &std::sync::Arc<common::Locked<MemorySessionStore>>,
    cache: &SessionCache12,
    seed: u64,
) -> (Vec<Line>, Vec<Line>, Vec<u8>, bool) {
    let (c_log, s_log) = (Recorder::default(), Recorder::default());
    let mut b = Config::builder();
    b.server_name = Some(NAME.into());
    b.ceiling = ProtocolVersion::Tls12;
    b.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
    b.resumption = true;
    b.session_store = Some(common::Locked::handle(store));
    b.key_log = Some(c_log.hook());
    let mut c = Client::new_at(b.build().unwrap(), rng(seed), FAuth::default(), 1000).unwrap();
    let mut cfg = ServerConfig12::new(vec![Credential::ecdhe(
        chain(),
        Box::new(Signer12::ecdsa_p256()),
    )]);
    cfg.key_log = Some(s_log.hook());
    let mut t12 = tlskit::tls12_server::Server::new(cfg, random(seed + 1))
        .unwrap()
        .with_resumption(Resumption12 {
            cache: Some(cache.clone()),
            now_ms: 1000,
            ..Resumption12::default()
        });
    for _ in 0..40 {
        let (oc, os) = (c.take_output(), t12.take_output());
        if oc.is_empty() && os.is_empty() {
            break;
        }
        t12.handle_input(&oc).unwrap();
        c.handle_input(&os).unwrap();
    }
    assert!(c.is_established() && t12.is_established());
    let main = c.tls12_main_secret().unwrap().to_vec();
    (c_log.take(), s_log.take(), main, c.resumed())
}

#[test]
fn tls12_logs_client_random_on_full_and_resumed_handshakes() {
    let store = common::Locked::new(MemorySessionStore::new(8, Policy12::default()));
    let cache = cache_support::cache12(8);
    let mut randoms = Vec::new();
    for (seed, resumed) in [(10, false), (20, true)] {
        let (c, s, main, was_resumed) = tls12(&store, &cache, seed);
        assert_eq!(was_resumed, resumed);
        assert_eq!(labels(&c), ["CLIENT_RANDOM"]);
        assert_eq!(c, s, "resumed: {resumed}");
        assert_eq!(c[0].2, main);
        assert_eq!(main.len(), 48);
        randoms.push(c[0].1);
    }
    assert_ne!(
        randoms[0], randoms[1],
        "each connection's own ClientHello.random"
    );
}

#[test]
fn dtls13_engines_log_the_same_secrets_on_both_ends() {
    let (c_log, s_log) = (Recorder::default(), Recorder::default());
    let mut cc = client_cfg(1200);
    cc.key_log = Some(c_log.hook());
    let mut sc = server_cfg(1200);
    sc.key_log = Some(s_log.hook());
    let mut sim = Sim::new(new_client(cc, 1), new_server(sc, 2), Net::default(), 3);
    sim.run(60_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    let (mut c, mut s) = (c_log.take(), s_log.take());
    assert_eq!(labels(&c), HANDSHAKE_13);
    c.sort();
    s.sort();
    assert_eq!(c, s);
}

#[test]
fn dtls12_engines_log_the_same_main_secret_on_both_ends() {
    use tlskit::dtls;
    use tlskit::dtls_server;
    let (c_log, s_log) = (Recorder::default(), Recorder::default());
    let mut cc = dtls::Config::default();
    cc.tls.server_name = Some(NAME.into());
    cc.tls.key_log = Some(c_log.hook());
    let mut tls = ServerConfig12::new(vec![Credential::ecdhe(
        chain(),
        Box::new(Signer12::ecdsa_p256()),
    )]);
    tls.key_log = Some(s_log.hook());
    let sc = dtls_server::Config::new(tls, b"192.0.2.1:1".to_vec(), [7; 32]);
    let mut c = dtls::Client::new(cc, random(1), FAuth::default(), 0).unwrap();
    let mut s = dtls_server::Server::new(sc, random(2)).unwrap();
    for _ in 0..40 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(0, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    assert!(c.is_established() && s.is_established());
    let (lines, peer) = (c_log.take(), s_log.take());
    assert_eq!(labels(&lines), ["CLIENT_RANDOM"]);
    assert_eq!(lines, peer);
    assert_eq!(lines[0].2.len(), 48);
}
