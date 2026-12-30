//! DTLS-SRTP: `use_srtp` in the DTLS 1.2 and DTLS 1.3 engines (RFC 5764, with the AEAD profiles of RFC 7714) and the
//! exported keying material. Negotiation between the crate's own roles, and scripted servers for the answers a real
//! one never gives. Sources are in `docs/notes/srtp.md`.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod dtls13_support;
mod dtls_support;
mod tls12_support;

use common::Rng;
use dtls_support::{DtlsServer, Pair, client_with, dtls_config};
use dtls13_support::{
    ADDRESS, Auth, SECRET, ScriptedServer, ServerOpts, big_chain, client_cfg, new_client,
    new_server, random, server_cfg, signer,
};
use tls12_support::P256;
use tlskit::dtls;
use tlskit::dtls_dual;
use tlskit::dtls_server::{Config as Server12Config, Server as Server12};
use tlskit::dtls13_client::Config as Client13Config;
use tlskit::error::{Alert, Error};
use tlskit::srtp::{EXPORTER_LABEL, Offer, Policy, ProtectionProfile as P};
use tlskit::tls12_msg::CipherSuite;
use tlskit::tls12_server::{Credential, ServerConfig};

const ALL: [P; 4] = [
    P::Aes128CmHmacSha1_80,
    P::Aes128CmHmacSha1_32,
    P::AeadAes128Gcm,
    P::AeadAes256Gcm,
];

struct Random12(Rng);

impl tlskit::tls12::Random for Random12 {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
        Ok(())
    }
}

fn random12(seed: u64) -> Box<dyn tlskit::tls12::Random + Send> {
    Box::new(Random12(Rng(seed)))
}

fn offer(profiles: &[P], mki: &[u8]) -> Option<Offer> {
    Some(
        Offer::default()
            .with_profiles(profiles.to_vec())
            .with_mki(mki.to_vec()),
    )
}

fn policy(profiles: &[P], use_mki: bool) -> Option<Policy> {
    Some(
        Policy::default()
            .with_profiles(profiles.to_vec())
            .with_use_mki(use_mki),
    )
}

fn config12(use_srtp: Option<Offer>) -> dtls::Config {
    let mut c = dtls::Config::default();
    c.tls.server_name = Some("example.test".to_owned());
    c.tls.signature_schemes = vec![tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256];
    c.use_srtp = use_srtp;
    c
}

fn server12(use_srtp: Option<Policy>) -> Server12 {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]);
    tls.cipher_suites = vec![CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256];
    let mut c = Server12Config::new(tls, ADDRESS.to_vec(), SECRET);
    c.use_srtp = use_srtp;
    c.require_cookie = false;
    Server12::new(c, random12(2)).unwrap()
}

fn client13(use_srtp: Option<Offer>) -> Client13Config {
    let mut c = client_cfg(1200);
    c.use_srtp = use_srtp;
    c
}

fn server13(use_srtp: Option<Policy>) -> tlskit::dtls13_server::Config {
    let mut c = server_cfg(1200);
    c.use_srtp = use_srtp;
    c
}

/// Moves datagrams both ways until both are quiet or one side fails; `patch` may rewrite a datagram (`true`: from
/// the client).
macro_rules! pump {
    ($c:expr, $s:expr, $patch:expr) => {{
        let mut result: Result<(), (bool, Error)> = Ok(());
        'out: for _ in 0..32 {
            let mut moved = false;
            while let Some(mut d) = $c.poll_transmit() {
                moved = true;
                $patch(true, &mut d);
                if let Err(e) = $s.handle_datagram(0, &d) {
                    result = Err((false, e));
                    break 'out;
                }
            }
            while let Some(mut d) = $s.poll_transmit() {
                moved = true;
                $patch(false, &mut d);
                if let Err(e) = $c.handle_datagram(0, &d) {
                    result = Err((true, e));
                    break 'out;
                }
            }
            if !moved {
                break;
            }
        }
        result
    }};
}

fn clean(_: bool, _: &mut [u8]) {}

/// Both ends established and agreeing on `profile`, with the same keys, laid out as RFC 5764 section 4.2 says.
macro_rules! check_agreed {
    ($c:expr, $s:expr, $profile:expr, $mki:expr, $context:expr) => {{
        assert!($c.is_established() && $s.is_established());
        let got = $c.use_srtp().expect("client");
        assert_eq!((got.profile, got.mki.as_slice()), ($profile, $mki));
        assert_eq!($s.use_srtp(), Some(got));
        let c = $c.srtp_keying_material().unwrap();
        let s = $s.srtp_keying_material().unwrap();
        let (k, t) = ($profile.master_key_len(), $profile.master_salt_len());
        let block = $c
            .export_keying_material(EXPORTER_LABEL, $context, 2 * (k + t))
            .unwrap();
        for m in [&c, &s] {
            assert_eq!(m.client_master_key(), &block[..k]);
            assert_eq!(m.server_master_key(), &block[k..2 * k]);
            assert_eq!(m.client_master_salt(), &block[2 * k..2 * k + t]);
            assert_eq!(m.server_master_salt(), &block[2 * k + t..]);
        }
        assert_eq!(
            format!("{c:?}"),
            format!("KeyingMaterial({:?}, redacted)", $profile)
        );
    }};
}

#[test]
fn code_points_and_lengths() {
    let table = [
        (P::Aes128CmHmacSha1_80, 1, 16, 14),
        (P::Aes128CmHmacSha1_32, 2, 16, 14),
        (P::AeadAes128Gcm, 7, 16, 12),
        (P::AeadAes256Gcm, 8, 32, 12),
    ];
    for (p, code, key, salt) in table {
        assert_eq!(
            (p.code(), p.master_key_len(), p.master_salt_len()),
            (code, key, salt)
        );
        assert_eq!(P::from_code(code), Some(p));
    }
    // The NULL profiles {0,5} and {0,6} are not taken.
    assert_eq!(P::from_code(5), None);
    assert_eq!(P::from_code(6), None);
}

#[test]
fn dtls12_negotiates_every_profile_and_exports_keys() {
    for p in ALL {
        let mut c = client_with_auth12(config12(offer(&[p], &[])));
        let mut s = server12(policy(&ALL, false));
        pump!(c, s, clean).unwrap();
        check_agreed!(c, s, p, &[][..], None);
    }
}

fn client_with_auth12(cfg: dtls::Config) -> dtls::Client<Auth> {
    dtls::Client::new(cfg, random12(1), Auth::default(), 0).unwrap()
}

#[test]
fn dtls13_negotiates_every_profile_and_exports_keys() {
    for p in ALL {
        let mut c = new_client(client13(offer(&[p], &[])), 1);
        let mut s = new_server(server13(policy(&ALL, false)), 2);
        pump!(c, s, clean).unwrap();
        check_agreed!(c, s, p, &[][..], &[]);
    }
}

#[test]
fn the_server_preference_decides() {
    let client = offer(&[P::Aes128CmHmacSha1_80, P::AeadAes128Gcm], &[]);
    let server = policy(&[P::AeadAes128Gcm, P::Aes128CmHmacSha1_80], false);
    let mut c = client_with_auth12(config12(client.clone()));
    let mut s = server12(server.clone());
    pump!(c, s, clean).unwrap();
    assert_eq!(s.use_srtp().unwrap().profile, P::AeadAes128Gcm);
    let mut c = new_client(client13(client), 1);
    let mut s = new_server(server13(server), 2);
    pump!(c, s, clean).unwrap();
    assert_eq!(s.use_srtp().unwrap().profile, P::AeadAes128Gcm);
}

#[test]
fn the_mki_is_echoed_only_when_the_server_will_use_it() {
    for (use_mki, want) in [(true, &b"mki-1"[..]), (false, &[][..])] {
        let o = offer(&[P::AeadAes256Gcm], b"mki-1");
        let sp = policy(&ALL, use_mki);
        let mut c = client_with_auth12(config12(o.clone()));
        let mut s = server12(sp.clone());
        pump!(c, s, clean).unwrap();
        check_agreed!(c, s, P::AeadAes256Gcm, want, None);
        let mut c = new_client(client13(o), 1);
        let mut s = new_server(server13(sp), 2);
        pump!(c, s, clean).unwrap();
        check_agreed!(c, s, P::AeadAes256Gcm, want, &[]);
    }
}

#[test]
fn without_agreement_there_is_no_srtp() {
    // No profile in common; no offer; no policy.
    let cases = [
        (
            offer(&[P::Aes128CmHmacSha1_80], &[]),
            policy(&[P::AeadAes128Gcm], false),
        ),
        (None, policy(&ALL, false)),
        (offer(&ALL, &[]), None),
    ];
    for (o, sp) in cases {
        let mut c = client_with_auth12(config12(o.clone()));
        let mut s = server12(sp.clone());
        pump!(c, s, clean).unwrap();
        assert!(c.is_established() && s.is_established());
        assert!(c.use_srtp().is_none() && s.use_srtp().is_none());
        assert!(c.srtp_keying_material().is_err() && s.srtp_keying_material().is_err());

        let mut c = new_client(client13(o), 1);
        let mut s = new_server(server13(sp), 2);
        pump!(c, s, clean).unwrap();
        assert!(c.is_established() && s.is_established());
        assert!(c.use_srtp().is_none() && s.use_srtp().is_none());
        assert!(c.srtp_keying_material().is_err() && s.srtp_keying_material().is_err());
    }
}

#[test]
fn an_offer_or_policy_that_cannot_be_sent_is_refused() {
    for bad in [offer(&[], &[]), offer(&ALL, &[0; 256])] {
        assert!(matches!(
            dtls::Client::new(config12(bad.clone()), random12(1), Auth::default(), 0),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            tlskit::dtls13_client::Client::new(client13(bad), random(1), Auth::default(), 0),
            Err(Error::Invalid(_))
        ));
    }
    let mut c = Server12Config::new(
        ServerConfig::new(vec![Credential::ecdhe(big_chain(), Box::new(signer()))]),
        ADDRESS.to_vec(),
        SECRET,
    );
    c.use_srtp = policy(&[], false);
    assert!(matches!(
        Server12::new(c, random12(2)),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        tlskit::dtls13_server::Server::new(server13(policy(&[], false)), random(2), signer()),
        Err(Error::Invalid(_))
    ));
}

/// The `extension_data` of `use_srtp` with the profiles `codes` and `mki`, behind `list_len` as the list length.
fn use_srtp_data(list_len: u16, codes: &[u16], mki: &[u8]) -> Vec<u8> {
    let mut v = list_len.to_be_bytes().to_vec();
    for c in codes {
        v.extend_from_slice(&c.to_be_bytes());
    }
    v.push(mki.len() as u8);
    v.extend_from_slice(mki);
    v
}

/// The answers a client that offered SHA1_80 and the MKI `ab` must refuse, with the alert.
fn bad_answers() -> Vec<(&'static str, Vec<u8>, Alert)> {
    vec![
        (
            "profile not offered",
            use_srtp_data(2, &[7], &[]),
            Alert::IllegalParameter,
        ),
        (
            "two profiles",
            use_srtp_data(4, &[1, 1], &[]),
            Alert::IllegalParameter,
        ),
        (
            "another MKI",
            use_srtp_data(2, &[1], b"zz"),
            Alert::IllegalParameter,
        ),
        ("empty list", use_srtp_data(0, &[], &[]), Alert::DecodeError),
        ("odd list", vec![0, 3, 0, 1, 0, 0], Alert::DecodeError),
        ("trailing octet", vec![0, 2, 0, 1, 0, 0], Alert::DecodeError),
    ]
}

/// Runs a DTLS 1.2 client against the scripted server answering `data`; the alerts the server got.
fn scripted12(o: Option<Offer>, data: Vec<u8>) -> (Pair, Vec<(u8, u8)>) {
    let mut cfg = dtls_config(0xc02b, P256, 1200);
    cfg.use_srtp = o;
    let mut server = DtlsServer::new(0xc02b, P256);
    server.extra_sh_exts = vec![(14, data)];
    let mut p = Pair::from_parts(client_with(cfg, 7), server);
    p.settle();
    let alerts = p.server.alerts_received.clone();
    (p, alerts)
}

#[test]
fn dtls12_client_refuses_an_answer_it_did_not_offer() {
    let o = offer(&[P::Aes128CmHmacSha1_80], b"ab");
    let (p, _) = scripted12(o.clone(), use_srtp_data(2, &[1], b"ab"));
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert_eq!(p.client.use_srtp().unwrap().mki, b"ab");

    for (what, data, alert) in bad_answers() {
        let (p, alerts) = scripted12(o.clone(), data);
        assert!(
            p.client_error.is_some() && !p.client.is_established(),
            "{what}"
        );
        assert_eq!(alerts, vec![(2, alert.to_u8())], "{what}");
        assert!(p.client.use_srtp().is_none(), "{what}");
    }
    // Not offered at all.
    let (p, alerts) = scripted12(None, use_srtp_data(2, &[1], &[]));
    assert!(!p.client.is_established());
    assert_eq!(alerts, vec![(2, Alert::UnsupportedExtension.to_u8())]);
}

/// Runs a DTLS 1.3 client against the scripted server whose EncryptedExtensions carry `use_srtp` with `data`.
fn scripted13(o: Option<Offer>, data: Vec<u8>) -> (Option<Error>, Option<Alert>) {
    let mut c = new_client(client13(o), 1);
    let mut ext = vec![0, 14];
    ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
    ext.extend_from_slice(&data);
    let mut sv = ScriptedServer::new(ServerOpts {
        ee_extensions: ext,
        ..ServerOpts::default()
    });
    let hello = c.poll_transmit().unwrap();
    for d in sv.on_client_hello(&hello) {
        if let Err(e) = c.handle_datagram(0, &d) {
            let alert = match e {
                Error::Alert(a) => Some(a),
                _ => None,
            };
            return (Some(e), alert);
        }
    }
    assert!(c.is_established());
    (None, None)
}

#[test]
fn dtls13_client_refuses_an_answer_it_did_not_offer() {
    let o = offer(&[P::Aes128CmHmacSha1_80], b"ab");
    assert!(
        scripted13(o.clone(), use_srtp_data(2, &[1], b"ab"))
            .0
            .is_none()
    );
    for (what, data, alert) in bad_answers() {
        assert_eq!(scripted13(o.clone(), data).1, Some(alert), "{what}");
    }
    assert_eq!(
        scripted13(None, use_srtp_data(2, &[1], &[])).1,
        Some(Alert::UnsupportedExtension)
    );
}

/// Makes the list length of the client's `use_srtp` odd, in the plaintext ClientHello.
fn break_offer(from_client: bool, d: &mut [u8]) {
    let good = [0, 14, 0, 5, 0, 2, 0, 1, 0];
    if from_client {
        if let Some(i) = d.windows(good.len()).position(|w| w == good) {
            d[i + 5] = 3;
        }
    }
}

#[test]
fn a_server_refuses_a_malformed_offer() {
    let o = offer(&[P::Aes128CmHmacSha1_80], &[]);
    let mut c = client_with_auth12(config12(o.clone()));
    let mut s = server12(policy(&ALL, false));
    let (at_client, _) = pump!(c, s, break_offer).unwrap_err();
    assert!(!at_client && !s.is_established());

    let mut c = new_client(client13(o), 1);
    // Without a cookie exchange: an unproven ClientHello that fails is dropped in silence.
    let mut config = server13(policy(&ALL, false));
    config.require_cookie = false;
    let mut s = new_server(config, 2);
    let (at_client, e) = pump!(c, s, break_offer).unwrap_err();
    assert!(!at_client);
    assert_eq!(e, Error::Alert(Alert::DecodeError));
}

fn dual(v13: Option<Offer>, v12: Option<Offer>) -> dtls_dual::Client<Auth> {
    let mut a = client13(v13);
    a.server_name = Some("example.test".to_owned());
    let config = dtls_dual::Config::new(a, config12(v12));
    dtls_dual::Client::new(config, random(1), random12(1), Auth::default(), 0).unwrap()
}

#[test]
fn the_dual_stack_offers_and_answers_in_either_version() {
    let o = offer(&[P::AeadAes128Gcm], &[]);
    // The setting may sit in either half of the configuration.
    for (v13, v12) in [(o.clone(), None), (None, o.clone())] {
        let mut c = dual(v13.clone(), v12.clone());
        let mut s: dtls_dual::Server<tlskit::signer::EcdsaSigner> =
            dtls_dual::Server::new(None, Some(server12(policy(&ALL, false)))).unwrap();
        pump!(c, s, clean).unwrap();
        assert_eq!(c.version(), Some(dtls_dual::Version::Dtls12));
        check_agreed!(c, s, P::AeadAes128Gcm, &[][..], None);

        let mut c = dual(v13, v12);
        let s13 = new_server(server13(policy(&ALL, false)), 2);
        let mut s = dtls_dual::Server::new(Some(s13), None).unwrap();
        pump!(c, s, clean).unwrap();
        assert_eq!(c.version(), Some(dtls_dual::Version::Dtls13));
        check_agreed!(c, s, P::AeadAes128Gcm, &[][..], None);
    }
}
