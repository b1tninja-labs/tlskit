//! `tlskit_schannel::Client` (Windows Schannel) against the crate's own servers over in-memory buffers: no network,
//! and no certificate or key goes into any store. The certificate is `tlskit-pki`'s throwaway self-signed one, which
//! no machine trusts, so a handshake completes only through a caller's verifier; that the platform's own validation
//! accepts a good chain is therefore **not** tested.
#![cfg(windows)]
#![allow(clippy::pedantic)]

use std::sync::{Arc, Mutex};

use tlskit::auth::{Authenticator, ClientAuthConfig, ProtocolVersion, ServerAuth, Verdict};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{Event, Random, RandomError, Server, ServerTls13};
use tlskit::tls12_server::{Credential, ServerConfig as Config12};
use tlskit::tls13_server::{self, ServerConfig as Config13, ServerInputs};
use tlskit::tls13_server_resume::{Resumption13, TicketKey};
use tlskit_pki::key::{self, PrivateKey};
use tlskit_schannel::{Client, Config, Error, Trust, Verifier, Versions};

const KEY: &str = include_str!("../../tlskit-pki/tests/data/p256.pk8.pem");
const CERT: &str = include_str!("../../tlskit-pki/tests/data/p256.crt.pem");
const NAME: &str = "server.example";
const BOTH: [ProtocolVersion; 2] = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];

fn cert() -> Vec<u8> {
    tlskit_pki::pem::parse_one(CERT).unwrap().data.clone()
}

fn signer() -> EcdsaSigner {
    match key::from_pem(KEY).unwrap() {
        PrivateKey::P256(k) => EcdsaSigner::p256(k),
        _ => panic!("not a P-256 key"),
    }
}

struct Xorshift(u64);

impl Random for Xorshift {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
        Ok(())
    }
}

fn rng(seed: u64) -> Box<dyn Random + Send> {
    Box::new(Xorshift(0x9e37_79b9_7f4a_7c15 ^ seed))
}

/// Takes what it is told to take and records what it was shown.
struct Judge {
    answer: bool,
    seen: Mutex<Vec<(String, Vec<u8>, usize)>>,
}

impl Verifier for Judge {
    fn accepts(&self, server_name: &str, leaf: &[u8], others: &[Vec<u8>]) -> bool {
        self.seen
            .lock()
            .unwrap()
            .push((server_name.to_owned(), leaf.to_vec(), others.len()));
        self.answer
    }
}

fn judge(answer: bool) -> Arc<Judge> {
    Arc::new(Judge {
        answer,
        seen: Mutex::new(Vec::new()),
    })
}

fn client(versions: Versions, trust: Trust) -> Client {
    Client::new(&Config::new(NAME, trust).unwrap().with_versions(versions)).unwrap()
}

fn trusting(versions: Versions) -> Client {
    client(versions, Trust::Caller(judge(true)))
}

fn server_with(
    versions: &[ProtocolVersion],
    signer_for: fn() -> EcdsaSigner,
    client_auth: bool,
) -> Server<EcdsaSigner> {
    let request = client_auth.then(ClientAuthConfig::required);
    let tls13 = versions.contains(&ProtocolVersion::Tls13).then(|| {
        let config = Config13 {
            certificate_chain: vec![cert()],
            client_auth: request.clone(),
            ..Config13::default()
        };
        ServerTls13::new(config, signer_for())
    });
    let tls12 = versions.contains(&ProtocolVersion::Tls12).then(|| {
        let mut config = Config12::new(vec![Credential::ecdhe(
            vec![cert()],
            Box::new(signer_for()),
        )]);
        config.client_auth = request.clone();
        config
    });
    let server = Server::new(tls13, tls12, rng(1)).unwrap();
    if client_auth {
        server.with_client_authenticator(Box::new(Refuse))
    } else {
        server
    }
}

struct Refuse;

impl Authenticator for Refuse {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(tlskit::Alert::CertificateUnknown)
    }
}

fn server(versions: &[ProtocolVersion]) -> Server<EcdsaSigner> {
    server_with(versions, signer, false)
}

/// Either server, as the tests drive it.
trait Peer {
    fn give(&mut self, data: &[u8]) -> tlskit::Result<()>;
    fn take(&mut self) -> Vec<u8>;
}

impl Peer for Server<EcdsaSigner> {
    fn give(&mut self, data: &[u8]) -> tlskit::Result<()> {
        self.handle_input(data)
    }
    fn take(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl Peer for tls13_server::Server<EcdsaSigner> {
    fn give(&mut self, data: &[u8]) -> tlskit::Result<()> {
        self.handle_input(data)
    }
    fn take(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

/// Moves octets until both are quiet; the first error of each side.
fn run(c: &mut Client, s: &mut impl Peer) -> (Option<Error>, Option<tlskit::Error>) {
    let (mut ce, mut se) = (None, None);
    for _ in 0..50 {
        let (to_server, to_client) = (c.take_output(), s.take());
        if to_server.is_empty() && to_client.is_empty() {
            return (ce, se);
        }
        if !to_server.is_empty() {
            if let Err(e) = s.give(&to_server) {
                se.get_or_insert(e);
            }
        }
        if !to_client.is_empty() {
            if let Err(e) = c.read_tls(&to_client) {
                ce.get_or_insert(e);
            }
        }
    }
    panic!("never quiet");
}

fn received(s: &mut Server<EcdsaSigner>) -> (Vec<u8>, bool) {
    let (mut data, mut closed) = (Vec::new(), false);
    while let Some(e) = s.poll_event() {
        match e {
            Event::ApplicationData(d) => data.extend(d),
            Event::PeerClosed => closed = true,
            _ => {}
        }
    }
    (data, closed)
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn a_caller_verifier_completes_tls12_and_tls13_and_data_goes_both_ways() {
    for v in BOTH {
        let j = judge(true);
        let mut c = client(Versions::default(), Trust::Caller(j.clone()));
        let mut s = server(&[v]);
        assert_eq!(c.write(b"early"), Err(Error::NotEstablished), "{v:?}");
        assert_eq!(run(&mut c, &mut s), (None, None), "{v:?}");
        assert!(c.is_established() && s.is_established(), "{v:?}");
        let wire = if v == ProtocolVersion::Tls13 {
            0x0304
        } else {
            0x0303
        };
        assert_eq!(c.protocol_version(), Some(wire));
        assert_eq!(*j.seen.lock().unwrap(), [(NAME.to_owned(), cert(), 0)]);

        // More than one record each way.
        let big = pattern(100_000);
        c.write(&big).unwrap();
        assert_eq!(run(&mut c, &mut s), (None, None));
        assert_eq!(received(&mut s).0, big, "{v:?}");
        s.send_application_data(&big).unwrap();
        assert_eq!(run(&mut c, &mut s), (None, None));
        assert_eq!(c.take_plaintext(), big, "{v:?}");
    }
}

#[test]
fn octets_may_arrive_one_at_a_time() {
    for v in BOTH {
        let mut c = trusting(Versions::default());
        let mut s = server(&[v]);
        for _ in 0..10 {
            let to_server = c.take_output();
            if !to_server.is_empty() {
                s.handle_input(&to_server).unwrap();
            }
            for b in s.take_output() {
                c.read_tls(&[b]).unwrap();
            }
        }
        assert!(c.is_established() && s.is_established(), "{v:?}");
        s.send_application_data(b"one by one").unwrap();
        for b in s.take_output() {
            c.read_tls(&[b]).unwrap();
        }
        assert_eq!(c.take_plaintext(), b"one by one", "{v:?}");
    }
}

#[test]
fn a_refusing_verifier_ends_the_connection() {
    for v in BOTH {
        let mut c = client(Versions::default(), Trust::Caller(judge(false)));
        let mut s = server(&[v]);
        let (ce, se) = run(&mut c, &mut s);
        assert_eq!(ce, Some(Error::Refused), "{v:?}");
        assert!(!c.is_established());
        assert_eq!(c.write(b"x"), Err(Error::Closed));
        assert_eq!(c.read_tls(b"x"), Err(Error::Closed));
        if v == ProtocolVersion::Tls13 {
            // This side's Finished is withheld, so the server never completes; there is no alert it could read.
            assert!(!s.is_established());
            assert_eq!(se, None);
        } else {
            // TLS 1.2 gives the certificate only after the Finished has left: the server is told why.
            assert_eq!(
                se,
                Some(tlskit::Error::Alert(tlskit::Alert::CertificateUnknown))
            );
        }
        assert_eq!(received(&mut s).0, b"");
    }
}

#[test]
fn a_verifier_that_panics_leaves_a_failed_connection() {
    struct Panics;
    impl Verifier for Panics {
        fn accepts(&self, _: &str, _: &[u8], _: &[Vec<u8>]) -> bool {
            panic!("verifier");
        }
    }
    for v in BOTH {
        let mut c = client(Versions::default(), Trust::Caller(Arc::new(Panics)));
        let mut s = server(&[v]);
        let unwound =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mut c, &mut s)));
        assert!(unwound.is_err(), "{v:?}");
        assert!(!c.is_established(), "{v:?}");
        assert_eq!(c.write(b"x"), Err(Error::Closed), "{v:?}");
        assert_eq!(c.read_tls(b"x"), Err(Error::Closed), "{v:?}");
    }
}

#[test]
fn a_certificate_message_of_several_records_is_taken_in_pieces() {
    for v in BOTH {
        let chain = vec![cert(); 60];
        assert!(chain.iter().map(Vec::len).sum::<usize>() > 20_000);
        let mut s = if v == ProtocolVersion::Tls13 {
            let config = Config13 {
                certificate_chain: chain,
                ..Config13::default()
            };
            Server::new(Some(ServerTls13::new(config, signer())), None, rng(5)).unwrap()
        } else {
            let config = Config12::new(vec![Credential::ecdhe(chain, Box::new(signer()))]);
            Server::new(None, Some(config), rng(5)).unwrap()
        };
        let mut c = trusting(Versions::default());
        let (mut ce, mut se) = (None, None);
        for _ in 0..10 {
            let to_server = c.take_output();
            if !to_server.is_empty() {
                se = se.or(s.handle_input(&to_server).err());
            }
            for piece in s.take_output().chunks(1000) {
                ce = ce.or(c.read_tls(piece).err());
            }
        }
        assert_eq!((ce, se), (None, None), "{v:?}");
        assert!(c.is_established(), "{v:?}");
    }
}

#[test]
fn platform_trust_refuses_a_certificate_the_machine_does_not_know() {
    for v in BOTH {
        let mut c = client(Versions::default(), Trust::Platform);
        let mut s = server(&[v]);
        let (ce, _) = run(&mut c, &mut s);
        assert!(
            matches!(
                ce,
                Some(Error::Platform {
                    what: "InitializeSecurityContext",
                    ..
                })
            ),
            "{v:?}: {ce:?}"
        );
        assert!(!c.is_established() && !s.is_established(), "{v:?}");
    }
}

#[test]
fn a_server_without_the_certificates_key_is_refused_before_the_verifier_counts() {
    fn stranger() -> EcdsaSigner {
        EcdsaSigner::p256(tlskit::p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap())
    }
    for v in BOTH {
        let mut c = trusting(Versions::default());
        let mut s = server_with(&[v], stranger, false);
        let (ce, _) = run(&mut c, &mut s);
        assert!(matches!(ce, Some(Error::Platform { .. })), "{v:?}: {ce:?}");
        assert!(!c.is_established(), "{v:?}");
    }
}

#[test]
fn only_the_versions_asked_for_are_negotiated() {
    for (versions, v) in [
        (Versions::Tls12, ProtocolVersion::Tls12),
        (Versions::Tls13, ProtocolVersion::Tls13),
    ] {
        let mut c = trusting(versions);
        let mut s = server(&BOTH);
        assert_eq!(run(&mut c, &mut s), (None, None), "{versions:?}");
        assert_eq!(s.version(), Some(v));
        let other = BOTH.into_iter().find(|&o| o != v).unwrap();
        let mut c = trusting(versions);
        let mut s = server(&[other]);
        let (ce, se) = run(&mut c, &mut s);
        assert!(ce.is_some() || se.is_some(), "{versions:?}");
        assert!(!c.is_established() && !s.is_established(), "{versions:?}");
    }
}

#[test]
fn a_request_for_a_client_certificate_is_not_answered_with_one() {
    for v in BOTH {
        let mut c = trusting(Versions::default());
        let mut s = server_with(&[v], signer, true);
        let (ce, se) = run(&mut c, &mut s);
        assert!(!s.is_established(), "{v:?}: {ce:?} {se:?}");
        // Schannel answers with no certificate and reports the server's refusal.
        assert!(matches!(ce, Some(Error::Platform { .. })), "{v:?}: {ce:?}");
        assert!(!c.is_established(), "{v:?}: {se:?}");
    }
}

#[test]
fn close_notify_goes_both_ways_and_its_absence_is_truncation() {
    for v in BOTH {
        let mut c = trusting(Versions::default());
        let mut s = server(&[v]);
        assert_eq!(run(&mut c, &mut s), (None, None));
        c.close().unwrap();
        assert_eq!(c.write(b"late"), Err(Error::Closed));
        let out = c.take_output();
        assert!(!out.is_empty(), "{v:?}: no close_notify");
        s.handle_input(&out).unwrap();
        assert!(received(&mut s).1, "{v:?}: the server saw no close_notify");

        let mut c = trusting(Versions::default());
        let mut s = server(&[v]);
        assert_eq!(run(&mut c, &mut s), (None, None));
        s.send_application_data(b"last").unwrap();
        s.close().unwrap();
        c.read_tls(&s.take_output()).unwrap();
        assert!(c.peer_has_closed(), "{v:?}");
        assert_eq!(c.take_plaintext(), b"last");
        assert_eq!(c.read_eof(), Ok(()));

        let mut c = trusting(Versions::default());
        let mut s = server(&[v]);
        assert_eq!(run(&mut c, &mut s), (None, None));
        assert_eq!(c.read_eof(), Err(Error::Truncated), "{v:?}");
        assert_eq!(c.write(b"x"), Err(Error::Closed));
    }
}

#[test]
fn a_changed_record_ends_the_connection_and_gives_no_plaintext() {
    for v in BOTH {
        let mut c = trusting(Versions::default());
        let mut s = server(&[v]);
        assert_eq!(run(&mut c, &mut s), (None, None));
        s.send_application_data(b"first").unwrap();
        let mut wire = s.take_output();
        s.send_application_data(b"second").unwrap();
        let mut second = s.take_output();
        *second.last_mut().unwrap() ^= 1;
        wire.extend(second);
        let got = c.read_tls(&wire);
        assert!(
            matches!(
                got,
                Err(Error::Platform {
                    what: "DecryptMessage",
                    ..
                })
            ),
            "{v:?}: {got:?}"
        );
        assert_eq!(c.take_plaintext(), b"", "{v:?}");
        assert!(!c.is_established());
        assert_eq!(c.write(b"x"), Err(Error::Closed));
    }
}

#[test]
fn tickets_and_a_key_update_after_the_handshake_are_taken() {
    let config = Config13 {
        certificate_chain: vec![cert()],
        ..Config13::default()
    };
    let inputs = ServerInputs::from_random(&mut *rng(3), &config.groups).unwrap();
    let mut resumption = Resumption13::new(TicketKey::new([7; 32]), rng(4));
    resumption.tickets = 2;
    let mut s = tls13_server::Server::new(config, inputs, signer())
        .unwrap()
        .with_resumption(resumption)
        .unwrap();
    let mut c = trusting(Versions::Tls13);
    assert_eq!(run(&mut c, &mut s), (None, None));
    assert!(c.is_established() && s.is_connected());

    for round in 0..3 {
        // Asks the client to update too.
        s.key_update(true).unwrap();
        s.send_application_data(b"after the update").unwrap();
        assert_eq!(run(&mut c, &mut s), (None, None), "{round}");
        assert_eq!(c.take_plaintext(), b"after the update", "{round}");
        c.write(b"and back").unwrap();
        assert_eq!(run(&mut c, &mut s), (None, None), "{round}");
        let mut got = Vec::new();
        while let Some(e) = s.poll_event() {
            if let tlskit::tls13::Event::ApplicationData(d) = e {
                got.extend(d);
            }
        }
        assert_eq!(got, b"and back", "{round}");
    }
}

#[test]
fn a_server_name_that_is_not_one_is_refused() {
    for bad in ["", "a b", "a\0b", "a/b", &"a".repeat(256)] {
        assert_eq!(
            Config::new(bad, Trust::Platform).unwrap_err(),
            Error::InvalidServerName,
            "{bad:?}"
        );
    }
    Config::new("::1", Trust::Platform).unwrap();
}

#[test]
fn debug_shows_no_data() {
    let mut c = trusting(Versions::default());
    let mut s = server(&[ProtocolVersion::Tls13]);
    assert_eq!(run(&mut c, &mut s), (None, None));
    s.send_application_data(&[0xAB; 32]).unwrap();
    c.read_tls(&s.take_output()).unwrap();
    assert_eq!(
        format!("{c:?}"),
        "schannel::Client(established, data redacted)"
    );
}
