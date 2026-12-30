//! `ROADMAP.md` D34: a verdict that accepts a peer carries a proof that its signature was verified, bound to the
//! handshake and to a key of the peer's leaf. Every engine that asks an Authenticator about a signature is driven
//! three times: with the live proof (the handshake completes), with a proof of another handshake and with a proof made
//! under a key the leaf does not hold (both `internal_error`).
#![allow(clippy::pedantic, clippy::type_complexity)]

use tlskit::auth::{
    Authenticator, CertificateType, ClientAuth, ClientAuthConfig, ClientCredential,
    ProtocolVersion, RawPublicKeyAuth, ServerAuth, SignatureScheme, Verdict,
};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{Random, RandomError};
use tlskit::{Alert, Error, p256};

/// One key signs for both ends; what differs between the cases is the leaf and the proof.
fn key() -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap()
}

fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(key())
}

/// A stand-in for a certificate that holds the signer's public key.
fn keyed_leaf() -> Vec<u8> {
    let mut leaf = vec![0x30, 0x43, 0x03, 0x42, 0x00];
    leaf.extend_from_slice(&key().public_key().to_sec1_uncompressed());
    leaf
}

/// A leaf that does not hold it.
fn other_leaf() -> Vec<u8> {
    vec![0x30, 0x03, 0x02, 0x01, 0x07]
}

struct Counter(u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
}

fn rng(seed: u8) -> Box<dyn Random + Send> {
    Box::new(Counter(seed))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proven {
    /// The signature of this handshake.
    Live,
    /// A genuine proof, by the same key, of something else.
    Stale,
}

/// The three cases: what the leaf is, what is proven, and whether the engine must take it.
fn cases() -> [(Vec<u8>, Proven, bool); 3] {
    [
        (keyed_leaf(), Proven::Live, true),
        (keyed_leaf(), Proven::Stale, false),
        (other_leaf(), Proven::Live, false),
    ]
}

struct Judge {
    proven: Proven,
    defer: bool,
    held: Option<Verdict>,
}

impl Judge {
    fn new(proven: Proven) -> Self {
        Self {
            proven,
            defer: false,
            held: None,
        }
    }

    fn judge(
        &mut self,
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
        version: ProtocolVersion,
    ) -> Verdict {
        let point = key().public_key().to_sec1_uncompressed();
        let public = PublicKeyMaterial::Ec(&point);
        let proof = match self.proven {
            Proven::Live => sigverify::verify(scheme, &public, content, signature, version),
            Proven::Stale => {
                let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
                let other = b"the content of another handshake";
                let signature = signer().sign_with(scheme, other).unwrap();
                sigverify::verify(scheme, &public, other, &signature, ProtocolVersion::Tls13)
            }
        };
        let verdict = Verdict::Accept(proof.expect("the signature verifies"));
        if self.defer {
            self.held = Some(verdict);
            return Verdict::Defer;
        }
        verdict
    }
}

impl Authenticator for Judge {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.judge(a.scheme, a.signed_content, a.signature, a.version)
    }
    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        self.judge(a.scheme, a.signed_content, a.signature, a.version)
    }
    fn authenticate_server_raw_public_key(&mut self, a: &RawPublicKeyAuth<'_>) -> Verdict {
        self.judge(a.scheme, a.signed_content, a.signature, a.version)
    }
    fn authenticate_client_raw_public_key(&mut self, a: &RawPublicKeyAuth<'_>) -> Verdict {
        self.judge(a.scheme, a.signed_content, a.signature, a.version)
    }
}

/// The clients and the TLS 1.3 servers report the alert. The TLS 1.2, DTLS 1.2 and legacy servers report that their
/// Authenticator refused: the `Judge` here only ever accepts or defers, so that is the engine refusing its proof.
fn refused(e: &Error) -> bool {
    matches!(
        e,
        Error::Alert(Alert::InternalError)
            | Error::Invalid(
                "the Authenticator rejected the client" | "client authentication rejected"
            )
    )
}

fn check(result: Result<(), Error>, taken: bool, what: &str) {
    if taken {
        assert_eq!(result, Ok(()), "{what}");
    } else {
        assert!(result.as_ref().is_err_and(refused), "{what}: {result:?}");
    }
}

/// Whose certificate (and the proof about it) is the case under test; the other end is judged honestly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Judged {
    Server,
    Client,
}

/// The leaf and the proof of the end that is under test; the other end is honest.
fn split(judged: Judged, leaf: &[u8], proven: Proven) -> ((Vec<u8>, Proven), (Vec<u8>, Proven)) {
    let case = (leaf.to_vec(), proven);
    let honest = (keyed_leaf(), Proven::Live);
    match judged {
        Judged::Server => (case, honest),
        Judged::Client => (honest, case),
    }
}

/// Moves octets between stream ends until both are quiet or one fails.
macro_rules! pump {
    ($c:ident, $s:ident) => {{
        let mut result = Ok(());
        for _ in 0..30 {
            let (co, so) = ($c.take_output(), $s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            result = $s.handle_input(&co).and_then(|()| $c.handle_input(&so));
            if result.is_err() {
                break;
            }
        }
        result
    }};
}

#[test]
fn the_facades_take_only_a_live_proof_on_tls13_and_tls12() {
    use tlskit::tls::{Client, Config, Server, ServerTls13};
    use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
    use tlskit::tls13_server::ServerConfig as ServerConfig13;
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        for judged in [Judged::Server, Judged::Client] {
            for (leaf, proven, taken) in cases() {
                let ((server_leaf, server_proof), (client_leaf, client_proof)) =
                    split(judged, &leaf, proven);
                let (t13, t12) = if version == ProtocolVersion::Tls13 {
                    let c = ServerConfig13 {
                        certificate_chain: vec![server_leaf],
                        client_auth: Some(ClientAuthConfig::required()),
                        ..ServerConfig13::default()
                    };
                    (Some(ServerTls13::new(c, signer())), None)
                } else {
                    let mut c = ServerConfig12::new(vec![Credential::ecdhe(
                        vec![server_leaf],
                        Box::new(signer()),
                    )]);
                    c.client_auth = Some(ClientAuthConfig::required());
                    (None, Some(c))
                };
                let mut s = Server::new(t13, t12, rng(9))
                    .unwrap()
                    .with_client_authenticator(Box::new(Judge::new(client_proof)));
                let mut b = Config::builder();
                b.floor = version;
                b.ceiling = version;
                b.server_name = Some("example.test".into());
                b.cipher_suites.retain(|s| {
                    (0x1301..=0x1303).contains(s) == (version == ProtocolVersion::Tls13)
                });
                let mut c =
                    Client::new(b.build().unwrap(), rng(1), Judge::new(server_proof)).unwrap();
                c.set_client_credentials(vec![ClientCredential::new(
                    vec![client_leaf],
                    Box::new(signer()),
                )]);
                check(
                    pump!(c, s),
                    taken,
                    &format!("{version:?} {judged:?} {proven:?}"),
                );
            }
        }
    }
}

#[test]
fn the_legacy_engines_take_only_a_live_proof() {
    use tlskit::tls10::{Client, Config, LegacyVersion};
    use tlskit::tls10_server::{Credential, Server, ServerConfig, ServerKey};
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        for judged in [Judged::Server, Judged::Client] {
            for (leaf, proven, taken) in cases() {
                let ((server_leaf, server_proof), (client_leaf, client_proof)) =
                    split(judged, &leaf, proven);
                let mut sc = ServerConfig::new(Credential {
                    chain: vec![server_leaf],
                    key: ServerKey::EcdsaP256(key()),
                });
                sc.min_version = version;
                sc.max_version = version;
                sc.client_auth = Some(ClientAuthConfig {
                    signature_algorithms: vec![sigverify::ECDSA_SHA1],
                    ..ClientAuthConfig::required()
                });
                let mut s = Server::new(sc, rng(9))
                    .unwrap()
                    .with_client_authenticator(Box::new(Judge::new(client_proof)));
                let mut cc = Config::deprecated_opt_in();
                cc.min_version = version;
                cc.max_version = version;
                let mut c = Client::new(cc, rng(1), Judge::new(server_proof)).unwrap();
                c.set_client_credentials(vec![ClientCredential::new(
                    vec![client_leaf],
                    Box::new(LegacySigner),
                )]);
                check(
                    pump!(c, s),
                    taken,
                    &format!("{version:?} {judged:?} {proven:?}"),
                );
            }
        }
    }
}

/// ECDSA over SHA-1, the only signature an EC key makes before TLS 1.2.
struct LegacySigner;

impl tlskit::auth::ClientSigner for LegacySigner {
    fn schemes(&self) -> &[SignatureScheme] {
        &[sigverify::ECDSA_SHA1]
    }
    fn sign(&mut self, _: SignatureScheme, content: &[u8]) -> Result<Vec<u8>, Error> {
        let digest = tlskit::sha1::sha1(content);
        let raw = tlskit::ecdsa::p256::sign_with_nonce(&key(), &digest, &[0x33; 32])?;
        Ok(tlskit::ecdsa::p256::encode_der(&raw)?)
    }
}

#[test]
fn dtls12_takes_only_a_live_proof() {
    use tlskit::dtls::{Client, Config};
    use tlskit::dtls_server::{Config as ServerCfg, Server};
    use tlskit::tls12_server::{Credential, ServerConfig};
    for judged in [Judged::Server, Judged::Client] {
        for (leaf, proven, taken) in cases() {
            let ((server_leaf, server_proof), (client_leaf, client_proof)) =
                split(judged, &leaf, proven);
            let mut tls = ServerConfig::new(vec![Credential::ecdhe(
                vec![server_leaf],
                Box::new(signer()),
            )]);
            tls.client_auth = Some(ClientAuthConfig::required());
            let sc = ServerCfg::new(tls, b"198.51.100.7:50123".to_vec(), [0x5a; 32]);
            let mut s = Server::new(sc, rng(9))
                .unwrap()
                .with_client_authenticator(Box::new(Judge::new(client_proof)));
            let mut c =
                Client::new(Config::default(), rng(1), Judge::new(server_proof), 0).unwrap();
            c.set_client_credentials(vec![ClientCredential::new(
                vec![client_leaf],
                Box::new(signer()),
            )]);
            let mut result = Ok(());
            for now in 0..30 {
                while let Some(d) = c.poll_transmit() {
                    result = result.and_then(|()| s.handle_datagram(now, &d));
                }
                while let Some(d) = s.poll_transmit() {
                    result = result.and_then(|()| c.handle_datagram(now, &d));
                }
            }
            check(result, taken, &format!("{judged:?} {proven:?}"));
        }
    }
}

#[test]
fn dtls13_takes_only_a_live_proof() {
    use tlskit::dtls13_client::{Client, Config};
    use tlskit::dtls13_server::{Config as ServerCfg, Server};
    for judged in [Judged::Server, Judged::Client] {
        for (leaf, proven, taken) in cases() {
            let ((server_leaf, server_proof), (client_leaf, client_proof)) =
                split(judged, &leaf, proven);
            let sc = ServerCfg::new(
                vec![server_leaf],
                b"198.51.100.7:50123".to_vec(),
                [0x5a; 32],
            );
            let mut s = Server::new(sc, rng(9), signer()).unwrap().with_client_auth(
                ClientAuthConfig::required(),
                Box::new(Judge::new(client_proof)),
            );
            let mut c =
                Client::new(Config::default(), rng(1), Judge::new(server_proof), 0).unwrap();
            c.set_client_credentials(vec![ClientCredential::new(
                vec![client_leaf],
                Box::new(signer()),
            )]);
            let mut result = Ok(());
            for now in 0..30 {
                while let Some(d) = c.poll_transmit() {
                    result = result.and_then(|()| s.handle_datagram(now, &d));
                }
                while let Some(d) = s.poll_transmit() {
                    result = result.and_then(|()| c.handle_datagram(now, &d));
                }
            }
            check(result, taken, &format!("{judged:?} {proven:?}"));
        }
    }
}

#[test]
fn raw_public_keys_take_only_a_live_proof() {
    use tlskit::tls13::{
        Client, ClientExtension, ClientInputs, Config, ExtraSecrets, Server, ServerConfig,
        ServerCredential, ServerInputs,
    };
    let rpk = CertificateType::RAW_PUBLIC_KEY;
    for judged in [Judged::Server, Judged::Client] {
        for (spki, proven, taken) in cases() {
            let ((server_key, server_proof), (client_key, client_proof)) =
                split(judged, &spki, proven);
            let mut cfg = Config {
                server_name: Some("example.test".into()),
                server_certificate_types: vec![rpk],
                client_certificate_types: vec![rpk],
                ..Config::default()
            };
            cfg.extensions.push(ClientExtension::ServerCertificateType);
            cfg.extensions.push(ClientExtension::ClientCertificateType);
            let inputs = ClientInputs {
                random: [0x31; 32],
                legacy_session_id: Vec::new(),
                x25519_secret: Some([0x32; 32]),
                p256_secret: Some([0x33; 32]),
                p384_secret: Some([0x34; 48]),
            };
            let mut c = Client::new(cfg, inputs, Judge::new(server_proof)).unwrap();
            c.set_client_credentials(vec![ClientCredential::raw(client_key, Box::new(signer()))]);
            let sc = ServerConfig {
                client_auth: Some(ClientAuthConfig::required()),
                client_certificate_types: vec![rpk],
                ..ServerConfig::default()
            };
            let inputs = ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            };
            let credential =
                ServerCredential::new(vec![], signer()).with_raw_public_key(server_key);
            let mut s =
                Server::new_with_credentials(sc, inputs, ExtraSecrets::default(), vec![credential])
                    .unwrap()
                    .with_client_authenticator(Box::new(Judge::new(client_proof)));
            check(pump!(c, s), taken, &format!("{judged:?} {proven:?}"));
        }
    }
}

/// A deferred `Accept` is held to the same binding, on each engine that can defer.
#[test]
fn a_deferred_accept_takes_only_a_live_proof() {
    use tlskit::tls::{Client, Config, Server, ServerTls13};
    use tlskit::tls10;
    use tlskit::tls10_server;
    use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
    use tlskit::tls13_server::ServerConfig as ServerConfig13;
    let deferring = |proven| Judge {
        defer: true,
        ..Judge::new(proven)
    };
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        for (leaf, proven, taken) in cases() {
            let (t13, t12) = if version == ProtocolVersion::Tls13 {
                let c = ServerConfig13 {
                    certificate_chain: vec![leaf],
                    ..ServerConfig13::default()
                };
                (Some(ServerTls13::new(c, signer())), None)
            } else {
                let c =
                    ServerConfig12::new(vec![Credential::ecdhe(vec![leaf], Box::new(signer()))]);
                (None, Some(c))
            };
            let mut s = Server::new(t13, t12, rng(9)).unwrap();
            let mut b = Config::builder();
            b.floor = version;
            b.ceiling = version;
            b.server_name = Some("example.test".into());
            b.cipher_suites
                .retain(|s| (0x1301..=0x1303).contains(s) == (version == ProtocolVersion::Tls13));
            let mut c = Client::new(b.build().unwrap(), rng(1), deferring(proven)).unwrap();
            pump!(c, s).unwrap();
            let held = c.authenticator().unwrap().held.clone().unwrap();
            check(
                c.resolve_authentication(held),
                taken,
                &format!("{version:?} {proven:?}"),
            );
        }
    }
    for (leaf, proven, taken) in cases() {
        let sc = tls10_server::ServerConfig::new(tls10_server::Credential {
            chain: vec![leaf],
            key: tls10_server::ServerKey::EcdsaP256(key()),
        });
        let mut s = tls10_server::Server::new(sc, rng(9)).unwrap();
        let mut c = tls10::Client::new(
            tls10::Config::deprecated_opt_in(),
            rng(1),
            deferring(proven),
        )
        .unwrap();
        pump!(c, s).unwrap();
        let held = c.authenticator().held.clone().unwrap();
        check(
            c.resolve_authentication(held),
            taken,
            &format!("legacy {proven:?}"),
        );
    }
}
