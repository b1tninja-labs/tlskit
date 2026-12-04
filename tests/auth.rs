//! The `Authenticator` boundary: what the engine hands over and what a verdict looks like.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod tls12_support;

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};

type Seen = (Vec<Vec<u8>>, u16, Vec<u8>, Vec<u8>, Option<String>);

struct Recorder {
    seen: Vec<Seen>,
    answer: Verdict,
}

impl Authenticator for Recorder {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.seen.push((
            a.certificates.iter().map(|c| c.to_vec()).collect(),
            a.scheme.0,
            a.signed_content.to_vec(),
            a.signature.to_vec(),
            a.server_name.map(str::to_owned),
        ));
        self.answer
    }
}

#[test]
fn authenticator_receives_chain_and_signed_data() {
    let mut rec = Recorder {
        seen: Vec::new(),
        answer: Verdict::Accept,
    };
    let (leaf, ca) = ([0x30u8, 0x01, 0xaa], [0x30u8, 0x01, 0xbb]);
    let auth = ServerAuth {
        server_name: Some("example.test"),
        certificates: vec![&leaf[..], &ca[..]],
        scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        signed_content: b"content",
        signature: b"sig",
    };
    let dynamic: &mut dyn Authenticator = &mut rec;
    assert_eq!(dynamic.authenticate_server(&auth), Verdict::Accept);
    assert_eq!(rec.seen.len(), 1);
    let (chain, scheme, content, sig, name) = &rec.seen[0];
    assert_eq!(chain, &[leaf.to_vec(), ca.to_vec()]);
    assert_eq!(*scheme, 0x0403);
    assert_eq!(content, b"content");
    assert_eq!(sig, b"sig");
    assert_eq!(name.as_deref(), Some("example.test"));
}

#[test]
#[ignore = "not implemented: rejection aborts with the right alert"]
fn rejection_aborts_with_the_right_alert() {
    let _ = Verdict::Reject(Alert::BadCertificate);
}

// The TLS 1.2 path: a rejecting Authenticator ends the handshake with the alert it names. The TLS 1.3 engine has
// its own test under `tls13::`; the `[open]` row above stays open until both exist.
#[test]
fn tls12_rejection_aborts_with_the_right_alert() {
    use tls12_support::{P256, SERVER_HELLO_DONE, Server, TestAuth, X25519, deliver, hs, random};
    use tlskit::Error;
    use tlskit::tls12::{Config, Handshake};

    let alerts = [
        Alert::BadCertificate,
        Alert::UnknownCa,
        Alert::CertificateExpired,
        Alert::CertificateRevoked,
        Alert::CertificateUnknown,
        Alert::UnsupportedCertificate,
        Alert::AccessDenied,
        Alert::DecryptError,
        Alert::InternalError,
    ];
    for (suite, group) in [(0xc02b_u16, X25519), (0xc02f, P256), (0xcca9, P256)] {
        for alert in alerts {
            let mut server = Server::new(suite, group);
            let mut auth = TestAuth {
                reject: Some(alert),
                ..TestAuth::default()
            };
            let cfg = Config {
                server_name: Some("example.test".into()),
                ..Config::default()
            };
            let (mut engine, ch) = Handshake::new(cfg, random(1)).unwrap();
            let flight = server.hello_flight(&ch);
            // The rejection happens when the ServerKeyExchange is judged: nothing of the client's flight exists.
            let mut got = Vec::new();
            let err = {
                let mut err = None;
                for m in &flight {
                    match engine.handle_handshake(m, &mut auth) {
                        Ok(out) => got.extend(out),
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
                err.expect("the handshake must end")
            };
            assert_eq!(err, Error::Alert(alert));
            assert!(
                got.is_empty(),
                "no handshake message, key or completion after a rejection"
            );
            assert_eq!(auth.calls.len(), 1);
            // The alert to send is the one the Authenticator named, once; no application data is accepted, and
            // neither the rest of the flight nor a later ServerHelloDone revives the connection.
            assert_eq!(engine.take_alert(), Some(alert));
            assert_eq!(engine.take_alert(), None);
            assert!(!engine.accepts_application_data());
            assert!(engine.is_closed());
            assert!(deliver(&mut engine, &flight, &mut auth).is_err());
            assert!(
                engine
                    .handle_handshake(&hs(SERVER_HELLO_DONE, &[]), &mut auth)
                    .is_err()
            );
            assert!(engine.handle_change_cipher_spec(&[1]).is_err());
            assert!(!engine.accepts_application_data());
        }
    }
}
