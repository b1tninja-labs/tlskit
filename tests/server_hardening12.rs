//! The TLS 1.2 server against a client that controls every octet. See
//! `docs/notes/tls12-server.md` for the engine. Sources: RFC 5246 sections 6.2.1 and 7.2.2, RFC 9846 section 5.1,
//! RFC 6066 section 3, all read through `primarysource`.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod tls12_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tls12_support::{ECDSA256_SECRET, TestAuth, chain, random};
use tlskit::auth::SignatureScheme;
use tlskit::signer::EcdsaSigner;
use tlskit::tls12::{Config, Handshake, Output};
use tlskit::tls12_server::{Credential, ServerConfig, ServerHandshake, Signer, SignerKind};
use tlskit::wire::Writer;
use tlskit::{Alert, p256};

/// An ECDSA signer that counts what it is asked to sign.
struct Counting(EcdsaSigner, Arc<AtomicUsize>);

impl Signer for Counting {
    fn kind(&self) -> SignerKind {
        Signer::kind(&self.0)
    }
    fn schemes(&self) -> &[SignatureScheme] {
        Signer::schemes(&self.0)
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Signer::sign(&mut self.0, scheme, content)
    }
}

fn config(signed: &Arc<AtomicUsize>) -> ServerConfig {
    let key = p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap();
    ServerConfig::new(vec![Credential::ecdhe(
        chain(),
        Box::new(Counting(EcdsaSigner::p256(key), signed.clone())),
    )])
}

// ---- octets -------------------------------------------------------------------------------------------------------

/// A `ClientHello` message this server accepts, with `extra` appended to its extensions.
fn hello_with(extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut exts: Vec<(u16, Vec<u8>)> = vec![
        (10, vec![0, 2, 0, 0x1d]),
        (13, vec![0, 2, 4, 3]),
        (23, vec![]),
    ];
    exts.extend_from_slice(extra);
    let mut w = Writer::new();
    w.u16(0x0303);
    w.bytes(&[7; 32]);
    w.u8(0);
    w.u16(2);
    w.u16(0xc02b);
    w.u8(1);
    w.u8(0);
    w.vec16(|w| {
        for (t, d) in &exts {
            w.u16(*t);
            w.vec16(|w| {
                w.bytes(d);
                Ok(())
            })?;
        }
        Ok(())
    })
    .unwrap();
    let body = w.into_vec();
    let n = body.len();
    let mut m = vec![1, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    m.extend_from_slice(&body);
    m
}

fn hello() -> Vec<u8> {
    hello_with(&[])
}

/// RFC 6066 section 3: `HostName` is ASCII. The name reaches the application, which may log it.
#[test]
fn a_server_name_that_is_not_printable_ascii_is_refused() {
    let sni = |name: &[u8]| {
        let mut d = vec![0, name.len() as u8 + 3, 0, 0, name.len() as u8];
        d.extend_from_slice(name);
        hello_with(&[(0, d)])
    };
    for bad in [
        &b"a\r\n250 ok"[..],
        b"a\0.example",
        "\u{e9}.example".as_bytes(),
        b"a b",
        b"\x1b[2J",
    ] {
        let mut s = ServerHandshake::new(config(&Arc::default()), random(1)).unwrap();
        assert!(s.handle_handshake(&sni(bad)).is_err(), "{bad:?}");
        assert_eq!(s.take_alert(), Some(Alert::IllegalParameter), "{bad:?}");
    }
    let mut s = ServerHandshake::new(config(&Arc::default()), random(1)).unwrap();
    s.handle_handshake(&sni(b"mail_1.Example-a.test")).unwrap();
    assert_eq!(s.client_server_name(), Some("mail_1.Example-a.test"));
}

// ---- renegotiation and signing ------------------------------------------------------------------------------------

fn established(signed: &Arc<AtomicUsize>) -> (ServerHandshake, Vec<u8>) {
    let mut server = ServerHandshake::new(config(signed), random(1)).unwrap();
    let (mut client, first) = Handshake::new(Config::default(), random(2)).unwrap();
    let mut auth = TestAuth::default();
    let mut to_server = Vec::new();
    for o in server.handle_handshake(&first).unwrap() {
        if let Output::Handshake(m) = o {
            to_server.extend(client.handle_handshake(&m, &mut auth).unwrap());
        }
    }
    for o in to_server {
        match o {
            Output::Handshake(m) => {
                server.handle_handshake(&m).unwrap();
            }
            Output::ChangeCipherSpec => {
                server.handle_change_cipher_spec(&[1]).unwrap();
            }
            _ => {}
        }
    }
    assert!(server.accepts_application_data());
    (server, first)
}

/// RFC 5246 section 7.2.2: the server answers a renegotiating `ClientHello` with the warning `no_renegotiation`; a
/// client that goes on asking is cut off, so one record full of hellos cannot make the server write an alert for each.
#[test]
fn a_second_renegotiation_attempt_is_fatal_and_nothing_is_signed_again() {
    let signed = Arc::default();
    let (mut server, first) = established(&signed);
    assert_eq!(signed.load(Ordering::Relaxed), 1);
    let out = server.handle_handshake(&first).unwrap();
    assert!(matches!(
        out[..],
        [Output::Alert {
            fatal: false,
            alert: Alert::NoRenegotiation
        }]
    ));
    assert!(server.accepts_application_data());
    assert!(server.handle_handshake(&first).is_err());
    assert_eq!(server.take_alert(), Some(Alert::UnexpectedMessage));
    assert!(server.is_closed());
    assert_eq!(signed.load(Ordering::Relaxed), 1);
}

#[test]
fn a_second_hello_during_the_handshake_signs_nothing() {
    let signed = Arc::<AtomicUsize>::default();
    let mut server = ServerHandshake::new(config(&signed), random(1)).unwrap();
    server.handle_handshake(&hello()).unwrap();
    assert!(server.handle_handshake(&hello()).is_err());
    assert_eq!(server.take_alert(), Some(Alert::UnexpectedMessage));
    assert_eq!(signed.load(Ordering::Relaxed), 1);
}
