//! The `inspect` parser against the servers (audit W3-J): it reads every ClientHello a server accepts, and refuses
//! what no syntax of the message admits (RFC 9846 section 6). It reports a hello and negotiates nothing, so it may
//! show one a server refuses on its meaning.

// Test code: casts of small fixed lengths and protocol names in prose.
#![allow(clippy::pedantic)]

#[path = "../../tests/hello_support/mod.rs"]
mod hello_support;

use hello_support::{base, message, unparsable};
use tlskit::auth::SignatureScheme;
use tlskit::tls13;
use tlskit_cli::hello::parse_client_hello;

struct Cheap;

impl tls13::Signer for Cheap {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

fn server_accepts(body: &[u8]) -> bool {
    let config = tls13::ServerConfig {
        certificate_chain: vec![vec![0x30, 3, 2, 1, 1]],
        ..tls13::ServerConfig::default()
    };
    let inputs = tls13::ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut s = tls13::ServerHandshake::new(config, inputs, Cheap).unwrap();
    s.handle_message(&message(body)).is_ok()
}

/// The vector bounds of RFC 9846 section 4.2.2 that the parser does not check (defect W3-J-3).
const BOUNDS: [&str; 3] = [
    "session_id of 33",
    "empty cipher_suites",
    "empty compression_methods",
];

#[test]
#[ignore = "not implemented: defect W3-J-3: inspect reads a ClientHello whose vectors are outside their bounds"]
fn inspect_refuses_vectors_outside_their_bounds() {
    for (what, body) in unparsable(&base(true, false), None) {
        if BOUNDS.contains(&what.as_str()) {
            assert!(parse_client_hello(&body, false).is_err(), "{what}");
        }
    }
}

#[test]
fn inspect_refuses_every_unparsable_hello() {
    for dtls in [false, true] {
        for tls13 in [false, true] {
            let cookie: Option<&[u8]> = dtls.then_some(&[]);
            let hello = base(tls13, dtls);
            assert!(parse_client_hello(&hello.body(cookie), dtls).is_ok());
            for (what, body) in unparsable(&hello, cookie) {
                if BOUNDS.contains(&what.as_str()) {
                    continue;
                }
                assert!(
                    parse_client_hello(&body, dtls).is_err(),
                    "dtls={dtls} 1.3={tls13} {what}"
                );
            }
        }
    }
}

#[test]
fn inspect_reads_every_hello_a_server_accepts() {
    let good = base(true, false).body(None);
    assert!(server_accepts(&good));
    let mut accepted = 0;
    for at in 0..good.len() {
        for change in [1u8, 0x80, 0xff] {
            let mut body = good.clone();
            body[at] ^= change;
            if server_accepts(&body) {
                accepted += 1;
                assert!(
                    parse_client_hello(&body, false).is_ok(),
                    "octet {at} xor {change:#x}"
                );
            }
        }
    }
    assert!(accepted > 100, "{accepted} mutants accepted");
}
