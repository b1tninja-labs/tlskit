//! Differential tests of the ClientHello parsers (audit W3-J): one input, every server that reads it.
//!
//! The expected verdicts are written from the specifications (`docs/sources.md`, "State matrix"): a message that
//! cannot be parsed by its syntax is `decode_error` (RFC 9846 section 6; RFC 5246 section 7.4.1.2 for octets left
//! over), and no extension block holds one type twice (RFC 9846 section 4.3; RFC 5246 section 7.4.1.4). DTLS may
//! instead drop an invalid record (RFC 6347 section 4.1.2.7; RFC 9147 section 4.5.2). The command line's `inspect`
//! parser is compared in `tlskit-cli/tests/differential.rs`.

// Test code: casts of small fixed lengths and protocol names in prose.
#![allow(clippy::pedantic)]

mod common;
mod dtls13_support;
mod hello_support;
mod legacy_support;
mod tls12_support;

use common::Rng;
use dtls13_support::{dtls_fragment, plain_record};
use hello_support::{base, duplicated, layout, message, unparsable};
use tlskit::auth::SignatureScheme;
use tlskit::dtls_cookie::{ClientHelloFields, HelloVerifyRequest};
use tlskit::tls;
use tlskit::tls12_server as s12;
use tlskit::tls13;
use tlskit::{Alert, Error};

// ---- the parsers -----------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    /// The server answered with a handshake message.
    Accept,
    Refuse(Alert),
    /// DTLS: nothing sent, no error.
    Drop,
}

/// The verdict of a result and of the alert the server queued or wrote for it. The engines' error values differ (a
/// reason, or the alert); what the peer is told is what is compared.
fn verdict(r: Result<bool, Error>, alert: Option<Alert>) -> Verdict {
    match r {
        Ok(true) => Verdict::Accept,
        Ok(false) => Verdict::Drop,
        Err(e) => match alert {
            Some(a) => Verdict::Refuse(a),
            None => panic!("{e:?} without an alert"),
        },
    }
}

/// The fatal alert of a stream server's output, one unprotected record.
fn stream_alert(out: &[u8]) -> Option<Alert> {
    match out {
        [21, _, _, 0, 2, 2, d] => Some(Alert::from_u8(*d)),
        _ => None,
    }
}

struct Cheap;

impl tls13::Signer for Cheap {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

fn config13() -> tls13::ServerConfig {
    tls13::ServerConfig {
        certificate_chain: common::tls13_peer::fake_chain(),
        ..tls13::ServerConfig::default()
    }
}

fn config12() -> s12::ServerConfig {
    s12::ServerConfig::new(vec![s12::Credential::ecdhe(
        tls12_support::chain(),
        Box::new(tls12_support::TestSigner::ecdsa_p256()),
    )])
}

fn inputs() -> tls13::ServerInputs {
    tls13::ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

fn engine12(body: &[u8]) -> Verdict {
    let mut s = s12::ServerHandshake::new(config12(), tls12_support::random(9)).unwrap();
    let r = s.handle_handshake(&message(body)).map(|o| !o.is_empty());
    verdict(r, s.take_alert())
}

fn engine13(body: &[u8]) -> Verdict {
    let mut s = tls13::ServerHandshake::new(config13(), inputs(), Cheap).unwrap();
    let r = s.handle_message(&message(body));
    let actions: Vec<_> = std::iter::from_fn(|| s.poll()).collect();
    let alert = actions.iter().find_map(|a| match a {
        tls13::Action::Alert(a) => Some(*a),
        _ => None,
    });
    verdict(r.map(|()| !actions.is_empty()), alert)
}

fn record(body: &[u8]) -> Vec<u8> {
    let m = message(body);
    let mut r = vec![22, 3, 1];
    r.extend_from_slice(&(m.len() as u16).to_be_bytes());
    r.extend_from_slice(&m);
    r
}

fn facade(body: &[u8]) -> Verdict {
    let mut s = tls::Server::new(
        Some(tls::ServerTls13::new(config13(), Cheap)),
        Some(config12()),
        dtls13_support::random(9),
    )
    .unwrap();
    let r = s.handle_input(&record(body));
    let out = s.take_output();
    verdict(r.map(|()| !out.is_empty()), stream_alert(&out))
}

fn engine10(body: &[u8]) -> Verdict {
    use tlskit::tls10::LegacyVersion as V;
    let mut s = tlskit::tls10_server::Server::new(
        legacy_support::server_config(false, V::Tls10, V::Tls11),
        legacy_support::random(2),
    )
    .unwrap();
    let r = s.handle_input(&record(body));
    let out = s.take_output();
    verdict(r.map(|()| !out.is_empty()), stream_alert(&out))
}

fn datagram(body: &[u8], seq: u16) -> Vec<u8> {
    plain_record(
        22,
        0xfeff,
        u64::from(seq),
        &dtls_fragment(1, body.len(), seq, 0, body),
    )
}

fn dtls12_server() -> tlskit::dtls_server::Server {
    let c = tlskit::dtls_server::Config::new(config12(), b"198.51.100.7:50123".to_vec(), [5; 32]);
    tlskit::dtls_server::Server::new(c, tls12_support::random(9)).unwrap()
}

/// The fatal alert of a DTLS server's datagrams, unprotected.
fn datagram_alert(out: &[Vec<u8>]) -> Option<Alert> {
    out.iter().find_map(|d| match d.as_slice() {
        [21, .., 2, a] if d.len() == 15 => Some(Alert::from_u8(*a)),
        _ => None,
    })
}

/// The cookie the server asks for after a hello whose cookie fields are those of `h`, if it asks.
fn dtls12_cookie(body: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut s = dtls12_server();
    s.handle_datagram(0, &datagram(body, 0))?;
    Ok(s.poll_transmit()
        // Record header 13, handshake header 12, then the HelloVerifyRequest.
        .filter(|d| d[13] == 3)
        .map(|d| HelloVerifyRequest::parse(&d[25..]).unwrap().cookie.to_vec()))
}

/// The DTLS 1.2 server on a hello that carries the right cookie for the fields of `good`.
fn with_cookie(body: &[u8], cookie_at: usize, cookie: &[u8]) -> Vec<u8> {
    let mut with = body[..cookie_at.min(body.len())].to_vec();
    if body.len() > cookie_at {
        with.push(cookie.len() as u8);
        with.extend_from_slice(cookie);
        with.extend_from_slice(&body[cookie_at + 1..]);
    }
    with
}

fn dtls12_full(body: &[u8], cookie_at: usize, cookie: &[u8]) -> Verdict {
    let with = with_cookie(body, cookie_at, cookie);
    let mut s = dtls12_server();
    let r = s.handle_datagram(0, &datagram(&with, 1));
    let out: Vec<_> = std::iter::from_fn(|| s.poll_transmit()).collect();
    let answered = out.iter().any(|d| d[0] == 22);
    verdict(r.map(|()| answered), datagram_alert(&out))
}

/// Offset of the cookie length in a DTLS body without a session_id.
const COOKIE_AT: usize = 35;

fn dtls13_server(body: &[u8]) -> Verdict {
    let mut s = dtls13_support::new_server(dtls13_support::server_cfg(1400), 7);
    let r = s.handle_datagram(0, &datagram(body, 0));
    let out: Vec<_> = std::iter::from_fn(|| s.poll_transmit()).collect();
    verdict(r.map(|()| !out.is_empty()), datagram_alert(&out))
}

/// The dual-stack DTLS server, which reads the hello itself to choose the engine.
fn dual_server() -> tlskit::dtls_dual::Server<tlskit::signer::EcdsaSigner> {
    tlskit::dtls_dual::Server::new(
        Some(dtls13_support::new_server(
            dtls13_support::server_cfg(1400),
            7,
        )),
        Some(dtls12_server()),
    )
    .unwrap()
}

fn dual(body: &[u8], seq: u16) -> Verdict {
    let mut s = dual_server();
    let r = s.handle_datagram(0, &datagram(body, seq));
    let out: Vec<_> = std::iter::from_fn(|| s.poll_transmit()).collect();
    // A HelloVerifyRequest is not an acceptance: it covers the extension block as octets. A hello whose
    // `supported_versions` cannot be read goes to the DTLS 1.2 engine, which answers one before judging it.
    let answered = out.iter().any(|d| d[0] == 22 && d[13] != 3);
    verdict(r.map(|()| answered), datagram_alert(&out))
}

/// The dual-stack server on a DTLS 1.2 hello carrying the right cookie (its DTLS 1.2 engine has the secret and the
/// address of `dtls12_server`).
fn dual12_full(body: &[u8], cookie_at: usize, cookie: &[u8]) -> Verdict {
    dual(&with_cookie(body, cookie_at, cookie), 1)
}

// ---- the properties --------------------------------------------------------------------------------------------------

fn report(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{} failures, first ones:\n{}",
        failures.len(),
        failures[..failures.len().min(30)].join("\n")
    );
}

type Parser = (&'static str, fn(&[u8]) -> Verdict);

const STREAM: [Parser; 4] = [
    ("tls12", engine12),
    ("tls13", engine13),
    ("facade", facade),
    ("tls10", engine10),
];

/// The seeds every mutant is made from are accepted, so the refusals below are the mutation's.
#[test]
fn the_seed_hellos_are_accepted_by_every_server_that_takes_their_version() {
    let both = base(true, false).body(None);
    for (name, p) in STREAM {
        assert_eq!(p(&both), Verdict::Accept, "{name}");
    }
    let old = base(false, false).body(None);
    for (name, p) in [
        ("tls12", engine12 as fn(&[u8]) -> Verdict),
        ("facade", facade),
        ("tls10", engine10),
    ] {
        assert_eq!(p(&old), Verdict::Accept, "{name}");
    }
    let d = base(false, true).body(Some(&[]));
    let cookie = dtls12_cookie(&d).unwrap().expect("HelloVerifyRequest");
    assert_eq!(dtls12_full(&d, COOKIE_AT, &cookie), Verdict::Accept);
    assert_eq!(dual12_full(&d, COOKIE_AT, &cookie), Verdict::Accept);
    assert_eq!(
        dual(&base(true, true).body(Some(&[])), 0),
        Verdict::Accept,
        "dual, DTLS 1.3"
    );
    assert_eq!(
        dtls13_server(&base(true, true).body(Some(&[]))),
        Verdict::Accept
    );
}

#[test]
fn every_stream_server_answers_an_unparsable_hello_with_decode_error() {
    let mut failures = Vec::new();
    for tls13 in [false, true] {
        for (what, body) in unparsable(&base(tls13, false), None) {
            for (name, p) in STREAM {
                let v = p(&body);
                if v != Verdict::Refuse(Alert::DecodeError) {
                    failures.push(format!("1.3={tls13} {what}: {name} {v:?}"));
                }
            }
        }
    }
    report(&failures);
}

/// `cipher_suites<2..2^16-1>`: a vector shorter than its floor is out of the specified range, `decode_error` (RFC 2246
/// sections 7.2.2 and 7.4.1.2).
#[test]
fn the_tls10_server_answers_an_empty_cipher_suites_with_decode_error() {
    let mut hello = base(false, false);
    hello.suites.clear();
    assert_eq!(
        engine10(&hello.body(None)),
        Verdict::Refuse(Alert::DecodeError)
    );
}

#[test]
fn no_stream_server_accepts_an_extension_twice() {
    let mut failures = Vec::new();
    for tls13 in [false, true] {
        for (what, body) in duplicated(&base(tls13, false), None) {
            for (name, p) in STREAM {
                if p(&body) == Verdict::Accept {
                    failures.push(format!("1.3={tls13} {what}: {name} accepts"));
                }
            }
        }
    }
    report(&failures);
}

#[test]
fn no_dtls_server_accepts_an_unparsable_or_doubled_hello() {
    let mut failures = Vec::new();
    let h = base(false, true);
    let cookie = dtls12_cookie(&h.body(Some(&[]))).unwrap().unwrap();
    let mut cases = unparsable(&h, Some(&[]));
    cases.extend(duplicated(&h, Some(&[])));
    for (what, body) in &cases {
        // The right cookie replaces the mutated length here; the cookie parser is judged on that one.
        if what.starts_with("cookie length") {
            continue;
        }
        for (name, v) in [
            ("dtls12", dtls12_full(body, COOKIE_AT, &cookie)),
            ("dtls_dual", dual12_full(body, COOKIE_AT, &cookie)),
        ] {
            match v {
                Verdict::Accept => failures.push(format!("{what}: {name} accepts")),
                Verdict::Refuse(a) if a != Alert::DecodeError && !what.ends_with("twice") => {
                    failures.push(format!("{what}: {name} {a:?}"));
                }
                _ => {}
            }
        }
    }
    let h = base(true, true);
    let mut cases = unparsable(&h, Some(&[]));
    cases.extend(duplicated(&h, Some(&[])));
    for (what, body) in &cases {
        for (name, v) in [
            ("dtls13", dtls13_server(body)),
            ("dtls_dual", dual(body, 0)),
        ] {
            match v {
                Verdict::Accept => failures.push(format!("{what}: {name} accepts")),
                Verdict::Refuse(a) if a != Alert::DecodeError && !what.ends_with("twice") => {
                    failures.push(format!("{what}: {name} {a:?}"));
                }
                _ => {}
            }
        }
    }
    report(&failures);
}

/// `ClientHelloFields::parse`, which the cookie is computed over, and the handshake parser behind it agree on the
/// fields outside the extension block.
#[test]
fn the_dtls_cookie_parser_and_the_handshake_parser_agree() {
    let h = base(false, true);
    let l = layout(&h, true);
    let good = h.body(Some(&[]));
    let cookie = dtls12_cookie(&good).unwrap().unwrap();
    let mut failures = Vec::new();
    for (what, body) in unparsable(&h, Some(&[])) {
        // The cookie parser takes the extension block as octets; what is inside it is the handshake parser's.
        if what.starts_with("extension ") {
            continue;
        }
        if ClientHelloFields::parse(&body).is_ok() {
            failures.push(format!("{what}: the cookie parser accepts"));
        }
        if matches!(dtls12_cookie(&body), Ok(Some(_))) {
            failures.push(format!("{what}: the server sends a cookie for it"));
        }
    }
    for n in 0..l.compression_end {
        assert!(ClientHelloFields::parse(&good[..n]).is_err(), "{n}");
    }
    // Whatever the handshake parser accepts, the cookie parser accepts.
    let mut rng = Rng(0x17);
    for _ in 0..1500 {
        let mut b = good.clone();
        let at = rng.below(b.len());
        // The harness writes the right cookie over this octet.
        if at == COOKIE_AT {
            continue;
        }
        b[at] ^= rng.bytes(1)[0] | 1;
        if dtls12_full(&b, COOKIE_AT, &cookie) == Verdict::Accept
            && ClientHelloFields::parse(&b).is_err()
        {
            failures.push(format!("octet {at}: accepted, but no cookie fields"));
        }
    }
    report(&failures);
}

/// The facade reads the versions itself and hands the octets to an engine: on any input its verdict is that of one
/// of the two engines fed the same hello, the one the hello's `supported_versions` selects (RFC 9846 section 4.3.1).
#[test]
fn the_facade_gives_the_verdict_of_the_engine_it_selects() {
    let mut rng = Rng(0x9846);
    let mut failures = Vec::new();
    for tls13 in [false, true] {
        let good = base(tls13, false).body(None);
        for i in 0..600 {
            let mut b = good.clone();
            for _ in 0..1 + rng.below(3) {
                let at = rng.below(b.len());
                match rng.below(5) {
                    0 => b[at] = 0,
                    1 => b[at] = 0xff,
                    2 => b[at] = b[at].wrapping_add(1),
                    3 => b[at] ^= rng.bytes(1)[0],
                    _ => {
                        b.remove(at);
                    }
                }
            }
            let (f, a, c) = (facade(&b), engine12(&b), engine13(&b));
            // A hello that no longer offers a version of an engine is that engine's protocol_version or the other's.
            let agrees = f == a || f == c || f == Verdict::Refuse(Alert::ProtocolVersion);
            if !agrees {
                failures.push(format!(
                    "1.3={tls13} case {i}: facade {f:?}, tls12 {a:?}, tls13 {c:?}"
                ));
            }
        }
    }
    report(&failures);
}
