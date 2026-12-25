//! The legacy TLS 1.0 and 1.1 server (`tls10_server`, a deprecated, opt-in test peer) against a client that controls
//! every octet: the checks `tests/server_hardening12.rs` makes of the TLS 1.2 server, and the RSA premaster secret.
//! Sources, read through `primarysource`: RFC 5246 section 7.4.7.1, RFC 4346 sections 7.2.2 and 7.4.7.1, RFC 4366
//! section 2.3, RFC 5746 section 3.6, RFC 7507 section 3, RFC 7627 section 5.1, RFC 8422 sections 5.1.2 and 5.2.
//! RFC 8996 says these versions MUST NOT be used; nothing here makes them safe.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(clippy::pedantic, clippy::type_complexity, clippy::result_large_err)]

mod common;
mod legacy_support;

use std::time::{Duration, Instant};

use common::Rng;
use legacy_support::{random, records, rsa_public, server_config};
use tlskit::aes::Aes;
use tlskit::hmac::Hmac;
use tlskit::sha1::Sha1;
use tlskit::tls10::{self, LegacyVersion};
use tlskit::tls10_server::Server;
use tlskit::{Alert, Error};

use LegacyVersion::{Tls10, Tls11};

const RSA_AES_128: u16 = 0x002f;
const ECDHE_RSA_AES_128: u16 = 0xc013;
const FALLBACK_SCSV: u16 = 0x5600;
const RENEGOTIATION_SCSV: u16 = 0x00ff;

// ---- octets -------------------------------------------------------------------------------------------------------

/// A `ClientHello` message: `client_version`, a fixed random, no session id, `suites`, null compression and `exts`
/// (`None`: no extensions field at all).
fn hello_msg(client_version: u16, suites: &[u16], exts: Option<&[(u16, Vec<u8>)]>) -> Vec<u8> {
    let mut b = client_version.to_be_bytes().to_vec();
    b.extend_from_slice(&[7; 32]);
    b.push(0);
    b.extend_from_slice(&u16::try_from(2 * suites.len()).unwrap().to_be_bytes());
    for s in suites {
        b.extend_from_slice(&s.to_be_bytes());
    }
    b.extend_from_slice(&[1, 0]);
    if let Some(exts) = exts {
        let mut e = Vec::new();
        for (t, d) in exts {
            e.extend_from_slice(&t.to_be_bytes());
            e.extend_from_slice(&u16::try_from(d.len()).unwrap().to_be_bytes());
            e.extend_from_slice(d);
        }
        b.extend_from_slice(&u16::try_from(e.len()).unwrap().to_be_bytes());
        b.extend_from_slice(&e);
    }
    message(1, &b)
}

fn message(typ: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut m = vec![typ, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    m.extend_from_slice(body);
    m
}

fn record(content_type: u8, version: u16, fragment: &[u8]) -> Vec<u8> {
    let mut r = vec![content_type];
    r.extend_from_slice(&version.to_be_bytes());
    r.extend_from_slice(&u16::try_from(fragment.len()).unwrap().to_be_bytes());
    r.extend_from_slice(fragment);
    r
}

/// The groups and point formats an ECDHE client sends.
fn ecdhe_exts() -> Vec<(u16, Vec<u8>)> {
    vec![(10, vec![0, 2, 0, 23]), (11, vec![1, 0])]
}

fn server(rsa_kx: bool, min: LegacyVersion, max: LegacyVersion) -> Server {
    let mut cfg = server_config(true, min, max);
    cfg.allow_rsa_key_transport = rsa_kx;
    Server::new(cfg, random(9)).unwrap()
}

/// Feeds one hello to a fresh TLS 1.0 to 1.1 server; the result and what the server wrote.
fn offer(hello: &[u8]) -> (Result<(), Error>, Vec<u8>) {
    offer_to(server(false, Tls10, Tls11), hello)
}

fn offer_to(mut s: Server, hello: &[u8]) -> (Result<(), Error>, Vec<u8>) {
    let r = s.handle_input(&record(22, 0x0301, hello));
    (r, s.take_output())
}

/// The one plaintext alert record in `out`: `(record version, level, description)`.
fn alert_of(out: &[u8]) -> (u16, u8, Alert) {
    let recs = records(out);
    assert_eq!(recs.len(), 1, "one record: {out:?}");
    let (typ, version, body) = &recs[0];
    assert_eq!((*typ, body.len()), (21, 2), "a plaintext alert: {out:?}");
    (*version, body[0], Alert::from_u8(body[1]))
}

/// The alert a refused hello is answered with.
fn refused(hello: &[u8]) -> Alert {
    let (r, out) = offer(hello);
    assert!(r.is_err(), "the hello must be refused");
    let (_, level, alert) = alert_of(&out);
    assert_eq!(level, 2, "fatal");
    alert
}

/// The extension types of the `ServerHello` that answers `hello`, or `None` when it has no extensions field.
fn server_hello_extensions(hello: &[u8]) -> Option<Vec<u16>> {
    let (r, out) = offer(hello);
    r.expect("the hello is served");
    let sh = &records(&out)[0].2;
    assert_eq!(sh[0], 2, "a ServerHello");
    let body = &sh[4..4 + usize::from(u16::from_be_bytes([sh[2], sh[3]]))];
    // version, random, session id, suite, compression.
    let at = 2 + 32 + 1 + usize::from(body[34]) + 2 + 1;
    if at == body.len() {
        return None;
    }
    let mut ext = &body[at + 2..];
    assert_eq!(
        ext.len(),
        usize::from(u16::from_be_bytes([body[at], body[at + 1]]))
    );
    let mut types = Vec::new();
    while !ext.is_empty() {
        types.push(u16::from_be_bytes([ext[0], ext[1]]));
        ext = &ext[4 + usize::from(u16::from_be_bytes([ext[2], ext[3]]))..];
    }
    Some(types)
}

fn timed(f: impl FnOnce()) -> Duration {
    let t = Instant::now();
    f();
    t.elapsed()
}

// ---- the input loop -----------------------------------------------------------------------------------------------

/// Many small records in one call cost the same as in many calls: the input buffer is not shifted once per record.
#[test]
fn many_records_in_one_call_cost_linear_work() {
    // user_canceled warnings, which the server reads and ignores.
    let flood: Vec<u8> = record(21, 0x0301, &[1, 90]).repeat(200_000);
    let mut s = server(false, Tls10, Tls11);
    let pieces = timed(|| {
        for p in flood.chunks(7 * 512) {
            s.handle_input(p).unwrap();
        }
    });
    let mut s = server(false, Tls10, Tls11);
    let once = timed(|| s.handle_input(&flood).unwrap());
    assert!(
        once < pieces * 5 + Duration::from_millis(500),
        "at once {once:?}, in pieces {pieces:?}"
    );
    // A record split across two calls is still reassembled, and the hello after the flood is served.
    s.handle_input(&flood[..10]).unwrap();
    s.handle_input(&flood[10..14]).unwrap();
    let hello = record(
        22,
        0x0301,
        &hello_msg(0x0302, &[ECDHE_RSA_AES_128], Some(&ecdhe_exts())),
    );
    s.handle_input(&hello[..3]).unwrap();
    assert!(s.take_output().is_empty());
    s.handle_input(&hello[3..]).unwrap();
    assert_eq!(records(&s.take_output())[0].2[0], 2, "a ServerHello");
}

// ---- the ClientHello ----------------------------------------------------------------------------------------------

/// RFC 4366 section 2.3: there MUST NOT be more than one extension of the same type.
#[test]
fn a_duplicate_extension_is_refused() {
    let mut exts = ecdhe_exts();
    exts.push((0x1234, vec![]));
    assert!(
        offer(&hello_msg(0x0302, &[ECDHE_RSA_AES_128], Some(&exts)))
            .0
            .is_ok()
    );
    exts.push((0x1234, vec![]));
    assert_eq!(
        refused(&hello_msg(0x0302, &[ECDHE_RSA_AES_128], Some(&exts))),
        Alert::IllegalParameter
    );
    // A known type twice, the second time with other data.
    let mut exts = ecdhe_exts();
    exts.push((10, vec![0, 2, 0, 24]));
    assert_eq!(
        refused(&hello_msg(0x0302, &[ECDHE_RSA_AES_128], Some(&exts))),
        Alert::IllegalParameter
    );
    // A hello full of distinct extensions is read once and served.
    let mut many: Vec<(u16, Vec<u8>)> = (0..3000).map(|i| (0x1000 + i, vec![])).collect();
    many.extend(ecdhe_exts());
    let mut s = server(false, Tls10, Tls11);
    s.handle_input(&record(
        22,
        0x0301,
        &hello_msg(0x0302, &[ECDHE_RSA_AES_128], Some(&many)),
    ))
    .unwrap();
    assert!(!s.take_output().is_empty());
}

/// RFC 5746 section 3.6: the server MUST verify that `renegotiated_connection` is empty and abort otherwise. RFC 7627
/// section 5.1: the data of `extended_master_secret` is empty.
#[test]
fn renegotiation_info_and_extended_master_secret_must_be_empty() {
    let with = |t: u16, d: &[u8]| {
        let mut exts = ecdhe_exts();
        exts.push((t, d.to_vec()));
        hello_msg(0x0302, &[ECDHE_RSA_AES_128], Some(&exts))
    };
    // The empty values are accepted and answered.
    assert_eq!(
        server_hello_extensions(&with(0xff01, &[0])),
        Some(vec![0xff01, 11])
    );
    assert_eq!(server_hello_extensions(&with(23, &[])), Some(vec![23, 11]));
    // A renegotiated_connection that is not empty: the verify_data of a connection this one is not.
    let mut info = vec![12];
    info.extend_from_slice(&[0xab; 12]);
    assert_eq!(refused(&with(0xff01, &info)), Alert::HandshakeFailure);
    // No length octet, and a length that does not cover the data.
    assert_eq!(refused(&with(0xff01, &[])), Alert::DecodeError);
    assert_eq!(refused(&with(0xff01, &[0, 0])), Alert::DecodeError);
    assert_eq!(refused(&with(0xff01, &[2, 1])), Alert::DecodeError);
    // extended_master_secret with data.
    assert_eq!(refused(&with(23, &[0])), Alert::DecodeError);
}

/// RFC 7507 section 3: `TLS_FALLBACK_SCSV` with a `client_version` below the server's highest gets a fatal
/// inappropriate_fallback, in a record that carries the client's version; at or above the highest the handshake goes
/// on; protocol_version comes first for a version that is not served.
#[test]
fn a_fallback_retry_below_the_ceiling_is_refused() {
    let exts = ecdhe_exts();
    let hello = |v: u16, scsv: bool| {
        let mut suites = vec![ECDHE_RSA_AES_128];
        if scsv {
            suites.push(FALLBACK_SCSV);
        }
        hello_msg(v, &suites, Some(&exts))
    };
    // TLS 1.0 with the signal, to a server that serves TLS 1.1.
    let (r, out) = offer(&hello(0x0301, true));
    assert!(r.is_err());
    assert_eq!(alert_of(&out), (0x0301, 2, Alert::InappropriateFallback));
    // Without the signal the same hello is served at TLS 1.0.
    let mut s = server(false, Tls10, Tls11);
    s.handle_input(&record(22, 0x0301, &hello(0x0301, false)))
        .unwrap();
    assert_eq!(s.version(), Some(Tls10));
    // With the signal at the server's highest version, and above it (a TLS 1.2 client falling back from TLS 1.3).
    for (v, top, want) in [
        (0x0302, Tls11, Tls11),
        (0x0303, Tls11, Tls11),
        (0x0301, Tls10, Tls10),
    ] {
        let mut s = server(false, Tls10, top);
        s.handle_input(&record(22, 0x0301, &hello(v, true)))
            .unwrap_or_else(|e| panic!("{v:#06x} to a {top:?} server: {e:?}"));
        assert_eq!(s.version(), Some(want));
    }
    // A version that is not served is protocol_version, signal or not.
    let (r, out) = offer_to(server(false, Tls11, Tls11), &hello(0x0301, true));
    assert!(r.is_err());
    assert_eq!(alert_of(&out).2, Alert::ProtocolVersion);
    let (r, out) = offer(&hello(0x0300, true));
    assert!(r.is_err());
    assert_eq!(alert_of(&out).2, Alert::ProtocolVersion);
}

/// RFC 8422 section 5.2 and RFC 4366 section 2.3: `ec_point_formats` is in the `ServerHello` only in answer to a hello
/// that carried it, and a hello without extensions is answered without the extensions field.
#[test]
fn ec_point_formats_is_sent_only_when_the_client_sent_it() {
    let ecdhe = |exts: Option<&[(u16, Vec<u8>)]>| hello_msg(0x0302, &[ECDHE_RSA_AES_128], exts);
    assert_eq!(
        server_hello_extensions(&ecdhe(Some(&ecdhe_exts()))),
        Some(vec![11])
    );
    // supported_groups alone.
    assert_eq!(
        server_hello_extensions(&ecdhe(Some(&[(10, vec![0, 2, 0, 23])]))),
        None
    );
    // No extensions field, and an empty one.
    assert_eq!(server_hello_extensions(&ecdhe(None)), None);
    assert_eq!(server_hello_extensions(&ecdhe(Some(&[]))), None);
    // The renegotiation SCSV is answered (the one exception, RFC 5746 section 3.6), still without point formats.
    assert_eq!(
        server_hello_extensions(&hello_msg(
            0x0302,
            &[ECDHE_RSA_AES_128, RENEGOTIATION_SCSV],
            None
        )),
        Some(vec![0xff01])
    );
    // Not for RSA key transport, even when asked.
    let mut s = server(true, Tls10, Tls11);
    s.handle_input(&record(
        22,
        0x0301,
        &hello_msg(0x0302, &[RSA_AES_128], Some(&ecdhe_exts())),
    ))
    .unwrap();
    let out = s.take_output();
    let sh = &records(&out)[0].2;
    assert_eq!(sh.len(), 4 + 2 + 32 + 1 + 32 + 2 + 1, "no extensions field");
    // A list that is empty or lacks the uncompressed format (RFC 8422 section 5.1.2).
    let formats = |d: &[u8]| ecdhe(Some(&[(10, vec![0, 2, 0, 23]), (11, d.to_vec())]));
    assert_eq!(refused(&formats(&[0])), Alert::DecodeError);
    assert_eq!(refused(&formats(&[1, 1])), Alert::IllegalParameter);
}

// ---- a client end written out: RSA key transport ------------------------------------------------------------------

/// One direction's record protection: AES-128-CBC with HMAC-SHA-1, the IV chained (TLS 1.0) or explicit (TLS 1.1).
struct Half {
    version: LegacyVersion,
    mac_key: Vec<u8>,
    aes: Aes,
    chain: [u8; 16],
    seq: u64,
}

impl Half {
    fn mac(&self, typ: u8, content: &[u8]) -> Vec<u8> {
        let mut m = Hmac::<Sha1>::new(&self.mac_key);
        m.update(&self.seq.to_be_bytes());
        m.update(&[typ]);
        m.update(&self.version.wire().to_be_bytes());
        m.update(&u16::try_from(content.len()).unwrap().to_be_bytes());
        m.update(content);
        m.finalize().as_bytes().to_vec()
    }

    fn seal(&mut self, typ: u8, content: &[u8]) -> Vec<u8> {
        let mut body = content.to_vec();
        body.extend_from_slice(&self.mac(typ, content));
        let pad = 15 - (body.len() % 16);
        body.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad + 1));
        let iv = if self.version == Tls10 {
            self.chain
        } else {
            [0x11; 16]
        };
        tlskit::cbc::encrypt_in_place(&self.aes, &iv, &mut body).unwrap();
        self.chain = body[body.len() - 16..].try_into().unwrap();
        self.seq += 1;
        let mut frag = Vec::new();
        if self.version == Tls11 {
            frag.extend_from_slice(&iv);
        }
        frag.extend_from_slice(&body);
        record(typ, self.version.wire(), &frag)
    }

    fn open(&mut self, typ: u8, frag: &[u8]) -> Vec<u8> {
        let (iv, body): ([u8; 16], &[u8]) = if self.version == Tls10 {
            (self.chain, frag)
        } else {
            (frag[..16].try_into().unwrap(), &frag[16..])
        };
        self.chain = frag[frag.len() - 16..].try_into().unwrap();
        let mut plain = body.to_vec();
        tlskit::cbc::decrypt_in_place(&self.aes, &iv, &mut plain).unwrap();
        let pad = usize::from(*plain.last().unwrap());
        let content = plain[..plain.len() - pad - 1 - 20].to_vec();
        assert_eq!(
            &plain[content.len()..content.len() + 20],
            &self.mac(typ, &content)[..],
            "the MAC of server record {}",
            self.seq
        );
        self.seq += 1;
        content
    }
}

/// A server that has answered an RSA key transport hello, and what the client end knows.
struct Run {
    s: Server,
    version: LegacyVersion,
    hello: Vec<u8>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    transcript: Vec<u8>,
}

/// Sends a hello that says `client_version` and offers RSA key transport to a TLS 1.0 to 1.1 server.
fn start(client_version: u16) -> Run {
    let mut s = server(true, Tls10, Tls11);
    let hello = hello_msg(client_version, &[RSA_AES_128], None);
    s.handle_input(&record(22, 0x0301, &hello)).unwrap();
    let flight: Vec<u8> = records(&s.take_output())
        .into_iter()
        .flat_map(|r| r.2)
        .collect();
    let version = s.version().unwrap();
    assert_eq!(s.cipher_suite().map(|c| c.0), Some(RSA_AES_128));
    let mut transcript = hello.clone();
    transcript.extend_from_slice(&flight);
    Run {
        s,
        version,
        client_random: [7; 32],
        server_random: flight[6..38].try_into().unwrap(),
        hello,
        transcript,
    }
}

/// The `ClientKeyExchange` that carries `block` encrypted to the server's key with correct PKCS #1 padding.
fn encrypted(block: &[u8]) -> Vec<u8> {
    let ps = Rng(0x10).nonzero_bytes(128 - 3 - block.len());
    key_exchange(&rsa_public().encrypt_pkcs1_v15(block, &ps).unwrap())
}

fn key_exchange(ciphertext: &[u8]) -> Vec<u8> {
    let mut body = u16::try_from(ciphertext.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(ciphertext);
    message(16, &body)
}

impl Run {
    /// Sends `cke`, then `ChangeCipherSpec` and a `Finished` computed from `premaster`: the result of the first step
    /// with what the server wrote after it, the result of the second, and the two directions' protection.
    fn finish(&mut self, cke: &[u8], premaster: &[u8]) -> (Result<(), Error>, Vec<u8>, Half, Half) {
        let v = self.version.wire();
        self.s.handle_input(&record(22, v, cke)).unwrap();
        assert!(
            self.s.take_output().is_empty(),
            "nothing is said at the ClientKeyExchange"
        );
        assert!(!self.s.is_closed());
        self.transcript.extend_from_slice(cke);
        let master =
            tls10::derive_master_secret(premaster, &self.client_random, &self.server_random, None);
        let iv_len = if self.version == Tls10 { 16 } else { 0 };
        let mut kb = vec![0u8; 2 * (20 + 16 + iv_len)];
        tls10::prf(
            &master,
            b"key expansion",
            &[&self.server_random, &self.client_random],
            &mut kb,
        );
        let half = |mac: usize, key: usize, iv: usize| Half {
            version: self.version,
            mac_key: kb[mac..mac + 20].to_vec(),
            aes: Aes::new(&kb[key..key + 16]).unwrap(),
            chain: if iv_len == 16 {
                kb[iv..iv + 16].try_into().unwrap()
            } else {
                [0; 16]
            },
            seq: 0,
        };
        let (mut to_server, from_server) = (half(0, 40, 72), half(20, 56, 88));
        let verify = tls10::finished_verify_data(&master, true, &self.transcript);
        let finished = message(20, &verify);
        self.transcript.extend_from_slice(&finished);
        let mut wire = record(20, v, &[1]);
        wire.extend_from_slice(&to_server.seal(22, &finished));
        let r = self.s.handle_input(&wire);
        (r, self.s.take_output(), to_server, from_server)
    }
}

fn premaster(version: [u8; 2]) -> Vec<u8> {
    let mut p = version.to_vec();
    p.extend((0..46).map(|i| 0x40 + i as u8));
    p
}

/// RFC 5246 section 7.4.7.1, the first construction: the premaster secret is `ClientHello.client_version` followed by
/// the last 46 octets of the decrypted block. The version in the block is the one the hello said, not the negotiated
/// one, and what the block says there is never looked at: a client end that derives its keys from that construction
/// completes the handshake whatever it wrote in those two octets.
#[test]
fn the_premaster_secret_is_the_client_version_and_the_decrypted_random() {
    // (the hello's version, the version written into the block)
    for (client_version, in_block) in [
        (0x0302u16, [3u8, 2]),
        (0x0301, [3, 1]),
        // A TLS 1.2 client served at TLS 1.1: the block says 3.3, and the server expects 3.3.
        (0x0303, [3, 3]),
        // Wrong versions in the block: the negotiated one, an older one, garbage.
        (0x0303, [3, 2]),
        (0x0302, [3, 1]),
        (0x0302, [0, 0]),
        (0x0301, [0xff, 0xff]),
    ] {
        let what = format!("hello {client_version:#06x}, block {in_block:?}");
        let mut run = start(client_version);
        let constructed = premaster(client_version.to_be_bytes());
        let (r, out, mut to_server, mut from_server) =
            run.finish(&encrypted(&premaster(in_block)), &constructed);
        r.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(run.s.is_established(), "{what}");
        // The server's ChangeCipherSpec and a Finished that verifies under the same master secret.
        let recs = records(&out);
        assert_eq!((recs[0].0, &recs[0].2[..]), (20, &[1u8][..]), "{what}");
        let finished = from_server.open(22, &recs[1].2);
        let master =
            tls10::derive_master_secret(&constructed, &run.client_random, &run.server_random, None);
        assert_eq!(
            finished[4..],
            tls10::finished_verify_data(&master, false, &run.transcript),
            "{what}"
        );
        // And data flows.
        run.s
            .handle_input(&to_server.seal(23, b"over rsa"))
            .unwrap();
        assert!(matches!(
            run.s.poll_event(),
            Some(tls10::Event::HandshakeComplete)
        ));
        assert!(
            matches!(run.s.poll_event(), Some(tls10::Event::ApplicationData(d)) if d == b"over rsa")
        );
    }
}

/// RFC 5246 section 7.4.7.1: no alert when the premaster secret is defective in any way; the handshake goes on with a
/// premaster secret the client does not have. Every defect looks the same from outside: silence at the
/// `ClientKeyExchange`, then one fatal bad_record_mac at the client's `Finished` record (in this record-level engine
/// the `Finished` arrives under keys the server no longer shares, so it fails in the record layer).
#[test]
fn a_defective_premaster_secret_never_alerts_before_the_finished() {
    let good = premaster([3, 2]);
    let mut short = good.clone();
    short.pop();
    let mut long = good.clone();
    long.push(1);
    let mut wrong_version = good.clone();
    wrong_version[1] = 1;
    let mut no_version = good.clone();
    no_version[0] = 0;
    no_version[1] = 0;
    // A ciphertext that is no encryption at all (its block does not start 00 02), one of the wrong length, none.
    let mut raw = vec![0x55u8; 128];
    raw[0] = 0;
    // Each defect with the premaster secret its client end believes it sent: the block as written when it has 48
    // octets, what it meant to write otherwise.
    let defects: Vec<(&str, Vec<u8>, &[u8])> = vec![
        (
            "version 3.1 in the block",
            encrypted(&wrong_version),
            &wrong_version,
        ),
        (
            "version 0.0 in the block",
            encrypted(&no_version),
            &no_version,
        ),
        ("47 octets", encrypted(&short), &good),
        ("49 octets", encrypted(&long), &good),
        ("an empty block", encrypted(&[]), &good),
        ("no PKCS #1 block", key_exchange(&raw), &good),
        ("a short ciphertext", key_exchange(&[1; 16]), &good),
        ("an empty ciphertext", key_exchange(&[]), &good),
    ];
    let mut outcomes = Vec::new();
    for (what, cke, believed) in &defects {
        let mut run = start(0x0302);
        let (r, out, _, _) = run.finish(cke, believed);
        assert_eq!(r, Err(Error::Alert(Alert::BadRecordMac)), "{what}");
        assert_eq!(alert_of(&out), (0x0302, 2, Alert::BadRecordMac), "{what}");
        assert!(run.s.is_closed(), "{what}");
        assert!(run.s.session().is_none(), "{what}");
        outcomes.push((r, out));
    }
    assert!(
        outcomes.windows(2).all(|w| w[0] == w[1]),
        "every defect ends the same way"
    );
    // The control: the same client end with a sound block is served.
    let mut run = start(0x0302);
    let (r, _, _, _) = run.finish(&encrypted(&good), &good);
    r.unwrap();
    assert!(run.s.is_established());
}

// ---- renegotiation ------------------------------------------------------------------------------------------------

/// RFC 4346 section 7.2.2: the server answers a `ClientHello` after the handshake with the warning no_renegotiation. A
/// client that goes on asking is cut off, so one record full of hellos cannot make the server write an alert for each.
#[test]
fn a_second_renegotiation_attempt_is_fatal() {
    for client_version in [0x0301u16, 0x0302] {
        let mut run = start(client_version);
        let pms = premaster(client_version.to_be_bytes());
        let (r, out, mut to_server, mut from_server) = run.finish(&encrypted(&pms), &pms);
        r.unwrap();
        from_server.open(22, &records(&out)[1].2);
        let hello = run.hello.clone();

        // Once: a warning, and the connection goes on.
        run.s.handle_input(&to_server.seal(22, &hello)).unwrap();
        let out = run.s.take_output();
        let recs = records(&out);
        assert_eq!(recs.len(), 1);
        assert_eq!(
            from_server.open(21, &recs[0].2),
            [1, 100],
            "no_renegotiation"
        );
        assert!(run.s.is_established());
        run.s
            .handle_input(&to_server.seal(23, b"still here"))
            .unwrap();

        // Twice: the end, with one alert however many hellos the record holds.
        let many = hello.repeat(16_000 / hello.len());
        assert!(run.s.handle_input(&to_server.seal(22, &many)).is_err());
        let out = run.s.take_output();
        let recs = records(&out);
        assert_eq!(recs.len(), 1, "one alert, not one per hello");
        assert_eq!(
            from_server.open(21, &recs[0].2),
            [2, Alert::UnexpectedMessage.to_u8()]
        );
        assert!(run.s.is_closed());
    }
}

/// A record full of hellos as the first renegotiation attempt: one warning, then the end.
#[test]
fn a_record_of_hellos_is_answered_once() {
    let mut run = start(0x0302);
    let pms = premaster([3, 2]);
    let (r, out, mut to_server, mut from_server) = run.finish(&encrypted(&pms), &pms);
    r.unwrap();
    from_server.open(22, &records(&out)[1].2);
    let many = run.hello.repeat(16_000 / run.hello.len());
    assert!(run.s.handle_input(&to_server.seal(22, &many)).is_err());
    let out = run.s.take_output();
    let recs = records(&out);
    assert_eq!(recs.len(), 2, "the warning and the fatal alert");
    assert_eq!(from_server.open(21, &recs[0].2), [1, 100]);
    assert_eq!(
        from_server.open(21, &recs[1].2),
        [2, Alert::UnexpectedMessage.to_u8()]
    );
}

// ---- damage -------------------------------------------------------------------------------------------------------

/// Every octet of a first flight damaged in turn, and cut at every length: an error or a wait, never a panic.
#[test]
fn a_damaged_first_flight_never_panics() {
    let mut exts = ecdhe_exts();
    exts.push((0xff01, vec![0]));
    exts.push((23, vec![]));
    let hello = hello_msg(
        0x0302,
        &[ECDHE_RSA_AES_128, RSA_AES_128, FALLBACK_SCSV],
        Some(&exts),
    );
    let mut wire: Vec<u8> = hello
        .chunks(40)
        .flat_map(|c| record(22, 0x0301, c))
        .collect();
    wire.extend(record(22, 0x0302, &key_exchange(&[9; 128])));
    wire.extend(record(20, 0x0302, &[1]));
    wire.extend(record(22, 0x0302, &[0; 48]));
    let run = |octets: &[u8], rsa_kx: bool| {
        let mut s = server(rsa_kx, Tls10, Tls11);
        for p in octets.chunks(11) {
            if s.handle_input(p).is_err() {
                break;
            }
        }
        let _ = s.take_output();
        while s.poll_event().is_some() {}
    };
    // The server with RSA key transport and the one without take turns: every run that gets as far as a signature or
    // a decryption pays for it.
    for i in 0..wire.len() {
        for v in [0, 0xff, wire[i].wrapping_add(1)] {
            let mut bad = wire.clone();
            bad[i] = v;
            run(&bad, i % 2 == 0);
        }
        run(&wire[..i], i % 2 == 1);
    }
}
