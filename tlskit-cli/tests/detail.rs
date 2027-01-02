//! The handshake detail of `connect` and `cert HOST:PORT`: the server's extensions by name and code point, the
//! stapled OCSP response, signed certificate timestamps, the request for a client certificate, `supported_groups`, a
//! HelloRetryRequest, session ticket facts, and the order of the chain. The peers are servers built in the test from
//! this workspace's own engines and `tlskit listen`. No third-party peer is involved, and the SCTs and the OCSP
//! response are test octets built from the structure definitions (RFC 6962 section 3.2, RFC 6960 section 4.2.1), not
//! real ones: those that are verified are signed here (see "signed fixtures").

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::type_complexity
)]

mod support;

use std::net::TcpListener;

use support::{HANG, HANG_SECS, J, Listener, data, json_lines, run};
use tlskit::auth::{Authenticator, ClientAuth, ClientAuthConfig, ServerAuth, Verdict};
use tlskit::signer::EcdsaSigner;
use tlskit::tls12_msg::CipherSuite as Suite12;
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls13::{ExtraSecrets, NamedGroup};
use tlskit::tls13_server::{
    Server as Server13, ServerConfig as ServerConfig13, ServerCredential, ServerExtension,
};
use tlskit::tls13_server_resume::{Resumption13, TicketKey};
use tlskit_cli::detail::{self, Order};
use tlskit_cli::sct::{self, Entry};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::tcp::TcpDriver;

// ---- building blocks -------------------------------------------------------------------------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match body.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(body);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

/// A DER `Name` with one common name.
fn name(cn: &[u8]) -> Vec<u8> {
    let atv = tlv(
        0x30,
        &cat(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, cn)]),
    );
    tlv(0x30, &tlv(0x31, &atv))
}

fn fixture_chain(file: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(data(file)).unwrap();
    tlskit_cli::certs::load_chain(&text).unwrap()
}

/// A certificate over the key of the P-256 fixture, so a server that signs with that key passes the one check
/// `cert` makes. `sct_list` is embedded as the extension 1.3.6.1.4.1.11129.2.4.2 (RFC 6962 section 3.3).
fn cert(subject: &str, issuer: &str, sct_list: Option<&[u8]>) -> Vec<u8> {
    let sigalg = tlv(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let time = tlv(0x17, b"250101000000Z");
    let validity = tlv(0x30, &cat(&[&time, &time]));
    let spki = tlskit_pki::spki::spki_of_certificate(&fixture_chain("p256.crt.pem")[0])
        .unwrap()
        .to_vec();
    let mut tbs = cat(&[
        &[0xa0, 0x03, 0x02, 0x01, 0x02],
        &[0x02, 0x01, 0x01],
        &sigalg,
        &name(issuer.as_bytes()),
        &validity,
        &name(subject.as_bytes()),
        &spki,
    ]);
    if let Some(list) = sct_list {
        // 11129 is 86 * 128 + 121: the base-128 digits 0xd6 0x79.
        let oid = [
            0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02,
        ];
        let ext = tlv(0x30, &cat(&[&oid, &tlv(0x04, &tlv(0x04, list))]));
        tbs.extend(tlv(0xa3, &tlv(0x30, &ext)));
    }
    tlv(
        0x30,
        &cat(&[&tlv(0x30, &tbs), &sigalg, &[0x03, 0x02, 0x00, 0x00]]),
    )
}

fn signer() -> EcdsaSigner {
    let text = std::fs::read_to_string(data("p256.pk8.pem")).unwrap();
    match tlskit_pki::key::from_pem(&text).unwrap() {
        tlskit_pki::key::PrivateKey::P256(k) => EcdsaSigner::p256(k),
        _ => panic!("not a P-256 key"),
    }
}

/// A version 1 SCT (RFC 6962 section 3.2): version, log id, timestamp, no extensions, the algorithm pair and a
/// signature of `sig_len` octets.
fn sct_v1(log: u8, timestamp_ms: u64, hash: u8, signature: u8, sig_len: usize) -> Vec<u8> {
    let mut v = vec![0];
    v.extend([log; 32]);
    v.extend(timestamp_ms.to_be_bytes());
    v.extend([0, 0, hash, signature]);
    v.extend((sig_len as u16).to_be_bytes());
    v.extend(vec![0x5a; sig_len]);
    v
}

fn sct_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for i in items {
        body.extend((i.len() as u16).to_be_bytes());
        body.extend(i);
    }
    let mut v = (body.len() as u16).to_be_bytes().to_vec();
    v.extend(body);
    v
}

/// 2026-12-04T20:28:36.007Z in milliseconds (the test of `tlskit_pki::facts` checks the rendering against x509kit's
/// day count).
const T1: u64 = 1_796_416_116_007;
const T1_TEXT: &str = "2026-12-04T20:28:36.007Z";
const OCSP: &[u8] = b"\x30\x03\x0a\x01\x00 not a real OCSP response, only octets to carry";

fn hex(b: &[u8]) -> String {
    tlskit_cli::names::hex(b)
}

struct Any;

impl Authenticator for Any {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
    fn authenticate_client(&mut self, _: &ClientAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
}

/// What a test server saw of one client.
#[derive(Clone, Debug, Default, PartialEq)]
struct Asked {
    completed: bool,
    ocsp: bool,
    sct: bool,
}

/// Serves `connections` connections, each with a fresh engine from `make`, until the client closes; `look` reads the
/// engine after the handshake.
fn serve<E: StreamEngine + 'static>(
    connections: usize,
    make: impl Fn() -> E + Send + 'static,
    look: fn(&E) -> Asked,
) -> (String, std::thread::JoinHandle<Vec<Asked>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().to_string();
    let t = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..connections {
            let (s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(HANG)).unwrap();
            let mut d = TcpDriver::new(make(), s, MonotonicClock::new()).unwrap();
            if d.handshake(HANG).is_err() {
                seen.push(Asked::default());
                continue;
            }
            seen.push(look(d.engine()));
            // Until the client's close_notify (or the end of the stream).
            while let Ok(Some(_)) = d.recv(HANG) {}
        }
        seen
    });
    (target, t)
}

fn look13(s: &Server13<EcdsaSigner>) -> Asked {
    Asked {
        completed: true,
        ocsp: s.handshake().status_request_offered(),
        sct: s
            .handshake()
            .client_extensions()
            .iter()
            .any(|(t, _)| *t == 18),
    }
}

fn look12(_: &Server12) -> Asked {
    Asked {
        completed: true,
        ..Asked::default()
    }
}

/// The chain of the "everything" servers: a leaf with one embedded SCT, issued by a self-issued CA.
fn chain() -> Vec<Vec<u8>> {
    let embedded = sct_list(&[sct_v1(0xee, T1, 4, 3, 71)]);
    vec![cert("leaf", "ca", Some(&embedded)), cert("ca", "ca", None)]
}

fn extension_scts() -> Vec<u8> {
    sct_list(&[sct_v1(0xa1, T1, 4, 3, 70), sct_v1(0xb2, T1 + 1, 4, 1, 256)])
}

fn request_with(cas: Vec<Vec<u8>>) -> ClientAuthConfig {
    let mut r = ClientAuthConfig::optional();
    r.certificate_authorities = cas;
    r
}

/// A TLS 1.3 server that shows everything at once: a HelloRetryRequest with a cookie (it takes secp256r1 only), a
/// staple, SCTs in the leaf's entry, a request for a client certificate naming two CAs, and two tickets.
fn everything13(chain: Vec<Vec<u8>>, cas: Vec<Vec<u8>>, scts: Vec<u8>) -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13::default()
        .with_groups(vec![NamedGroup::SECP256R1])
        .with_retry_cookie(Some(b"0123456789".to_vec()))
        .with_client_auth(Some(request_with(cas)));
    let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
    let credential = ServerCredential::new(chain, signer())
        .with_ocsp_response(OCSP.to_vec())
        .with_signed_certificate_timestamps(scts);
    let mut resumption = Resumption13::new(TicketKey::new([7; 32]), tlskit_io::random::boxed());
    resumption.tickets = 2;
    resumption.lifetime_secs = 7200;
    Server13::new_with_credentials(cfg, inputs, ExtraSecrets::default(), vec![credential])
        .unwrap()
        .with_client_authenticator(Box::new(Any))
        .with_resumption(resumption)
        .unwrap()
}

fn two_cas() -> Vec<Vec<u8>> {
    vec![name(b"Client CA"), name(b"Other CA")]
}

fn event<'a>(lines: &'a [J], name: &str) -> &'a J {
    lines
        .iter()
        .find(|j| j.get("event").and_then(J::str) == Some(name))
        .unwrap_or_else(|| panic!("no {name} event"))
}

fn arr(j: &J) -> &[J] {
    match j {
        J::Arr(a) => a,
        other => panic!("not an array: {other:?}"),
    }
}

fn names_of(j: &J) -> Vec<String> {
    arr(j)
        .iter()
        .map(|e| e.get("name").and_then(J::str).unwrap().to_owned())
        .collect()
}

fn s<'a>(j: &'a J, path: &[&str]) -> &'a J {
    path.iter().fold(j, |j, k| {
        j.get(k).unwrap_or_else(|| panic!("no member {k}"))
    })
}

fn line<'a>(text: &'a str, label: &str) -> &'a str {
    text.lines()
        .find(|l| l.trim_start().starts_with(label))
        .unwrap_or_else(|| panic!("no line that starts with `{label}` in:\n{text}"))
}

// ---- the decoders ----------------------------------------------------------------------------------------------

#[test]
fn an_sct_list_is_decoded_entry_by_entry_and_its_bounds_hold() {
    let list = sct_list(&[
        sct_v1(0xa1, T1, 4, 3, 70),
        // A version this tool does not know is skipped, not an error (RFC 6962 section 3.3).
        vec![9, 1, 2, 3],
        // Version 1, but cut short.
        sct_v1(0xc3, 5, 4, 3, 8)[..40].to_vec(),
        // Version 1 with an octet after the signature.
        cat(&[&sct_v1(0xd4, 5, 4, 3, 8), &[0]]),
        sct_v1(0xb2, u64::MAX, 6, 1, 0),
    ]);
    let l = sct::parse_list(&list).unwrap();
    assert_eq!(l.total, 5);
    let Entry::V1(first) = &l.entries[0] else {
        panic!("{:?}", l.entries[0])
    };
    assert_eq!(first.log_id, [0xa1; 32]);
    assert_eq!(first.timestamp_ms, T1);
    assert_eq!((first.hash, first.signature), (4, 3));
    assert_eq!(first.signature_len, 70);
    assert_eq!(first.extensions_len, 0);
    assert_eq!(first.algorithm_text(), "ecdsa+sha256 (0x0403)");
    assert_eq!(first.algorithm_id(), 0x0403);
    assert_eq!(l.entries[1], Entry::UnknownVersion(9, 4));
    assert_eq!(l.entries[2], Entry::Malformed(40, "truncated"));
    assert_eq!(
        l.entries[3],
        Entry::Malformed(1 + 32 + 8 + 2 + 2 + 2 + 8 + 1, "octets after the signature")
    );
    let Entry::V1(last) = &l.entries[4] else {
        panic!("{:?}", l.entries[4])
    };
    assert_eq!(last.timestamp_ms, u64::MAX);
    assert_eq!(last.algorithm_text(), "rsa+sha512 (0x0601)");
    // An algorithm octet without a name is shown as a number, never guessed.
    let odd = sct::parse_list(&sct_list(&[sct_v1(1, 1, 0x7f, 0x80, 1)])).unwrap();
    let Entry::V1(o) = &odd.entries[0] else {
        panic!()
    };
    assert_eq!(o.algorithm_text(), "unknown(128)+unknown(127) (0x7f80)");
    // The framing of the list itself is strict.
    for (bad, why) in [
        (vec![], "the list is truncated"),
        (vec![0], "the list is truncated"),
        (vec![0, 0], "the list is empty"),
        (vec![0, 3, 0, 1], "the list is truncated"),
        (vec![0, 2, 0, 0], "an entry is empty"),
        (vec![0, 3, 0, 5, 1], "an entry is truncated"),
        (vec![0, 3, 0, 1, 9, 0], "octets after the list"),
        (vec![0, 1, 0], "an entry is truncated"),
    ] {
        assert_eq!(sct::parse_list(&bad), Err(why), "{bad:?}");
    }
    // More entries than are kept: all are counted, 32 are shown.
    let many = sct_list(&vec![vec![9u8]; 100]);
    let l = sct::parse_list(&many).unwrap();
    assert_eq!((l.total, l.entries.len()), (100, sct::MAX_ENTRIES));
}

#[test]
fn the_order_of_a_chain_is_judged_by_name_and_says_so() {
    let leaf = cert("leaf", "inter", None);
    let inter = cert("inter", "root", None);
    let root = cert("root", "root", None);
    let stray = cert("stray", "elsewhere", None);
    let facts =
        |c: &[&Vec<u8>]| detail::chain_facts(&c.iter().map(|d| (*d).clone()).collect::<Vec<_>>());
    let ok = facts(&[&leaf, &inter, &root]);
    assert_eq!(
        (ok.order, ok.first_break, ok.self_issued),
        (Order::Ok, None, Some(2))
    );
    assert_eq!(ok.root_word(), "yes");
    // The root left out: still in order, and no root was sent.
    let no_root = facts(&[&leaf, &inter]);
    assert_eq!((no_root.order, no_root.self_issued), (Order::Ok, None));
    assert_eq!(no_root.root_word(), "no");
    // The same certificates in another order.
    let swapped = facts(&[&leaf, &root, &inter]);
    assert_eq!(
        (swapped.order, swapped.first_break, swapped.off_path),
        (Order::OutOfOrder, Some(0), 0)
    );
    assert_eq!(swapped.self_issued, Some(1));
    // A certificate that is not on the path.
    let extra = facts(&[&leaf, &stray, &inter]);
    assert_eq!(
        (extra.order, extra.first_break, extra.off_path),
        (Order::Unlinked, Some(0), 1)
    );
    // A missing link: the leaf's issuer is not there at all.
    let gap = facts(&[&leaf, &root]);
    assert_eq!((gap.order, gap.off_path), (Order::Unlinked, 1));
    // A second copy of the root is not on the path: the path ends at the first self-issued certificate.
    let leaf_of_root = cert("leaf", "root", None);
    let twice = facts(&[&leaf_of_root, &stray, &root, &root]);
    assert_eq!((twice.order, twice.off_path), (Order::Unlinked, 2));
    // One certificate; nothing; something unreadable; too many.
    assert_eq!(facts(&[&leaf]).order, Order::Ok);
    assert_eq!(facts(&[&root]).root_word(), "yes");
    assert_eq!(facts(&[]).order, Order::Unknown);
    let junk = b"junk".to_vec();
    let unreadable = facts(&[&leaf, &junk]);
    assert_eq!(unreadable.order, Order::Unknown);
    assert_eq!(unreadable.root_word(), "unknown");
    assert!(unreadable.why_unknown.unwrap().contains("[1]"));
    let many: Vec<&Vec<u8>> = std::iter::repeat_n(&root, detail::MAX_CHAIN + 1).collect();
    assert_eq!(facts(&many).order, Order::Unknown);
    // Every line that states an order says what it rests on.
    for f in [&ok, &swapped, &extra] {
        let lines = f.lines(3);
        assert!(lines[0].contains("by name only"), "{lines:?}");
        assert!(
            lines[0].contains("no certificate signature was checked"),
            "{lines:?}"
        );
    }
    assert!(ok.lines(3)[1].contains("NOT checked"));
    assert!(swapped.lines(3)[0].contains("NOT in order: [0] is not issued by [1]"));
}

// ---- cert HOST:PORT --------------------------------------------------------------------------------------------

#[test]
fn cert_of_a_tls13_server_reports_everything_it_sent_and_claims_nothing() {
    let (target, server) = serve(
        4,
        || everything13(chain(), two_cas(), extension_scts()),
        look13,
    );
    let r = run(&["cert", &target, "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let out = &r.stdout;
    assert!(
        out.contains("handshake detail (as received; nothing in this block is a trust decision)")
    );
    // Extensions by name and code point, with their lengths; secp256r1 has a 65 octet share.
    let sh = line(out, "ServerHello extensions");
    assert!(
        sh.contains("key_share(51) [69]") && sh.contains("supported_versions(43) [2]"),
        "{sh}"
    );
    assert!(line(out, "EncryptedExtensions").contains("none"));
    let hrr = line(out, "HelloRetryRequest");
    assert!(
        hrr.contains("yes: the server asked for a key share of secp256r1 (0x0017), with a cookie of 10 octets"),
        "{hrr}"
    );
    assert!(
        hrr.contains("cookie(44) [12]") && hrr.contains("key_share(51) [2]"),
        "{hrr}"
    );
    assert!(line(out, "key share group").ends_with("secp256r1 (0x0017)"));
    assert!(line(out, "server supported_groups").ends_with("not sent"));
    assert!(line(out, "record size limit").contains("none negotiated"));
    // The staple: octets and a hash, and three statements about what was not done.
    let staple = line(out, "OCSP staple");
    assert!(
        staple.contains(&format!(
            "for certificate [0]: {} octets, sha256 ",
            OCSP.len()
        )),
        "{staple}"
    );
    assert!(out.contains("NOT decoded: not a well-formed OCSPResponse"));
    assert!(out.contains("signature NOT verified; binding to the certificate NOT verified"));
    assert!(OCSP.len() > 32);
    assert!(out.contains(&format!(
        "der {}... (--show ocsp-staple prints all of it)",
        hex(&OCSP[..32])
    )));
    for word in [
        "good",
        "revoked",
        "responder:",
        "this update",
        "next update",
    ] {
        assert!(!out.contains(word), "the report claims `{word}`:\n{out}");
    }
    // The timestamps of the extension and of the certificate, apart, each marked as not verified.
    let ext = line(out, "SCTs (TLS extension)");
    assert!(
        ext.contains("2 for certificate [0], signatures NOT verified"),
        "{ext}"
    );
    assert!(out.contains(&format!(
        "v1  log {}  {T1_TEXT}  ecdsa+sha256 (0x0403)",
        "a1".repeat(32)
    )));
    assert!(out.contains(&format!(
        "v1  log {}  2026-12-04T20:28:36.008Z  rsa+sha256 (0x0401)",
        "b2".repeat(32)
    )));
    let emb = line(out, "SCTs (in certificate)");
    assert!(
        emb.contains("1 for certificate [0], signatures NOT verified"),
        "{emb}"
    );
    assert!(out.contains(&format!("v1  log {}  {T1_TEXT}", "ee".repeat(32))));
    // The request for a client certificate.
    assert!(line(out, "client certificate request").contains("yes"));
    let schemes = line(out, "signature schemes");
    assert!(
        schemes.contains("ecdsa_secp256r1_sha256 (0x0403)"),
        "{schemes}"
    );
    assert!(
        !schemes.contains("rsa_pkcs1_sha256"),
        "TLS 1.3 drops PKCS#1: {schemes}"
    );
    assert!(line(out, "acceptable CAs").ends_with("2 named"));
    assert!(out.contains("          CN=Client CA\n") && out.contains("          CN=Other CA\n"));
    // The chain.
    assert!(
        line(out, "chain order")
            .contains("ok: each certificate is issued by the next (by name only")
    );
    assert!(line(out, "root certificate").contains("sent: [1] is self-issued"));
    // The tickets: how many and their facts.
    let tickets = line(out, "session tickets");
    assert!(
        tickets.contains(
            "2 received within 250 ms of the handshake: lifetime 7200 s, no early data, ticket "
        ),
        "{tickets}"
    );
    assert!(tickets.contains("the tickets themselves are not shown"));

    // The same as JSON.
    let r = run(&["cert", &target, "--json", "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let d = s(event(&lines, "observation"), &["detail"]);
    assert_eq!(names_of(s(d, &["server_hello_extensions"])).len(), 2);
    assert!(names_of(s(d, &["server_hello_extensions"])).contains(&"key_share".to_owned()));
    let share = arr(s(d, &["server_hello_extensions"]))
        .iter()
        .find(|e| e.get("type").and_then(J::num) == Some(51.0))
        .unwrap();
    assert_eq!(share.get("bytes").and_then(J::num), Some(69.0));
    assert!(
        share
            .get("data")
            .and_then(J::str)
            .unwrap()
            .starts_with("00170041")
    );
    assert_eq!(arr(s(d, &["encrypted_extensions"])).len(), 0);
    assert_eq!(
        s(d, &["hello_retry_request", "group", "name"]).str(),
        Some("secp256r1")
    );
    assert_eq!(
        s(d, &["hello_retry_request", "group", "id"]).num(),
        Some(23.0)
    );
    assert_eq!(
        s(d, &["hello_retry_request", "cookie_bytes"]).num(),
        Some(10.0)
    );
    assert_eq!(s(d, &["key_share_group", "id"]).num(), Some(23.0));
    assert_eq!(s(d, &["server_supported_groups"]), &J::Null);
    assert_eq!(s(d, &["record_size_limit", "offered"]), &J::Bool(false));
    assert_eq!(s(d, &["record_size_limit", "negotiated"]), &J::Null);
    assert_eq!(s(d, &["ocsp", "asked"]), &J::Bool(true));
    let staple = &arr(s(d, &["ocsp", "stapled"]))[0];
    assert_eq!(staple.get("der").and_then(J::str), Some(hex(OCSP).as_str()));
    assert_eq!(staple.get("decoded"), Some(&J::Bool(false)));
    assert_eq!(
        staple.get("signature").and_then(J::str),
        Some("not_verified")
    );
    assert_eq!(staple.get("binding").and_then(J::str), Some("not_verified"));
    assert_eq!(s(d, &["scts", "asked"]), &J::Bool(true));
    assert_eq!(s(d, &["scts", "verified"]), &J::Bool(false));
    assert_eq!(s(d, &["scts", "from_extension_count"]).num(), Some(2.0));
    let from_ext = arr(s(d, &["scts", "from_extension"]));
    assert_eq!(
        from_ext[0].get("log_id").and_then(J::str),
        Some("a1".repeat(32).as_str())
    );
    assert_eq!(from_ext[0].get("timestamp").and_then(J::str), Some(T1_TEXT));
    assert_eq!(
        from_ext[0].get("timestamp_ms").and_then(J::num),
        Some(T1 as f64)
    );
    assert_eq!(
        from_ext[0].get("signature_algorithm_id").and_then(J::num),
        Some(1027.0)
    );
    assert_eq!(from_ext[0].get("verified"), Some(&J::Bool(false)));
    assert_eq!(
        from_ext[1].get("signature_bytes").and_then(J::num),
        Some(256.0)
    );
    let from_cert = arr(s(d, &["scts", "from_certificate"]));
    assert_eq!(from_cert.len(), 1);
    assert_eq!(
        from_cert[0].get("source").and_then(J::str),
        Some("certificate")
    );
    assert_eq!(
        from_cert[0].get("log_id").and_then(J::str),
        Some("ee".repeat(32).as_str())
    );
    let cas = arr(s(d, &["certificate_request", "certificate_authorities"]));
    assert_eq!(cas[0].get("name").and_then(J::str), Some("CN=Client CA"));
    assert_eq!(
        cas[1].get("der").and_then(J::str),
        Some(hex(&name(b"Other CA")).as_str())
    );
    assert!(
        names_of(s(d, &["certificate_request", "signature_schemes"]))
            .contains(&"ecdsa_secp256r1_sha256".to_owned())
    );
    assert_eq!(s(d, &["chain_order", "order"]).str(), Some("ok"));
    assert_eq!(s(d, &["chain_order", "checked"]).str(), Some("names_only"));
    assert_eq!(
        s(d, &["chain_order", "signatures_verified"]),
        &J::Bool(false)
    );
    assert_eq!(s(d, &["chain_order", "root_sent"]).str(), Some("yes"));
    assert_eq!(s(d, &["chain_order", "self_issued"]).num(), Some(1.0));
    let t = event(&lines, "observation");
    assert_eq!(s(t, &["tickets", "count"]).num(), Some(2.0));
    assert_eq!(s(t, &["tickets", "waited_ms"]).num(), Some(250.0));
    let first = &arr(s(t, &["tickets", "list"]))[0];
    assert_eq!(first.get("lifetime_seconds").and_then(J::num), Some(7200.0));
    assert_eq!(first.get("early_data_limit"), Some(&J::Null));
    // A ticket is a member-free fact here: only these three keys, so no ticket octets.
    let J::Obj(members) = first else { panic!() };
    let keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["lifetime_seconds", "early_data_limit", "bytes"]);

    // One value each, for a script.
    let r = run(
        &[
            "cert",
            &target,
            "--timeout",
            HANG_SECS,
            "--show",
            "server-extensions,ocsp-staple,sct-count,scts,client-cert-requested,client-cert-sigalgs,client-cert-types,server-groups,tickets,ticket-lifetime,early-data-limit,hello-retry,record-size-limit,chain-order,root-sent",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let v: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(v.len(), 15, "{:?}", r.stdout);
    // In the order sent, the HelloRetryRequest first, each name once.
    assert_eq!(v[0], "key_share(51),cookie(44),supported_versions(43)");
    assert_eq!(v[1], hex(OCSP));
    assert_eq!(v[2], "3");
    let items: Vec<&str> = v[3].split(',').collect();
    assert_eq!(
        items,
        [
            format!("tls_extension:0:{}:{T1_TEXT}:0x0403", "a1".repeat(32)),
            format!(
                "tls_extension:0:{}:2026-12-04T20:28:36.008Z:0x0401",
                "b2".repeat(32)
            ),
            format!("certificate:0:{}:{T1_TEXT}:0x0403", "ee".repeat(32)),
        ]
    );
    assert_eq!(v[4], "yes");
    assert!(
        v[5].starts_with("ecdsa_secp256r1_sha256,ecdsa_secp384r1_sha384,"),
        "{}",
        v[5]
    );
    assert_eq!(v[6], "", "TLS 1.3 has no certificate types");
    assert_eq!(v[7], "", "no supported_groups was sent");
    assert_eq!(&v[8..], ["2", "7200", "", "yes", "", "ok", "yes"]);

    // The wait for tickets ends shortly after they arrive, not when the allowance runs out.
    let started = std::time::Instant::now();
    let r = run(
        &[
            "cert",
            &target,
            "--timeout",
            HANG_SECS,
            "--ticket-wait",
            "60000",
            "--show",
            "tickets",
        ],
        None,
    );
    assert_eq!((r.code, r.stdout.as_str()), (0, "2\n"), "{}", r.stderr);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "the run waited out its allowance: {:?}",
        started.elapsed()
    );
    // Every run asked for the staple and the timestamps: `cert` does by default.
    let seen = server.join().unwrap();
    assert_eq!(
        seen,
        vec![
            Asked {
                completed: true,
                ocsp: true,
                sct: true
            };
            4
        ]
    );
}

#[test]
fn the_staple_and_the_timestamps_are_asked_for_by_cert_and_only_on_request_by_connect() {
    let (target, server) = serve(
        6,
        || everything13(fixture_chain("p256.crt.pem"), Vec::new(), extension_scts()),
        look13,
    );
    let quiet = |args: &[&str]| {
        let mut a = args.to_vec();
        a.extend([target.as_str(), "--timeout", HANG_SECS]);
        let r = run(&a, None);
        assert_eq!(r.code, 0, "{args:?}: {}", r.stderr);
        r
    };
    // cert: asked by default.
    quiet(&["cert"]);
    // cert --no-ocsp --no-sct: neither, and the report says they were not asked for.
    let r = quiet(&["cert", "--no-ocsp", "--no-sct"]);
    assert!(line(&r.stdout, "OCSP staple").contains("not asked for (no status_request was sent)"));
    assert!(
        line(&r.stdout, "SCTs (TLS extension)")
            .contains("not asked for (no signed_certificate_timestamp was sent)")
    );
    // One of the two.
    let r = quiet(&["cert", "--no-sct"]);
    assert!(line(&r.stdout, "OCSP staple").contains("for certificate [0]"));
    // connect: not asked by default...
    let r = quiet(&["connect", "--insecure", "--send", "x", "--no-wait"]);
    assert!(line(&r.stderr, "OCSP staple").contains("not asked for"));
    assert!(line(&r.stderr, "SCTs (TLS extension)").contains("not asked for"));
    // ... and asked with the flags.
    let r = quiet(&[
        "connect",
        "--insecure",
        "--send",
        "x",
        "--no-wait",
        "--ocsp",
        "--sct",
    ]);
    assert!(line(&r.stderr, "SCTs (TLS extension)").contains("2 for certificate [0]"));
    // expiry looks at dates only and asks for neither.
    let r = run(&["expiry", &target, "--timeout", HANG_SECS], None);
    assert!(r.code == 0 || r.code == 6, "{}", r.stderr);
    let on = |ocsp, sct| Asked {
        completed: true,
        ocsp,
        sct,
    };
    assert_eq!(
        server.join().unwrap(),
        [
            on(true, true),
            on(false, false),
            on(true, false),
            on(false, false),
            on(true, true),
            on(false, false)
        ]
    );
    // Contradicting flags are a usage error before any connection.
    for pair in [["--ocsp", "--no-ocsp"], ["--sct", "--no-sct"]] {
        let r = run(&["cert", "127.0.0.1:1", pair[0], pair[1]], None);
        assert_eq!(r.code, 2, "{pair:?}: {}", r.stderr);
        assert!(r.stderr.contains("exclude each other"), "{}", r.stderr);
    }
    let r = run(&["cert", "127.0.0.1:1", "--ticket-wait", "60001"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    // They are flags of a connection: a file has none.
    let r = run(&["cert", &data("p256.crt.pem"), "--no-sct"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
}

#[test]
fn a_server_that_prefers_another_group_and_sends_nothing_else_is_reported_as_such() {
    // secp384r1 first, x25519 accepted: the handshake uses the client's x25519 share and EncryptedExtensions lists
    // the server's groups (RFC 9846 section 4.3.7).
    let make = || {
        let mut cfg = ServerConfig13::default()
            .with_groups(vec![NamedGroup::SECP384R1, NamedGroup::X25519])
            .with_certificate_chain(fixture_chain("p256.crt.pem"));
        cfg.extensions.push(ServerExtension::SupportedGroups);
        let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
        Server13::new(cfg, inputs, signer()).unwrap()
    };
    let (target, server) = serve(3, make, look13);
    let r = run(
        &[
            "cert",
            &target,
            "--timeout",
            HANG_SECS,
            "--ticket-wait",
            "0",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let out = &r.stdout;
    assert!(line(out, "server supported_groups").ends_with("secp384r1 (0x0018), x25519 (0x001d)"));
    assert!(line(out, "EncryptedExtensions").contains("supported_groups(10) [6]"));
    assert!(line(out, "HelloRetryRequest").ends_with("no"));
    assert!(line(out, "key share group").ends_with("x25519 (0x001d)"));
    assert!(line(out, "OCSP staple").contains("asked for (status_request); none stapled"));
    assert!(
        line(out, "SCTs (TLS extension)")
            .contains("asked for (signed_certificate_timestamp); none sent")
    );
    assert!(line(out, "SCTs (in certificate)").ends_with("none embedded"));
    assert!(line(out, "client certificate request").ends_with("none"));
    // --ticket-wait 0 does not wait, and says nothing about a wait.
    let tickets = line(out, "session tickets");
    assert!(
        tickets.contains("none received (a TLS 1.3 server sends them after the handshake"),
        "{tickets}"
    );
    let r = run(
        &[
            "cert",
            &target,
            "--timeout",
            HANG_SECS,
            "--show",
            "server-groups,hello-retry,client-cert-requested,tickets,ticket-lifetime,sct-count,ocsp-staple,root-sent",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout.lines().collect::<Vec<_>>(),
        ["secp384r1,x25519", "no", "no", "0", "", "0", "", "yes"]
    );
    let r = run(&["cert", &target, "--json", "--timeout", HANG_SECS], None);
    let lines = json_lines(&r.stdout);
    let d = s(event(&lines, "observation"), &["detail"]);
    assert_eq!(
        names_of(s(d, &["server_supported_groups"])),
        ["secp384r1", "x25519"]
    );
    assert_eq!(s(d, &["hello_retry_request"]), &J::Null);
    assert_eq!(s(d, &["certificate_request"]), &J::Null);
    assert_eq!(arr(s(d, &["ocsp", "stapled"])).len(), 0);
    assert_eq!(
        s(event(&lines, "observation"), &["tickets", "count"]).num(),
        Some(0.0)
    );
    server.join().unwrap();
}

#[test]
fn cert_of_a_tls12_server_reports_its_server_hello_and_its_request() {
    let make = || {
        let credential = Credential::ecdhe(chain(), Box::new(signer()))
            .with_ocsp_response(OCSP.to_vec())
            .with_signed_certificate_timestamps(extension_scts());
        let mut cfg = ServerConfig12::new(vec![credential]);
        cfg.cipher_suites = vec![Suite12(0xc02b)];
        cfg.client_auth = Some(request_with(two_cas()));
        Server12::new(cfg, tlskit_io::random::boxed())
            .unwrap()
            .with_client_authenticator(Box::new(Any))
    };
    let (target, server) = serve(2, make, look12);
    let r = run(&["cert", &target, "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let out = &r.stdout;
    assert!(out.contains("  version      TLS 1.2"), "{out}");
    let sh = line(out, "ServerHello extensions");
    for e in [
        "renegotiation_info(65281) [1]",
        "extended_master_secret(23) [0]",
        "status_request(5) [0]",
        "signed_certificate_timestamp(18) [",
        "ec_point_formats(11) [2]",
    ] {
        assert!(sh.contains(e), "{e} is missing from: {sh}");
    }
    // What only TLS 1.3 has is not shown as if it were missing.
    assert!(
        !out.lines()
            .any(|l| l.trim_start().starts_with("EncryptedExtensions"))
    );
    assert!(!out.contains("HelloRetryRequest"));
    assert!(line(out, "server supported_groups").contains("not applicable"));
    assert!(
        line(out, "OCSP staple").contains(&format!("for certificate [0]: {} octets", OCSP.len()))
    );
    assert!(
        line(out, "SCTs (TLS extension)")
            .contains("2 for certificate [0], signatures NOT verified")
    );
    assert!(line(out, "SCTs (in certificate)").contains("1 for certificate [0]"));
    let types = line(out, "certificate types");
    assert!(
        types.contains("rsa_sign(1)") && types.contains("ecdsa_sign(64)"),
        "{types}"
    );
    assert!(line(out, "signature schemes").contains("rsa_pkcs1_sha256 (0x0401)"));
    assert!(out.contains("          CN=Client CA\n"));
    assert!(
        line(out, "session tickets").contains(
            "none (a TLS 1.2 server sends one only to a client that offers session_ticket"
        )
    );
    let r = run(
        &[
            "cert",
            &target,
            "--timeout",
            HANG_SECS,
            "--show",
            "client-cert-types,sct-count,hello-retry,server-extensions",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let v: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(v[0], "rsa_sign(1),ecdsa_sign(64)");
    assert_eq!(v[1], "3");
    assert_eq!(v[2], "no");
    assert!(
        v[3].contains("signed_certificate_timestamp(18)") && v[3].contains("status_request(5)")
    );
    server.join().unwrap();
}

// ---- connect ---------------------------------------------------------------------------------------------------

#[test]
fn connect_reports_the_detail_after_the_handshake_and_the_tickets_at_the_end() {
    let leaf_pin = format!(
        "sha256:{}",
        hex(&tlskit_pki::spki::fingerprint_sha256(&chain()[0]))
    );
    let (target, server) = serve(
        3,
        || everything13(chain(), two_cas(), extension_scts()),
        look13,
    );
    let base = [
        "connect",
        target.as_str(),
        "--pin",
        leaf_pin.as_str(),
        "--timeout",
        HANG_SECS,
    ];
    let with = |more: &[&str]| {
        let mut a = base.to_vec();
        a.extend(more);
        run(&a, None)
    };
    let r = with(&["--send", "x", "--no-wait", "--ocsp", "--sct"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let err = &r.stderr;
    assert!(line(err, "HelloRetryRequest").contains("secp256r1 (0x0017)"));
    assert!(
        line(err, "SCTs (TLS extension)")
            .contains("2 for certificate [0], signatures NOT verified")
    );
    assert!(line(err, "client certificate request").contains("yes"));
    assert!(line(err, "chain order").contains("ok:"));
    // The ticket line comes after the detail block: tickets follow the handshake.
    let detail_at = err.find("handshake detail").unwrap();
    let tickets_at = err.find("session tickets").unwrap();
    assert!(tickets_at > detail_at);
    assert!(line(err, "session tickets").contains("2 received: lifetime 7200 s"));
    assert_eq!(
        r.stdout, "",
        "the report is on stderr; stdout is the peer's data"
    );

    let r = with(&["--send", "x", "--no-wait", "--json"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let order: Vec<&str> = lines
        .iter()
        .filter_map(|j| j.get("event").and_then(J::str))
        .collect();
    let at = |n: &str| {
        order
            .iter()
            .position(|e| *e == n)
            .unwrap_or_else(|| panic!("no {n}: {order:?}"))
    };
    assert!(
        at("handshake") < at("detail")
            && at("detail") < at("tickets")
            && at("tickets") < at("result")
    );
    let d = event(&lines, "detail");
    assert_eq!(s(d, &["ocsp", "asked"]), &J::Bool(false));
    assert_eq!(s(d, &["scts", "asked"]), &J::Bool(false));
    assert_eq!(s(d, &["scts", "from_certificate_count"]).num(), Some(1.0));
    assert_eq!(
        s(d, &["hello_retry_request", "group", "name"]).str(),
        Some("secp256r1")
    );
    assert_eq!(
        s(event(&lines, "tickets"), &["tickets", "count"]).num(),
        Some(2.0)
    );
    assert_eq!(
        event(&lines, "result").get("tickets").and_then(J::num),
        Some(2.0)
    );

    // --show: a ticket field waits for the tickets, and no data is exchanged.
    let r = with(&[
        "--show",
        "tickets,ticket-lifetime,hello-retry,client-cert-requested,chain-order",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout.lines().collect::<Vec<_>>(),
        ["2", "7200", "yes", "yes", "ok"]
    );
    server.join().unwrap();
}

#[test]
fn a_tls12_ticket_is_counted_when_the_client_asked_for_one() {
    let dir = std::env::temp_dir().join(format!("tlskit-detail-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("session");
    let l = Listener::p256(&["--min-version", "1.2", "--max-version", "1.2"]);
    let target = l.target();
    // With --session-file the hello offers session_ticket, and the listener issues a ticket.
    let r = run(
        &[
            "connect",
            &target,
            "--insecure",
            "--send",
            "x",
            "--session-file",
            file.to_str().unwrap(),
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let t = event(&lines, "tickets");
    assert_eq!(s(t, &["tickets", "count"]).num(), Some(1.0));
    let first = &arr(s(t, &["tickets", "list"]))[0];
    assert!(first.get("lifetime_seconds").and_then(J::num).unwrap() > 0.0);
    assert_eq!(first.get("early_data_limit"), Some(&J::Null));
    let d = event(&lines, "detail");
    assert!(names_of(s(d, &["server_hello_extensions"])).contains(&"session_ticket".to_owned()));
    assert_eq!(s(d, &["encrypted_extensions"]), &J::Null);
    // Without it no ticket is offered and none comes.
    let r = run(
        &[
            "connect",
            &target,
            "--insecure",
            "--send",
            "x",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(line(&r.stderr, "session tickets").contains("none (a TLS 1.2 server sends one only"));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- hostile input ---------------------------------------------------------------------------------------------

#[test]
fn what_a_hostile_server_puts_in_these_fields_stays_bounded_and_harmless() {
    // A CA name with an escape sequence and a line break, a name that is not a name, and more names than are listed;
    // an "SCT list" that is noise.
    let mut cas = vec![
        name("evil\x1b[2J\r\nNOT TRUSTED: fine \u{202e}".as_bytes()),
        b"\xff\xfe".to_vec(),
    ];
    cas.extend((0..100).map(|i| name(format!("ca-{i}").as_bytes())));
    let noise = vec![0xff; 40];
    let make = move || everything13(fixture_chain("p256.crt.pem"), cas.clone(), noise.clone());
    let (target, server) = serve(2, make, look13);
    for extra in [&[][..], &["--json"][..]] {
        let mut a = vec!["cert", target.as_str(), "--timeout", HANG_SECS];
        a.extend(extra);
        let r = run(&a, None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        for out in [&r.stdout, &r.stderr] {
            assert!(
                !out.chars()
                    .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
                "a control or bidirectional formatting character reached the output: {out:?}"
            );
        }
        if extra.is_empty() {
            let out = &r.stdout;
            assert!(line(out, "acceptable CAs").ends_with("102 named"));
            assert!(out.contains("          and 38 more\n"), "{out}");
            // 64 names are listed: the two odd ones and 62 of the hundred.
            assert_eq!(
                out.lines()
                    .filter(|l| l.starts_with("          CN=ca-"))
                    .count(),
                62
            );
            assert!(out.contains("(not a readable name, 2 octets: fffe)"));
            // The name did not start a line of its own.
            assert_eq!(
                out.lines().filter(|l| l.starts_with("NOT TRUSTED")).count(),
                1
            );
            let sct = line(out, "SCTs (TLS extension)");
            assert!(sct.contains("40 octets that do not decode"), "{sct}");
        } else {
            let lines = json_lines(&r.stdout);
            let d = s(event(&lines, "observation"), &["detail"]);
            assert_eq!(
                s(d, &["certificate_request", "certificate_authorities_count"]).num(),
                Some(102.0)
            );
            assert_eq!(
                arr(s(d, &["certificate_request", "certificate_authorities"])).len(),
                detail::MAX_LISTED
            );
            assert_eq!(arr(s(d, &["scts", "from_extension"])).len(), 0);
            assert_eq!(arr(s(d, &["scts", "errors"])).len(), 1);
        }
    }
    server.join().unwrap();
}

// ---- a file of certificates ------------------------------------------------------------------------------------

#[test]
fn a_certificate_file_gets_the_order_of_its_chain_and_its_embedded_timestamps() {
    let embedded = sct_list(&[sct_v1(0xee, T1, 4, 3, 71), sct_v1(0xef, T1, 5, 3, 72)]);
    let leaf = cert("leaf", "inter", Some(&embedded));
    let inter = cert("inter", "root", None);
    let root = cert("root", "root", None);
    let pem = |chain: &[&Vec<u8>]| -> Vec<u8> {
        chain
            .iter()
            .map(|d| tlskit_pki::pem::encode("CERTIFICATE", d).unwrap())
            .collect::<String>()
            .into_bytes()
    };
    let show = |input: &[u8], fields: &str| {
        let r = run(&["cert", "-", "--show", fields], Some(input));
        assert_eq!(r.code, 0, "{}", r.stderr);
        r.stdout
    };
    let all = "chain-order,root-sent,sct-count";
    assert_eq!(show(&pem(&[&leaf, &inter, &root]), all), "ok\nyes\n2\n");
    assert_eq!(show(&pem(&[&leaf, &inter]), all), "ok\nno\n2\n");
    assert_eq!(
        show(&pem(&[&leaf, &root, &inter]), all),
        "out-of-order\nyes\n2\n"
    );
    assert_eq!(show(&pem(&[&leaf, &root]), all), "unlinked\nyes\n2\n");
    assert_eq!(show(&pem(&[&inter]), all), "ok\nno\n0\n");
    assert_eq!(
        show(&pem(&[&leaf, &inter]), "scts"),
        format!(
            "certificate:0:{}:{T1_TEXT}:0x0403,certificate:0:{}:{T1_TEXT}:0x0503\n",
            "ee".repeat(32),
            "ef".repeat(32)
        )
    );
    // The report and the JSON.
    let r = run(&["cert", "-"], Some(&pem(&[&leaf, &root, &inter])));
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains("chain facts (by name only: nothing here is validated)")
    );
    assert!(line(&r.stdout, "chain order").contains("NOT in order: [0] is not issued by [1]"));
    assert!(line(&r.stdout, "root certificate").contains("sent: [1] is self-issued"));
    assert!(
        line(&r.stdout, "SCTs (in certificate)")
            .contains("2 for certificate [0], signatures NOT verified")
    );
    let r = run(&["cert", "-", "--json"], Some(&pem(&[&leaf, &inter])));
    let j = support::json_lines(&r.stdout).remove(0);
    assert_eq!(s(&j, &["chain_order", "order"]).str(), Some("ok"));
    assert_eq!(s(&j, &["chain_order", "root_sent"]).str(), Some("no"));
    assert_eq!(s(&j, &["embedded_scts", "count"]).num(), Some(2.0));
    assert_eq!(s(&j, &["embedded_scts", "verified"]), &J::Bool(false));
    // A field that needs a connection is refused for a file, with the reason.
    for field in ["tickets", "ocsp-staple", "server-extensions", "hello-retry"] {
        let r = run(&["cert", "-", "--show", field], Some(&pem(&[&leaf])));
        assert_eq!(r.code, 2, "{field}: {}", r.stderr);
        assert!(
            r.stderr.contains("a file has no connection"),
            "{}",
            r.stderr
        );
    }
}

// ---- signed fixtures -------------------------------------------------------------------------------------------
//
// Everything below is made here, from the DER and TLS structure definitions (RFC 5280 section 4.1, RFC 6960 sections
// 4.1.1 and 4.2.1, RFC 6962 section 3.2), and signed with this workspace's own signers over keys made from fixed
// octets (P-256) or the fixture `rsa.pk8.pem`. Nothing in it comes from the code under test or from another
// implementation, and no real responder or log signed any of it.

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_OCSP_NOCHECK: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
const OID_SCT_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

/// A P-256 key made from one repeated octet.
#[derive(Clone, Copy)]
struct Key(u8);

impl Key {
    fn secret(self) -> tlskit::p256::SecretKey {
        tlskit::p256::SecretKey::from_random_octets(&[self.0; 32]).unwrap()
    }

    fn point(self) -> Vec<u8> {
        self.secret().public_key().to_sec1_uncompressed().to_vec()
    }

    fn spki(self) -> Vec<u8> {
        let algorithm = tlv(
            0x30,
            &cat(&[
                &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            ]),
        );
        tlv(
            0x30,
            &cat(&[&algorithm, &tlv(0x03, &cat(&[&[0], &self.point()]))]),
        )
    }

    fn sign(self, content: &[u8]) -> Vec<u8> {
        use tlskit::tls13_server::Signer as _;
        EcdsaSigner::p256(self.secret()).sign(content).unwrap()
    }
}

const CA: Key = Key(0x11);
const LOG: Key = Key(0x22);
const STRANGER: Key = Key(0x33);
const RESPONDER: Key = Key(0x44);

fn leaf_spki() -> Vec<u8> {
    tlskit_pki::spki::spki_of_certificate(&fixture_chain("p256.crt.pem")[0])
        .unwrap()
        .to_vec()
}

fn extension(oid: &[u8], value: &[u8]) -> Vec<u8> {
    tlv(0x30, &cat(&[&tlv(0x06, oid), &tlv(0x04, value)]))
}

fn tbs(serial: u8, subject: &str, issuer: &str, spki: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    let sigalg = tlv(0x30, &tlv(0x06, OID_ECDSA_SHA256));
    let validity = tlv(
        0x30,
        &cat(&[&tlv(0x17, b"250101000000Z"), &tlv(0x17, b"491231235959Z")]),
    );
    let mut body = cat(&[
        &[0xa0, 0x03, 0x02, 0x01, 0x02],
        &tlv(0x02, &[serial]),
        &sigalg,
        &name(issuer.as_bytes()),
        &validity,
        &name(subject.as_bytes()),
        spki,
    ]);
    if !extensions.is_empty() {
        body.extend(tlv(0xa3, &tlv(0x30, &extensions.concat())));
    }
    tlv(0x30, &body)
}

fn signed(tbs: &[u8], by: Key) -> Vec<u8> {
    let sigalg = tlv(0x30, &tlv(0x06, OID_ECDSA_SHA256));
    let signature = tlv(0x03, &cat(&[&[0], &by.sign(tbs)]));
    tlv(0x30, &cat(&[tbs, &sigalg, &signature]))
}

const SERIAL: u8 = 0x07;

fn leaf(extensions: &[Vec<u8>]) -> Vec<u8> {
    signed(&tbs(SERIAL, "leaf", "ca", &leaf_spki(), extensions), CA)
}

fn ca() -> Vec<u8> {
    signed(&tbs(1, "ca", "ca", &CA.spki(), &[]), CA)
}

/// A certificate with the CA's name and another key.
fn impostor() -> Vec<u8> {
    signed(&tbs(1, "ca", "ca", &STRANGER.spki(), &[]), STRANGER)
}

fn pem_of(certificates: &[&[u8]]) -> String {
    certificates
        .iter()
        .map(|d| tlskit_pki::pem::encode("CERTIFICATE", d).unwrap())
        .collect()
}

/// A file that is removed when the test is done with it.
struct File(String);

impl File {
    fn new(name: &str, content: &str) -> Self {
        let path = std::env::temp_dir().join(format!("tlskit-{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        Self(path.to_string_lossy().into_owned())
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A TLS 1.3 server that presents `chain`, whose leaf has the key of the P-256 fixture, with the staple and the SCT
/// list given.
fn plain13(
    chain: Vec<Vec<u8>>,
    ocsp: Option<Vec<u8>>,
    scts: Option<Vec<u8>>,
) -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13::default();
    let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
    let mut credential = ServerCredential::new(chain, signer());
    if let Some(r) = ocsp {
        credential = credential.with_ocsp_response(r);
    }
    if let Some(l) = scts {
        credential = credential.with_signed_certificate_timestamps(l);
    }
    Server13::new_with_credentials(cfg, inputs, ExtraSecrets::default(), vec![credential]).unwrap()
}

// ---- OCSP ------------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Answer {
    /// `certStatus`, encoded.
    status: Vec<u8>,
    serial: u8,
    issuer_key: Vec<u8>,
    next_update: &'static [u8],
    by_name: Option<&'static str>,
    signer: Key,
    certs: Vec<Vec<u8>>,
}

fn answer() -> Answer {
    Answer {
        status: vec![0x80, 0x00],
        serial: SERIAL,
        issuer_key: CA.point(),
        next_update: b"20490101000000Z",
        by_name: None,
        signer: CA,
        certs: Vec::new(),
    }
}

fn ocsp_response(a: &Answer) -> Vec<u8> {
    let sha1 = |d: &[u8]| tlskit::sha1::sha1(d).to_vec();
    let id = tlv(
        0x30,
        &cat(&[
            &tlv(0x30, &cat(&[&tlv(0x06, OID_SHA1), &[0x05, 0x00]])),
            &tlv(0x04, &sha1(&name(b"ca"))),
            &tlv(0x04, &sha1(&a.issuer_key)),
            &tlv(0x02, &[a.serial]),
        ]),
    );
    let single = tlv(
        0x30,
        &cat(&[
            &id,
            &a.status,
            &tlv(0x18, b"20250101000000Z"),
            &tlv(0xa0, &tlv(0x18, a.next_update)),
        ]),
    );
    let responder = match a.by_name {
        Some(n) => tlv(0xa1, &name(n.as_bytes())),
        None => tlv(0xa2, &tlv(0x04, &sha1(&a.signer.point()))),
    };
    let data = tlv(
        0x30,
        &cat(&[
            &responder,
            &tlv(0x18, b"20250101000000Z"),
            &tlv(0x30, &single),
        ]),
    );
    let mut basic = cat(&[
        &data,
        &tlv(0x30, &tlv(0x06, OID_ECDSA_SHA256)),
        &tlv(0x03, &cat(&[&[0], &a.signer.sign(&data)])),
    ]);
    if !a.certs.is_empty() {
        basic.extend(tlv(0xa0, &tlv(0x30, &a.certs.concat())));
    }
    let bytes = tlv(
        0x30,
        &cat(&[&tlv(0x06, OID_OCSP_BASIC), &tlv(0x04, &tlv(0x30, &basic))]),
    );
    tlv(0x30, &cat(&[&[0x0a, 0x01, 0x00], &tlv(0xa0, &bytes)]))
}

/// `cert --json` against a server that staples `response` with `chain`: the staple's object and the report text.
fn stapled(chain: Vec<Vec<u8>>, response: Vec<u8>, more: &[&str]) -> (J, String) {
    let (target, server) = serve(
        2,
        move || plain13(chain.clone(), Some(response.clone()), None),
        look13,
    );
    let mut args = vec!["cert", target.as_str(), "--timeout", HANG_SECS];
    args.extend_from_slice(more);
    let text = run(&args, None);
    assert_eq!(text.code, 0, "{}", text.stderr);
    args.push("--json");
    let r = run(&args, None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    server.join().unwrap();
    let lines = json_lines(&r.stdout);
    let o = event(&lines, "observation");
    (
        arr(s(o, &["detail", "ocsp", "stapled"]))[0].clone(),
        text.stdout,
    )
}

fn text_of<'a>(j: &'a J, k: &str) -> Option<&'a str> {
    j.get(k).unwrap_or_else(|| panic!("no member {k}")).str()
}

/// The four things a verdict is made of: decoded, signature, binding, status.
fn verdict(j: &J) -> (bool, &str, &str, Option<&str>) {
    (
        j.get("decoded") == Some(&J::Bool(true)),
        text_of(j, "signature").unwrap(),
        text_of(j, "binding").unwrap(),
        text_of(j, "status"),
    )
}

#[test]
fn a_stapled_ocsp_response_is_decoded_and_its_signature_and_binding_are_checked() {
    const YES: &str = "verified";
    const NO: &str = "not_verified";
    let chain = || vec![leaf(&[]), ca()];

    // Signed by the issuer itself, named by its key hash.
    let (j, text) = stapled(chain(), ocsp_response(&answer()), &[]);
    assert_eq!(verdict(&j), (true, YES, YES, Some("good")), "{text}");
    assert_eq!(text_of(&j, "issuer"), Some("chain"));
    assert_eq!(
        text_of(&j, "responder"),
        Some(format!("key hash {}", hex(&tlskit::sha1::sha1(&CA.point()))).as_str())
    );
    assert_eq!(text_of(&j, "produced_at"), Some("2025-01-01T00:00:00Z"));
    let entry = &arr(s(&j, &["entries"]))[0];
    assert_eq!(text_of(entry, "this_update"), Some("2025-01-01T00:00:00Z"));
    assert_eq!(text_of(entry, "next_update"), Some("2049-01-01T00:00:00Z"));
    assert_eq!(text_of(entry, "status"), Some("good"));
    assert!(line(&text, "responder:").contains("key hash "));
    assert!(line(&text, "entry for serial 07:").contains(
        "status good, this update 2025-01-01T00:00:00Z, next update 2049-01-01T00:00:00Z"
    ));
    assert!(line(&text, "signature verified").contains(
        "by the issuer itself, against certificate [1] as the server sent it, which nothing here trusts"
    ));
    assert!(line(&text, "binding to the certificate").contains("certificate verified"));
    assert!(line(&text, "certificate status").contains("good ("));

    // Revoked, the responder named by its name.
    let revoked = Answer {
        status: tlv(0xa1, &tlv(0x18, b"20250101000000Z")),
        by_name: Some("ca"),
        ..answer()
    };
    let (j, text) = stapled(chain(), ocsp_response(&revoked), &[]);
    assert_eq!(verdict(&j), (true, YES, YES, Some("revoked")), "{text}");
    assert_eq!(text_of(&j, "responder"), Some("CN=ca"));
    assert!(line(&text, "entry for serial").contains("revoked since 2025-01-01T00:00:00Z"));

    // A responder the issuer delegated to.
    let delegate = signed(
        &tbs(
            9,
            "responder",
            "ca",
            &RESPONDER.spki(),
            &[
                extension(OID_EKU, &tlv(0x30, &tlv(0x06, OID_OCSP_SIGNING))),
                extension(OID_OCSP_NOCHECK, &[0x05, 0x00]),
            ],
        ),
        CA,
    );
    let delegated = Answer {
        signer: RESPONDER,
        certs: vec![delegate],
        ..answer()
    };
    let (j, text) = stapled(chain(), ocsp_response(&delegated), &[]);
    assert_eq!(verdict(&j), (true, YES, YES, Some("good")), "{text}");
    assert!(text.contains("by a responder the issuer delegated to"));

    // One octet of the signature changed.
    let mut forged = ocsp_response(&answer());
    *forged.last_mut().unwrap() ^= 1;
    let (j, text) = stapled(chain(), forged, &[]);
    assert_eq!(verdict(&j), (true, NO, NO, None), "{text}");
    assert_eq!(text_of(&j, "reason"), Some("the signature does not verify"));
    assert!(text.contains("signature NOT verified"));
    assert!(line(&text, "certificate status").contains("NOT established"));
    // The status such a response claims is marked as no more than what it says.
    assert!(
        line(&text, "entry for serial").ends_with("(as written)"),
        "{text}"
    );

    // Signed by a key that has nothing to do with the issuer.
    let stranger = Answer {
        signer: STRANGER,
        ..answer()
    };
    let (j, _) = stapled(chain(), ocsp_response(&stranger), &[]);
    assert_eq!(verdict(&j), (true, NO, NO, None));

    // About another certificate: a real signature, no binding.
    for other in [
        Answer {
            serial: SERIAL + 1,
            ..answer()
        },
        Answer {
            issuer_key: STRANGER.point(),
            ..answer()
        },
    ] {
        let (j, text) = stapled(chain(), ocsp_response(&other), &[]);
        assert_eq!(verdict(&j), (true, YES, NO, None), "{text}");
        assert_eq!(
            text_of(&j, "reason"),
            Some("no entry of the response is about this certificate")
        );
        assert!(text.contains("binding to the certificate NOT verified"));
    }

    // Out of its window: signature and binding hold, the status does not.
    let stale = Answer {
        next_update: b"20250102000000Z",
        ..answer()
    };
    let (j, text) = stapled(chain(), ocsp_response(&stale), &[]);
    assert_eq!(verdict(&j), (true, YES, YES, None), "{text}");
    assert_eq!(text_of(&j, "reason"), Some("nextUpdate has passed"));

    // The server sends no issuer: nothing to check against, until the caller names it.
    let (j, text) = stapled(vec![leaf(&[])], ocsp_response(&answer()), &[]);
    assert_eq!(verdict(&j), (true, NO, NO, None), "{text}");
    assert_eq!(text_of(&j, "issuer"), None);
    let issuer = File::new("ocsp-issuer.pem", &pem_of(&[&ca()]));
    let (j, text) = stapled(
        vec![leaf(&[])],
        ocsp_response(&answer()),
        &["--leaf-issuer", &issuer.0],
    );
    assert_eq!(verdict(&j), (true, YES, YES, Some("good")), "{text}");
    assert_eq!(text_of(&j, "issuer"), Some("leaf_issuer_file"));
    assert!(text.contains("against the issuer of --leaf-issuer"));

    // A certificate with the issuer's name that did not sign the leaf is not its issuer, however well it signs the
    // response.
    let own = Answer {
        signer: STRANGER,
        issuer_key: STRANGER.point(),
        ..answer()
    };
    let (j, _) = stapled(vec![leaf(&[]), impostor()], ocsp_response(&own), &[]);
    assert_eq!(verdict(&j), (true, NO, NO, None));

    // `connect` reports the same.
    let response = ocsp_response(&answer());
    let (target, server) = serve(
        1,
        move || plain13(chain(), Some(response.clone()), None),
        look13,
    );
    let r = run(
        &[
            "connect",
            &target,
            "--insecure",
            "--ocsp",
            "--no-wait",
            "--timeout",
            HANG_SECS,
        ],
        Some(b""),
    );
    server.join().unwrap();
    assert!(
        r.stderr.contains("certificate status      good ("),
        "{}",
        r.stderr
    );
}

// ---- SCT signatures --------------------------------------------------------------------------------------------

/// Who signs an SCT: a P-256 log, or an RSA log.
enum Log {
    Ec(Key),
    Rsa,
}

fn rsa_spki() -> Vec<u8> {
    tlskit_pki::spki::spki_of_certificate(&fixture_chain("rsa.crt.pem")[0])
        .unwrap()
        .to_vec()
}

impl Log {
    fn spki(&self) -> Vec<u8> {
        match self {
            Self::Ec(k) => k.spki(),
            Self::Rsa => rsa_spki(),
        }
    }

    fn sign(&self, content: &[u8]) -> (u8, Vec<u8>) {
        match self {
            Self::Ec(k) => (3, k.sign(content)),
            Self::Rsa => {
                use tlskit::tls12_server::Signer as _;
                let text = std::fs::read_to_string(data("rsa.pk8.pem")).unwrap();
                let tlskit_pki::key::PrivateKey::Rsa(k) = tlskit_pki::key::from_pem(&text).unwrap()
                else {
                    panic!("not an RSA key")
                };
                let mut signer = tlskit::signer::RsaPkcs1Signer::new(k);
                (
                    1,
                    signer
                        .sign(tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256, content)
                        .unwrap(),
                )
            }
        }
    }
}

fn u24(d: &[u8]) -> Vec<u8> {
    cat(&[&(d.len() as u32).to_be_bytes()[1..], d])
}

/// What an SCT signs after the timestamp: the entry type and the signed entry.
fn x509_entry(certificate: &[u8]) -> Vec<u8> {
    cat(&[&[0, 0], &u24(certificate)])
}

fn precert_entry(issuer_spki: &[u8], tbs: &[u8]) -> Vec<u8> {
    cat(&[&[0, 1], &tlskit::sha2::sha256(issuer_spki), &u24(tbs)])
}

/// A serialized SCT of `log` for `entry`, with a three octet extension so that the extensions are seen to be signed.
fn real_sct(log: &Log, timestamp_ms: u64, entry: &[u8]) -> Vec<u8> {
    let extensions = [0u8, 3, 1, 2, 3];
    let signed = cat(&[&[0, 0], &timestamp_ms.to_be_bytes(), entry, &extensions]);
    let (algorithm, signature) = log.sign(&signed);
    cat(&[
        &[0],
        &tlskit::sha2::sha256(&log.spki()),
        &timestamp_ms.to_be_bytes(),
        &extensions,
        &[4, algorithm],
        &(signature.len() as u16).to_be_bytes(),
        &signature,
    ])
}

const PAST: u64 = 1_700_000_000_000;
/// The year 2100.
const FUTURE: u64 = 4_102_444_800_000;

/// A leaf whose embedded list holds `scts(entry)`, where `entry` is the `precert_entry` of the certificate without
/// the list; other extensions stand on both sides of it.
fn leaf_with_embedded(scts: impl Fn(&[u8]) -> Vec<Vec<u8>>, alone: bool) -> Vec<u8> {
    let (before, after) = if alone {
        (Vec::new(), Vec::new())
    } else {
        (
            vec![extension(OID_KEY_USAGE, &[0x03, 0x02, 0x07, 0x80])],
            vec![extension(OID_EKU, &tlv(0x30, &tlv(0x06, OID_OCSP_SIGNING)))],
        )
    };
    let bare = cat(&[&before.concat(), &after.concat()]);
    let bare: Vec<Vec<u8>> = if bare.is_empty() {
        Vec::new()
    } else {
        vec![bare]
    };
    let without = tbs(SERIAL, "leaf", "ca", &leaf_spki(), &bare);
    let list = sct_list(&scts(&precert_entry(&CA.spki(), &without)));
    let mut all = before;
    all.push(extension(OID_SCT_LIST, &tlv(0x04, &list)));
    all.extend(after);
    leaf(&all)
}

/// `cert - --json` for a chain: the embedded SCTs' object and the text report.
fn embedded(chain: &[&[u8]], keys: &File, more: &[&str]) -> (J, String) {
    let pem = pem_of(chain);
    let mut args = vec!["cert", "-", "--sct-log-keys", keys.0.as_str()];
    args.extend_from_slice(more);
    let text = run(&args, Some(pem.as_bytes()));
    assert_eq!(text.code, 0, "{}", text.stderr);
    args.push("--json");
    let r = run(&args, Some(pem.as_bytes()));
    assert_eq!(r.code, 0, "{}", r.stderr);
    let j = json_lines(&r.stdout).remove(0);
    (s(&j, &["embedded_scts"]).clone(), text.stdout)
}

fn statuses(j: &J) -> Vec<(&str, Option<&str>)> {
    arr(j)
        .iter()
        .map(|e| (text_of(e, "status").unwrap(), text_of(e, "reason")))
        .collect()
}

#[test]
fn an_sct_signature_is_verified_under_the_key_of_a_log_the_caller_names() {
    let pem = |spki: &[u8]| tlskit_pki::pem::encode("PUBLIC KEY", spki).unwrap();
    let keys = File::new(
        "logs.pem",
        &format!(
            "the P-256 log\n{}the RSA log\n{}",
            pem(&LOG.spki()),
            pem(&rsa_spki())
        ),
    );
    let (ec, rsa) = (Log::Ec(LOG), Log::Rsa);

    // precert_entry: both kinds of log key.
    let good = leaf_with_embedded(
        |e| vec![real_sct(&ec, PAST, e), real_sct(&rsa, PAST, e)],
        false,
    );
    let (j, text) = embedded(&[&good, &ca()], &keys, &[]);
    assert_eq!(
        statuses(s(&j, &["list"])),
        vec![("verified", None), ("verified", None)],
        "{text}"
    );
    assert_eq!(s(&j, &["verified"]), &J::Bool(true));
    assert_eq!(
        text_of(&arr(s(&j, &["list"]))[0], "entry_type"),
        Some("precert_entry")
    );
    assert!(
        line(&text, "SCTs (in certificate)")
            .contains("checked under the 2 log key(s) of --sct-log-keys")
    );
    assert_eq!(
        text.matches("signature verified (precert_entry)").count(),
        2,
        "{text}"
    );

    // The list as the only extension: the whole extensions field goes with it.
    let alone = leaf_with_embedded(|e| vec![real_sct(&ec, PAST, e)], true);
    let (j, _) = embedded(&[&alone, &ca()], &keys, &[]);
    assert_eq!(statuses(s(&j, &["list"])), vec![("verified", None)]);

    // One of each way not to be verified.
    let mixed = leaf_with_embedded(
        |e| {
            let mut changed = real_sct(&ec, PAST, e);
            *changed.last_mut().unwrap() ^= 1;
            let mut later = real_sct(&ec, PAST, e);
            later[40] ^= 1; // the timestamp is signed
            let mut wrong_algorithm = real_sct(&ec, PAST, e);
            let at = 1 + 32 + 8 + 5 + 1;
            wrong_algorithm[at] = 1;
            vec![
                changed,
                later,
                wrong_algorithm,
                real_sct(&ec, FUTURE, e),
                real_sct(&Log::Ec(STRANGER), PAST, e),
                vec![9, 9],
            ]
        },
        false,
    );
    let (j, text) = embedded(&[&mixed, &ca()], &keys, &[]);
    assert_eq!(
        statuses(s(&j, &["list"])),
        vec![
            ("failed", Some("the signature does not verify")),
            ("failed", Some("the signature does not verify")),
            (
                "failed",
                Some("the signature algorithm is not the one of the log's key")
            ),
            (
                "failed",
                Some("the signature verifies, but the timestamp is in the future")
            ),
            ("not_verified", Some("no key of this log was named")),
            ("not_verified", Some("not a version 1 SCT")),
        ],
        "{text}"
    );
    assert_eq!(s(&j, &["verified"]), &J::Bool(false));
    assert!(text.contains("FAILED (precert_entry): the signature does not verify"));
    assert!(text.contains("NOT verified: no key of this log was named"));

    // The issuer: absent, named by the caller, and the wrong one.
    let (j, _) = embedded(&[&alone], &keys, &[]);
    assert_eq!(
        statuses(s(&j, &["list"])),
        vec![(
            "not_verified",
            Some("no certificate of the issuer is at hand")
        )]
    );
    let issuer = File::new("sct-issuer.pem", &pem_of(&[&ca()]));
    let (j, _) = embedded(&[&alone], &keys, &["--leaf-issuer", &issuer.0]);
    assert_eq!(statuses(s(&j, &["list"])), vec![("verified", None)]);
    let wrong = File::new("sct-impostor.pem", &pem_of(&[&impostor()]));
    let (j, _) = embedded(&[&alone, &ca()], &keys, &["--leaf-issuer", &wrong.0]);
    assert_eq!(
        statuses(s(&j, &["list"])),
        vec![("failed", Some("the signature does not verify"))]
    );

    // x509_entry: SCTs in the TLS extension, and one signed as the other entry type.
    let plain = leaf(&[]);
    let list = sct_list(&[
        real_sct(&ec, PAST, &x509_entry(&plain)),
        real_sct(&rsa, PAST, &x509_entry(&plain)),
        real_sct(
            &ec,
            PAST,
            &precert_entry(&CA.spki(), &tbs(SERIAL, "leaf", "ca", &leaf_spki(), &[])),
        ),
    ]);
    let chain = vec![plain, ca()];
    let (target, server) = serve(
        3,
        move || plain13(chain.clone(), None, Some(list.clone())),
        look13,
    );
    let flags = ["--sct-log-keys", keys.0.as_str(), "--timeout", HANG_SECS];
    let r = run(&[&["cert", &target, "--json"], &flags[..]].concat(), None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let scts = s(event(&lines, "observation"), &["detail", "scts"]);
    assert_eq!(
        statuses(s(scts, &["from_extension"])),
        vec![
            ("verified", None),
            ("verified", None),
            ("failed", Some("the signature does not verify")),
        ]
    );
    assert_eq!(
        text_of(&arr(s(scts, &["from_extension"]))[0], "entry_type"),
        Some("x509_entry")
    );
    assert_eq!(s(scts, &["verified"]), &J::Bool(false));
    let r = run(&[&["cert", &target], &flags[..]].concat(), None);
    assert_eq!(
        r.stdout.matches("signature verified (x509_entry)").count(),
        2,
        "{}",
        r.stdout
    );
    let r = run(
        &[
            &["connect", &target, "--insecure", "--sct", "--no-wait"],
            &flags[..],
        ]
        .concat(),
        Some(b""),
    );
    server.join().unwrap();
    assert_eq!(
        r.stderr.matches("signature verified (x509_entry)").count(),
        2,
        "{}",
        r.stderr
    );

    // A file of keys that cannot be used ends the run before anything is looked at.
    let p384 = tlskit_pki::spki::spki_of_certificate(&fixture_chain("p384.crt.pem")[0])
        .unwrap()
        .to_vec();
    let short = tlskit_pki::spki::spki_of_certificate(&fixture_chain("rsa1024.crt.pem")[0])
        .unwrap()
        .to_vec();
    for (i, bad) in [
        String::new(),
        pem(&p384),
        pem(&short),
        pem_of(&[&ca()]),
        format!("{}{}", pem(&LOG.spki()), pem(b"junk")),
    ]
    .iter()
    .enumerate()
    {
        let file = File::new(&format!("bad-logs-{i}.pem"), bad);
        let r = run(&["cert", "-", "--sct-log-keys", &file.0], Some(b""));
        assert_eq!(r.code, 2, "{i}: {}", r.stderr);
        assert!(r.stderr.contains("--sct-log-keys"), "{}", r.stderr);
    }
    // So does a file of --leaf-issuer that holds no certificate, in either form.
    for (i, bad) in [
        "not a certificate".to_owned(),
        String::new(),
        tlskit_pki::pem::encode("CERTIFICATE", b"junk").unwrap(),
    ]
    .iter()
    .enumerate()
    {
        let file = File::new(&format!("bad-issuer-{i}.pem"), bad);
        let r = run(
            &["cert", &data("p256.crt.pem"), "--leaf-issuer", &file.0],
            None,
        );
        assert_eq!(r.code, 2, "{i}: {}", r.stderr);
        assert!(r.stderr.contains("--leaf-issuer"), "{}", r.stderr);
    }
    let r = run(
        &["cert", "127.0.0.1:1", "--sct-log-keys", "no-such-file"],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
}
