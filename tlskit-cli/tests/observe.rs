//! `tlskit cert HOST:PORT`, `--show`, `--cert-index`, `--save-chain`, and reaching a server (`--address`, `--ipv4`,
//! `--ipv6`, the pre-TLS seam). The peers are this workspace's own: `tlskit listen` and servers built in the test from
//! the library. No third-party peer is involved.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use support::{HANG, HANG_SECS, J, Listener, data, json_lines, run};
use tlskit_cli::args::{Parsed, parse};
use tlskit_cli::common::{ClientSettings, Failure};
use tlskit_cli::reach::{self, PreTls, Reach, Target};

const P256_SHA256: &str = "c373557f1daa42c878e497c9374c3154d93509650f6ac90775144bcfb80bac7c";
const P256_SPKI: &str = "90bf837817bf5765c2a3b0447e301c76be065e971234a6e6e8efd78807b60adc";
const LEAF_SHA256: &str = "d1b3a2b5fe02d38b135b254e94d79774f9f51bcc5d137b4c7bb1ea61d2eaf858";
const P256_NOT_AFTER_UNIX: i64 = 2_111_776_116;

/// A path in the system's temporary directory that no other test of this run uses.
fn temp_path(name: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "tlskit-observe-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    p.to_string_lossy().into_owned()
}

fn chain_of(file: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(data(file)).unwrap();
    tlskit_cli::certs::load_chain(&text).unwrap()
}

fn p256_signer(key_file: &str) -> tlskit::signer::EcdsaSigner {
    let text = std::fs::read_to_string(data(key_file)).unwrap();
    match tlskit_pki::key::from_pem(&text).unwrap() {
        tlskit_pki::key::PrivateKey::P256(k) => tlskit::signer::EcdsaSigner::p256(k),
        _ => panic!("{key_file} is not a P-256 key"),
    }
}

/// What a library-built TLS 1.3 server saw of one client: whether the handshake completed, and what came after it.
#[derive(Debug, PartialEq)]
enum Seen {
    HandshakeFailed,
    /// The client closed with `close_notify` and sent no application data.
    ClosedCleanly,
    Data(Vec<u8>),
    Other(String),
}

/// Serves one connection with `chain` and `signer`, then reports what the client did.
fn serve_once(
    l: TcpListener,
    chain: Vec<Vec<u8>>,
    signer: tlskit::signer::EcdsaSigner,
) -> std::thread::JoinHandle<Seen> {
    std::thread::spawn(move || {
        use tlskit::tls13_server::{Server, ServerConfig};
        use tlskit_io::clock::MonotonicClock;
        use tlskit_io::tcp::TcpDriver;
        let (s, _) = l.accept().unwrap();
        let cfg = ServerConfig {
            certificate_chain: chain,
            ..ServerConfig::default()
        };
        let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
        let mut d = TcpDriver::new(
            Server::new(cfg, inputs, signer).unwrap(),
            s,
            MonotonicClock::new(),
        )
        .unwrap();
        if d.handshake(HANG).is_err() {
            return Seen::HandshakeFailed;
        }
        match d.recv(HANG) {
            Ok(None) => Seen::ClosedCleanly,
            Ok(Some(b)) => Seen::Data(b),
            Err(e) => Seen::Other(e.to_string()),
        }
    })
}

fn result_of(r: &support::Run) -> J {
    json_lines(&r.stdout).pop().expect("a result line")
}

fn field<'a>(j: &'a J, k: &str) -> Option<&'a str> {
    j.get(k).and_then(J::str)
}

// ---- cert HOST:PORT ----

#[test]
fn cert_of_a_server_observes_the_chain_trusts_nothing_and_sends_no_data() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let server = serve_once(l, chain_of("p256.crt.pem"), p256_signer("p256.pk8.pem"));
    // Standard input is offered and must be ignored: the command has no way to send it.
    let r = run(
        &["cert", &addr, "--timeout", HANG_SECS],
        Some(b"MUST-NOT-BE-SENT"),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        server.join().unwrap(),
        Seen::ClosedCleanly,
        "the observation ends with close_notify and no application data"
    );
    for want in [
        "NOT TRUSTED: this is an observation.",
        "  version      TLS 1.3",
        "  suite        TLS_AES_128_GCM_SHA256 (0x1301)",
        "  group        x25519",
        "  signature    ecdsa_secp256r1_sha256 (verified under the leaf key",
        "  sni          none (not sent)",
        "certificate chain, 1 certificate(s) (display only: nothing here is validated)",
        "    subject:  OU=Unit+CN=p256.example.test",
        "    issuer:   OU=Unit+CN=p256.example.test",
        "    validity: 2026-12-04T20:28:36Z to 2036-12-01T20:28:36Z",
        "    key:      EC P-256",
        "    serial:   552FD7D7D13E99E6F07DA22F7DDF86F2C8255427",
        "    names:    p256.example.test",
        &format!("    pin:      sha256:{P256_SHA256}"),
        &format!("    pin:      spki-sha256:{P256_SPKI}"),
        &format!("(peer {addr}, given as the target)"),
    ] {
        assert!(
            r.stdout.contains(want),
            "missing {want:?} in:\n{}",
            r.stdout
        );
    }
    assert!(
        !r.stdout.lines().any(|l| l.starts_with("  trust ")),
        "no line may read as a trust decision:\n{}",
        r.stdout
    );
}

#[test]
fn cert_of_a_server_has_no_flag_that_sends_or_trusts() {
    let pin = format!("sha256:{P256_SHA256}");
    for flag in [
        vec!["--send", "x"],
        vec!["--send-file", "x"],
        vec!["--pin", pin.as_str()],
        vec!["--insecure"],
        vec!["--keylog", "x"],
        vec!["--session-file", "x"],
        vec!["--cert", "x"],
    ] {
        let mut a = vec!["cert", "127.0.0.1:1"];
        a.extend(flag.iter().copied());
        let r = run(&a, None);
        assert_eq!(r.code, 2, "{flag:?}: {}", r.stderr);
        assert!(r.stderr.contains("unknown flag"), "{flag:?}: {}", r.stderr);
    }
}

#[test]
fn cert_of_a_server_reports_a_handshake_signature_that_does_not_verify() {
    // The chain is the fixture's; the key that signs the handshake is another one.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let wrong = tlskit::signer::EcdsaSigner::p256(
        tlskit::p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap(),
    );
    let server = serve_once(l, chain_of("p256.crt.pem"), wrong);
    let r = run(&["cert", &addr, "--timeout", HANG_SECS, "--json"], None);
    assert_eq!(server.join().unwrap(), Seen::HandshakeFailed);
    assert_eq!(r.code, 1, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let result = lines.last().unwrap();
    assert_eq!(field(result, "outcome"), Some("signature_failed"));
    assert_eq!(field(result, "trust"), Some("none"));
    assert!(
        field(result, "error")
            .unwrap()
            .contains("does NOT verify under the key of the leaf certificate"),
        "{}",
        r.stdout
    );
    // What the server presented is still shown, as a chain event.
    let chain = lines
        .iter()
        .find(|l| field(l, "event") == Some("chain"))
        .expect("a chain event");
    let J::Arr(certs) = chain.get("chain").unwrap() else {
        panic!("chain is not an array")
    };
    assert_eq!(field(&certs[0], "sha256"), Some(P256_SHA256));
    assert!(
        !lines
            .iter()
            .any(|l| field(l, "event") == Some("observation")),
        "a failed observation is not reported as one"
    );
}

#[test]
fn cert_json_of_a_server_says_what_was_negotiated_and_that_nothing_was_trusted() {
    let peer = Listener::p256(&[]);
    let r = run(&["cert", &peer.target(), "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let events: Vec<&str> = lines.iter().filter_map(|l| field(l, "event")).collect();
    assert_eq!(events, ["connected", "observation", "result"]);
    let o = &lines[1];
    assert_eq!(field(o, "trust"), Some("none"));
    assert_eq!(field(o, "version"), Some("TLS 1.3"));
    assert_eq!(field(o, "suite"), Some("TLS_AES_128_GCM_SHA256"));
    assert_eq!(o.get("suite_id").and_then(J::num), Some(4865.0));
    assert_eq!(field(o, "group"), Some("x25519"));
    assert_eq!(field(o, "signature_scheme"), Some("ecdsa_secp256r1_sha256"));
    assert_eq!(field(o, "signature"), Some("verified"));
    assert_eq!(field(o, "peer"), Some(peer.target().as_str()));
    assert_eq!(field(o, "address"), Some("127.0.0.1"));
    assert_eq!(field(o, "address_source"), Some("literal"));
    let J::Arr(chain) = o.get("chain").unwrap() else {
        panic!("chain is not an array")
    };
    assert_eq!(field(&chain[0], "sha256"), Some(P256_SHA256));
    assert_eq!(field(&chain[0], "spki_sha256"), Some(P256_SPKI));
    assert_eq!(
        chain[0].get("not_after_unix").and_then(J::num),
        Some(P256_NOT_AFTER_UNIX as f64)
    );
    let result = &lines[2];
    assert_eq!(field(result, "outcome"), Some("ok"));
    assert_eq!(field(result, "trust"), Some("none"));
    assert_eq!(result.get("certificates").and_then(J::num), Some(1.0));
}

#[test]
fn cert_of_a_server_that_cannot_be_reached_exits_4() {
    // A listener that is bound and then dropped leaves a port nothing listens on.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let r = run(
        &["cert", &format!("127.0.0.1:{port}"), "--timeout", "5"],
        None,
    );
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(r.stderr.contains("cannot connect to"), "{}", r.stderr);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
}

#[test]
fn the_form_of_the_argument_decides_between_a_file_and_a_server() {
    use tlskit_cli::cert::reads_as_target;
    for target in [
        "example.org:443",
        "127.0.0.1:1",
        "[::1]:65535",
        "my_host-1:8443",
    ] {
        assert!(reads_as_target(target), "{target}");
    }
    for file in [
        "chain.pem",
        "example.org",
        "C:\\certs\\a.pem",
        "C:/certs/a.pem",
        "./a:443",
        "dir/a:443",
        "a:0",
        "a:65536",
        "a:port",
        ":443",
        "::1",
        "[x]:443",
        "a b:443",
    ] {
        assert!(!reads_as_target(file), "{file}");
    }
    // `--file` makes a HOST:PORT-shaped argument a file: it is opened (and is not there), never connected to.
    let r = run(&["cert", "127.0.0.1:1", "--file"], None);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(!r.stderr.contains("cannot connect"), "{}", r.stderr);
    // A name without a port is a file; the message says how to name a server.
    let r = run(&["cert", "no-such-name.invalid"], None);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(
        r.stderr.contains(
            "to look at a server give HOST:PORT, as in `tlskit cert no-such-name.invalid:443`"
        ),
        "{}",
        r.stderr
    );
    // A flag about a connection does not go with a file.
    for flag in [
        vec!["--sni", "x"],
        vec!["--address", "127.0.0.1"],
        vec!["--ipv4"],
        vec!["--timeout", "3"],
    ] {
        let mut a = vec!["cert", "chain.pem"];
        a.extend(flag.iter().copied());
        let r = run(&a, None);
        assert_eq!(r.code, 2, "{flag:?}: {}", r.stderr);
        assert!(
            r.stderr.contains("applies to a server"),
            "{flag:?}: {}",
            r.stderr
        );
    }
}

// ---- --show, --cert-index ----

#[test]
fn show_prints_bare_values_one_per_line_in_the_order_asked() {
    let file = data("p256.crt.pem");
    let r = run(
        &[
            "cert",
            &file,
            "--show",
            "fingerprint,spki-fingerprint,pin,spki-pin,subject,issuer,serial,not-before,not-after,sans,key,chain-length",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let want = [
        P256_SHA256.to_owned(),
        P256_SPKI.to_owned(),
        format!("sha256:{P256_SHA256}"),
        format!("spki-sha256:{P256_SPKI}"),
        "OU=Unit+CN=p256.example.test".to_owned(),
        "OU=Unit+CN=p256.example.test".to_owned(),
        "552FD7D7D13E99E6F07DA22F7DDF86F2C8255427".to_owned(),
        "2026-12-04T20:28:36Z".to_owned(),
        "2036-12-01T20:28:36Z".to_owned(),
        "p256.example.test".to_owned(),
        "EC P-256".to_owned(),
        "1".to_owned(),
    ];
    assert_eq!(r.stdout.lines().collect::<Vec<_>>(), want);
    assert!(r.stderr.is_empty(), "a file needs no note: {}", r.stderr);
    // The order is the one asked for, not the one of the table.
    let r = run(&["cert", &file, "--show", "key,fingerprint"], None);
    assert_eq!(r.stdout, format!("EC P-256\n{P256_SHA256}\n"));
}

#[test]
fn show_expiry_is_the_whole_days_left_by_the_wall_clock() {
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let r = run(&["cert", &data("p256.crt.pem"), "--show", "expiry"], None);
    let after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(r.code, 0, "{}", r.stderr);
    let days: i64 = r.stdout.trim().parse().expect("a whole number");
    // The run read the clock between `before` and `after`; a day boundary may lie between them.
    let (hi, lo) = (
        (P256_NOT_AFTER_UNIX - before).div_euclid(86_400),
        (P256_NOT_AFTER_UNIX - after).div_euclid(86_400),
    );
    assert!((lo..=hi).contains(&days), "{days} not in {lo}..={hi}");
    // The arithmetic, at fixed times: the last day is 0, and the day after the end is -1.
    use tlskit_cli::show::days_left;
    assert_eq!(days_left(1000, 1000), 0);
    assert_eq!(days_left(1000 + 86_399, 1000), 0);
    assert_eq!(days_left(1000 + 86_400, 1000), 1);
    assert_eq!(days_left(1000, 1001), -1);
    assert_eq!(days_left(1000, 1000 + 86_400), -1);
    assert_eq!(days_left(1000, 1001 + 86_400), -2);
}

#[test]
fn show_refuses_what_it_cannot_answer() {
    let file = data("p256.crt.pem");
    let r = run(&["cert", &file, "--show", "fingerprint,colour"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("`colour` is not a field"), "{}", r.stderr);
    for (name, ..) in tlskit_cli::show::FIELDS {
        assert!(r.stderr.contains(name), "the message lists {name}");
    }
    assert!(r.stdout.is_empty(), "no partial answer: {}", r.stdout);
    for (args, why) in [
        (vec!["--show", "pin,pin"], "named twice"),
        (vec!["--show", "pin,"], "empty list item"),
        (vec!["--show", "version"], "a file has no connection"),
        (vec!["--show", "pin", "--json"], "exclude each other"),
        (vec!["--cert-index", "0"], "give --show too"),
        (
            vec!["--show", "pin", "--save-chain", "-"],
            "stdout carries the --show values",
        ),
        (
            vec!["--json", "--save-chain", "-"],
            "stdout carries the JSON lines",
        ),
    ] {
        let mut a = vec!["cert", file.as_str()];
        a.extend(args.iter().copied());
        let r = run(&a, None);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains(why), "{args:?}: {}", r.stderr);
        if args.contains(&"--json") {
            // No answer, and the result line every command ends a --json run with.
            let lines = json_lines(&r.stdout);
            assert_eq!(lines.len(), 1, "{args:?}: {}", r.stdout);
            assert_eq!(lines[0].get("outcome").and_then(J::str), Some("usage"));
            assert!(
                lines[0]
                    .get("error")
                    .and_then(J::str)
                    .is_some_and(|e| e.contains(why)),
                "{args:?}: {}",
                r.stdout
            );
        } else {
            assert!(r.stdout.is_empty(), "{args:?}: {}", r.stdout);
        }
    }
    // An index past the end is about the input, not the command line: exit 1, and nothing on stdout.
    let r = run(
        &["cert", &file, "--show", "fingerprint", "--cert-index", "1"],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("--cert-index 1: the chain has 1 certificate(s), numbered from 0"),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    // A certificate that does not parse still has a fingerprint, and no subject.
    let junk = [0x30u8, 3, 2, 1, 0];
    let r = run(&["cert", "-", "--show", "fingerprint"], Some(&junk));
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.trim().len(), 64);
    let r = run(&["cert", "-", "--show", "fingerprint,subject"], Some(&junk));
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("could not be parsed"), "{}", r.stderr);
    assert!(r.stdout.is_empty(), "no partial answer: {}", r.stdout);
}

#[test]
fn cert_index_selects_the_certificate_of_the_chain() {
    let two = format!(
        "{}{}",
        std::fs::read_to_string(data("leaf.crt.pem")).unwrap(),
        std::fs::read_to_string(data("p256.crt.pem")).unwrap()
    );
    let show = |index: &str| {
        let r = run(
            &[
                "cert",
                "-",
                "--show",
                "fingerprint,chain-length",
                "--cert-index",
                index,
            ],
            Some(two.as_bytes()),
        );
        assert_eq!(r.code, 0, "{}", r.stderr);
        r.stdout
    };
    assert_eq!(show("0"), format!("{LEAF_SHA256}\n2\n"));
    assert_eq!(show("1"), format!("{P256_SHA256}\n2\n"));
    // The default is the leaf.
    let r = run(
        &["cert", "-", "--show", "fingerprint"],
        Some(two.as_bytes()),
    );
    assert_eq!(r.stdout, format!("{LEAF_SHA256}\n"));
}

#[test]
fn show_of_a_server_gives_the_negotiated_values_and_an_empty_line_for_none() {
    let peer = Listener::p256(&[]);
    let r = run(
        &[
            "cert",
            &peer.target(),
            "--show",
            "version,suite,group,sigalg,alpn,chain-length,address,pin",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let want = [
        "TLS 1.3".to_owned(),
        "TLS_AES_128_GCM_SHA256".to_owned(),
        "x25519".to_owned(),
        "ecdsa_secp256r1_sha256".to_owned(),
        // No ALPN protocol was offered or chosen: the line is there and empty, so line N stays field N.
        String::new(),
        "1".to_owned(),
        peer.target(),
        format!("sha256:{P256_SHA256}"),
    ];
    assert_eq!(r.stdout.lines().collect::<Vec<_>>(), want);
    assert!(
        r.stderr.contains("NOT TRUSTED: this is an observation."),
        "the statement goes with the values, on stderr: {}",
        r.stderr
    );
    // TLS 1.2 by flag: the same fields, other values.
    let r = run(
        &[
            "cert",
            &peer.target(),
            "--max-version",
            "1.2",
            "--show",
            "version,suite",
        ],
        None,
    );
    assert_eq!(
        r.stdout,
        "TLS 1.2\nTLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\n"
    );
}

#[test]
fn connect_show_prints_values_of_a_trusted_server_and_exchanges_no_data() {
    let pin = format!("sha256:{P256_SHA256}");
    // A server that reports what the client did after the handshake: standard input is offered and must not arrive.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let server = serve_once(l, chain_of("p256.crt.pem"), p256_signer("p256.pk8.pem"));
    let r = run(
        &[
            "connect",
            &addr,
            "--pin",
            &pin,
            "--show",
            "version,spki-pin,chain-length",
            "--timeout",
            HANG_SECS,
        ],
        Some(b"MUST-NOT-BE-SENT"),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, format!("TLS 1.3\nspki-sha256:{P256_SPKI}\n1\n"));
    assert_eq!(
        server.join().unwrap(),
        Seen::ClosedCleanly,
        "connect --show sends no application data"
    );
    let peer = Listener::p256(&[]);
    // Trust is still decided: with no pin the server is refused and no value is printed.
    let r = run(&["connect", &peer.target(), "--show", "pin"], None);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    // The flags that exchange data, and stdout as the place of the chain, are refused.
    for (extra, why) in [
        (vec!["--show", "pin", "--send", "x"], "it excludes --send"),
        (
            vec!["--show", "pin", "--send-file", "x"],
            "it excludes --send-file",
        ),
        (
            vec!["--save-chain", "-"],
            "stdout carries the peer's data here",
        ),
    ] {
        let mut a = vec!["connect", "127.0.0.1:1", "--pin", pin.as_str()];
        a.extend(extra.iter().copied());
        let r = run(&a, None);
        assert_eq!(r.code, 2, "{extra:?}: {}", r.stderr);
        assert!(r.stderr.contains(why), "{extra:?}: {}", r.stderr);
    }
}

// ---- --save-chain ----

fn pem_blocks(text: &str) -> usize {
    assert_eq!(
        text.matches("-----BEGIN CERTIFICATE-----").count(),
        text.matches("-----END CERTIFICATE-----").count()
    );
    text.matches("-----BEGIN CERTIFICATE-----").count()
}

#[test]
fn save_chain_writes_the_presented_chain_as_pem() {
    // A server that presents two certificates, leaf first.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let mut chain = chain_of("p256.crt.pem");
    chain.extend(chain_of("rsa.crt.pem"));
    let server = serve_once(l, chain.clone(), p256_signer("p256.pk8.pem"));
    let path = temp_path("chain.pem");
    let r = run(
        &["cert", &addr, "--save-chain", &path, "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(server.join().unwrap(), Seen::ClosedCleanly);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(pem_blocks(&text), 2);
    assert_eq!(
        tlskit_cli::certs::load_chain(&text).unwrap(),
        chain,
        "the file holds the octets the server sent, in its order"
    );
    // The tool reads its own file back.
    let r = run(
        &[
            "cert",
            &path,
            "--show",
            "fingerprint,chain-length",
            "--cert-index",
            "0",
        ],
        None,
    );
    assert_eq!(r.stdout, format!("{P256_SHA256}\n2\n"));
    let _ = std::fs::remove_file(&path);

    // `-`: stdout is the PEM text and nothing else; the report moves to stderr.
    let peer = Listener::p256(&[]);
    let r = run(&["cert", &peer.target(), "--save-chain", "-"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.starts_with("-----BEGIN CERTIFICATE-----\n")
            && r.stdout.ends_with("-----END CERTIFICATE-----\n"),
        "{}",
        r.stdout
    );
    assert_eq!(pem_blocks(&r.stdout), 1);
    assert_eq!(
        tlskit_cli::certs::load_chain(&r.stdout).unwrap(),
        chain_of("p256.crt.pem")
    );
    assert!(r.stderr.contains("NOT TRUSTED"), "{}", r.stderr);
    assert!(r.stderr.contains("    subject:  "), "{}", r.stderr);

    // A file too: DER in, PEM out.
    let r = run(
        &[
            "cert",
            &data("p256.crt.pem"),
            "--save-chain",
            "-",
            "--quiet",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(pem_blocks(&r.stdout), 1);
    assert!(r.stderr.is_empty(), "{}", r.stderr);

    // `connect` saves the chain of the server it accepted.
    let path = temp_path("connect.pem");
    let r = run(
        &[
            "connect",
            &peer.target(),
            "--pin",
            &format!("sha256:{P256_SHA256}"),
            "--save-chain",
            &path,
            "--no-wait",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        tlskit_cli::certs::load_chain(&std::fs::read_to_string(&path).unwrap()).unwrap(),
        chain_of("p256.crt.pem")
    );
    let _ = std::fs::remove_file(&path);
    // A path that cannot be written fails the run after the observation (exit 1), and says which path.
    let r = run(
        &[
            "cert",
            &peer.target(),
            "--save-chain",
            "/no/such/dir/chain.pem",
        ],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr.contains("--save-chain /no/such/dir/chain.pem"),
        "{}",
        r.stderr
    );
}

// ---- reaching the server ----

#[test]
fn address_says_where_to_connect_and_the_name_stays_for_sni_and_the_report() {
    let peer = Listener::p256(&[]);
    let port = peer.addr.port();
    // A name that resolves nowhere: only --address can reach the listener.
    let name = format!("name.invalid:{port}");
    let r = run(&["cert", &name, "--address", "127.0.0.1", "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(field(&lines[0], "event"), Some("connected"));
    assert_eq!(field(&lines[0], "name"), Some("name.invalid"));
    assert_eq!(field(&lines[0], "address"), Some("127.0.0.1"));
    assert_eq!(lines[0].get("port").and_then(J::num), Some(f64::from(port)));
    assert_eq!(field(&lines[0], "address_source"), Some("--address"));
    assert_eq!(field(&lines[1], "sni"), Some("name.invalid"));
    assert_eq!(field(&lines[2], "address_source"), Some("--address"));
    assert_eq!(field(&lines[2], "peer"), Some(peer.target().as_str()));
    // The port of --address replaces the target's.
    let r = run(
        &[
            "cert",
            "name.invalid:1",
            "--address",
            &peer.target(),
            "--show",
            "address",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.trim(), peer.target());
    // The human report names the address and where it came from.
    let r = run(&["cert", &name, "--address", "127.0.0.1"], None);
    assert!(
        r.stdout.contains(&format!(
            "tlskit cert {name}  (peer {}, given with --address)",
            peer.target()
        )),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("  sni          name.invalid"));
    // Without --address the name does not resolve: exit 4.
    let r = run(&["cert", &name, "--timeout", "5"], None);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(
        r.stderr.contains("cannot resolve name.invalid"),
        "{}",
        r.stderr
    );

    // connect: the same flag, and the trust decision is unchanged.
    let r = run(
        &[
            "connect",
            &name,
            "--address",
            "127.0.0.1",
            "--pin",
            &format!("sha256:{P256_SHA256}"),
            "--no-wait",
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let connected = lines
        .iter()
        .find(|l| field(l, "event") == Some("connected"))
        .unwrap();
    assert_eq!(field(connected, "address_source"), Some("--address"));
    assert_eq!(field(connected, "peer"), Some(peer.target().as_str()));
    let hs = lines
        .iter()
        .find(|l| field(l, "event") == Some("handshake"))
        .unwrap();
    assert_eq!(field(hs, "sni"), Some("name.invalid"));
    let result = lines.last().unwrap();
    assert_eq!(field(result, "address"), Some("127.0.0.1"));
    assert_eq!(field(result, "address_source"), Some("--address"));
}

#[test]
fn probe_and_dtls_connect_take_the_same_reach_flags() {
    let peer = Listener::p256(&[]);
    let name = format!("name.invalid:{}", peer.addr.port());
    let r = run(
        &[
            "probe",
            &name,
            "--address",
            "127.0.0.1",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    assert_eq!(field(&lines[0], "event"), Some("connected"));
    assert_eq!(field(&lines[0], "address_source"), Some("--address"));
    let result = lines.last().unwrap();
    assert_eq!(field(result, "peer"), Some(peer.target().as_str()));
    assert!(
        lines
            .iter()
            .any(|l| field(l, "name") == Some("TLS 1.3") && field(l, "outcome") == Some("accepted")),
        "every attempt went to the address: {}",
        r.stdout
    );
    drop(peer);

    let cert = data("p256.crt.pem");
    let key = data("p256.pk8.pem");
    let dtls = Listener::start(&["dtls", "listen", "0", "--cert", &cert, "--key", &key]);
    let name = format!("name.invalid:{}", dtls.addr.port());
    let r = run(
        &[
            "dtls",
            "connect",
            &name,
            "--address",
            "127.0.0.1",
            "--insecure",
            "--send",
            "ping",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let result = result_of(&r);
    assert_eq!(field(&result, "address_source"), Some("--address"));
    assert_eq!(field(&result, "peer"), Some(dtls.target().as_str()));
    // And the usage errors are the same ones.
    let r = run(&["dtls", "connect", &name, "--ipv4", "--ipv6"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    let r = run(&["probe", &name, "--address", "not-an-address"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
}

#[test]
fn ipv4_and_ipv6_restrict_the_addresses_and_bad_combinations_are_usage_errors() {
    let peer = Listener::p256(&[]);
    let port = peer.addr.port();
    let local = format!("localhost:{port}");
    // The listener is bound to 127.0.0.1 only.
    let r = run(&["cert", &local, "--ipv4", "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(field(&lines[0], "address"), Some("127.0.0.1"));
    assert_eq!(field(&lines[0], "address_source"), Some("resolved"));
    // With --ipv6 the IPv4 address is not used: the name has no IPv6 address, or nothing listens on it. Exit 4 both ways.
    let r = run(&["cert", &local, "--ipv6", "--timeout", "5"], None);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(
        r.stderr.contains("has no IPv6 address") || r.stderr.contains("cannot connect to [::1]"),
        "{}",
        r.stderr
    );
    for (args, why) in [
        (
            vec!["--ipv4", "--ipv6"],
            "--ipv4 and --ipv6 exclude each other",
        ),
        (
            vec!["--ipv6", "--address", "127.0.0.1"],
            "--address 127.0.0.1 is not an IPv6 address",
        ),
        (
            vec!["--ipv4", "--address", "::1"],
            "--address ::1 is not an IPv4 address",
        ),
        (
            vec!["--address", "example.org"],
            "a name goes in the target",
        ),
        (vec!["--address", "127.0.0.1:0"], "port 0"),
        (vec!["--address", "127.0.0.1:99999"], "is not an IP address"),
    ] {
        let mut a = vec!["cert", local.as_str()];
        a.extend(args.iter().copied());
        let r = run(&a, None);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains(why), "{args:?}: {}", r.stderr);
    }
    // An IP literal of the other family than the one asked for.
    let r = run(&["cert", &peer.target(), "--ipv6"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("127.0.0.1 is not an IPv6 address"),
        "{}",
        r.stderr
    );
    // The forms of --address.
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    assert_eq!(
        reach::parse_address("192.0.2.7"),
        Ok((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), None))
    );
    assert_eq!(
        reach::parse_address("192.0.2.7:8443"),
        Ok((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), Some(8443)))
    );
    assert_eq!(reach::parse_address("::1"), Ok((v6, None)));
    assert_eq!(reach::parse_address("[::1]"), Ok((v6, None)));
    assert_eq!(reach::parse_address("[::1]:443"), Ok((v6, Some(443))));
    for bad in [
        "",
        "localhost",
        "1.2.3",
        "[1.2.3.4]",
        "[::1",
        "::1:443x",
        "1.2.3.4:",
    ] {
        assert!(reach::parse_address(bad).is_err(), "{bad}");
    }
}

// ---- the pre-TLS seam ----

/// A step that reads a greeting line, sends a command and reads the answer line, as an upgrade exchange would.
struct Upgrade;

impl PreTls for Upgrade {
    fn name(&self) -> &'static str {
        "upgrade"
    }
    fn run(&self, s: &mut TcpStream, target: &Target, deadline: Instant) -> Result<(), Failure> {
        let greeting = reach::read_line(s, 64, deadline)?;
        if greeting != b"READY\r\n" {
            return Err(Failure::io("unexpected greeting"));
        }
        reach::write_all(s, format!("GO {}\r\n", target.host).as_bytes(), deadline)?;
        let answer = reach::read_line(s, 64, deadline)?;
        if answer == b"OK\r\n" {
            Ok(())
        } else {
            Err(Failure::io("refused"))
        }
    }
}

fn reach_through(dial: std::net::SocketAddr, steps: Vec<Box<dyn PreTls>>) -> Reach {
    let mut r = Reach::to(Target {
        host: "server.invalid".to_owned(),
        port: 1,
    });
    r.dial = Some(Target {
        host: dial.ip().to_string(),
        port: dial.port(),
    });
    r.steps = steps;
    r
}

#[test]
fn a_pre_tls_step_runs_on_the_connection_and_leaves_the_tls_octets_in_the_socket() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(HANG)).unwrap();
        s.write_all(b"READY\r\n").unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n") {
            assert_eq!(s.read(&mut b).unwrap(), 1);
            got.push(b[0]);
        }
        // The answer and the first octets of what follows arrive in one segment: the step must not swallow them.
        s.write_all(b"OK\r\nFIRST-TLS-OCTETS").unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        (got, rest)
    });
    let reach = reach_through(addr, vec![Box::new(Upgrade)]);
    let mut reached = reach.open(HANG).expect("the step succeeds");
    assert_eq!(reached.pre_tls, ["upgrade"]);
    assert_eq!(reached.peer, addr, "the connection went to `dial`");
    let mut next = [0u8; 16];
    reached.stream.read_exact(&mut next).unwrap();
    assert_eq!(&next, b"FIRST-TLS-OCTETS");
    reached.stream.write_all(b"client-hello").unwrap();
    drop(reached);
    let (command, rest) = server.join().unwrap();
    assert_eq!(
        command, b"GO server.invalid\r\n",
        "the step is told the target, not the address it dialled"
    );
    assert_eq!(rest, b"client-hello");
}

#[test]
fn a_pre_tls_step_that_fails_ends_the_run_and_hostile_lines_are_bounded() {
    // A peer scripted by `script`: it writes the octets, then holds the connection until the client goes away.
    fn against(script: &'static [u8], close: bool) -> (Failure, Duration) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(HANG)).unwrap();
            let _ = s.write_all(script);
            if !close {
                let mut sink = Vec::new();
                let _ = s.read_to_end(&mut sink);
            }
        });
        let reach = reach_through(addr, vec![Box::new(Upgrade)]);
        let t = Instant::now();
        let e = reach
            .open(Duration::from_secs(2))
            .expect_err("the step fails");
        let took = t.elapsed();
        server.join().unwrap();
        (e, took)
    }
    // Refused by the peer.
    let (e, _) = against(b"READY\r\nNO\r\n", false);
    assert_eq!((e.code, e.message.as_str()), (4, "refused"));
    // A line that never ends: cut off at the bound, long before the peer stops.
    static LONG: [u8; 4096] = [b'A'; 4096];
    let (e, _) = against(&LONG, false);
    assert_eq!((e.code, e.kind), (1, "protocol_error"));
    assert!(e.message.contains("more than 64 octets"), "{}", e.message);
    assert!(!e.message.contains("AAAA"), "what was read is not echoed");
    // Silence: the deadline ends it.
    let (e, took) = against(b"READ", false);
    assert_eq!((e.code, e.kind), (4, "timeout"));
    assert!(took < Duration::from_secs(60), "{took:?}");
    // The peer closes in the middle of a line.
    let (e, _) = against(b"READ", true);
    assert_eq!((e.code, e.kind), (4, "io_error"));
    assert!(
        e.message
            .contains("closed the connection before the TLS handshake")
    );
}

#[test]
fn an_observation_goes_through_the_steps_of_its_reach() {
    /// A step that only counts: the listener speaks TLS from the first octet.
    struct Counted(&'static AtomicUsize);
    impl PreTls for Counted {
        fn name(&self) -> &'static str {
            "counted"
        }
        fn run(&self, _: &mut TcpStream, _: &Target, _: Instant) -> Result<(), Failure> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let peer = Listener::p256(&[]);
    let reach = reach_through(peer.addr, vec![Box::new(Counted(&RUNS))]);
    let Ok(Parsed::Args(args)) = parse(&tlskit_cli::cert::spec(), &["server.invalid:1".to_owned()])
    else {
        panic!("the arguments parse")
    };
    let settings =
        tlskit_cli::observe::widened(ClientSettings::from_args(&args, "server.invalid").unwrap());
    let seen = tlskit_cli::observe::observe(&reach, &settings, HANG).expect("observed");
    assert_eq!(RUNS.load(Ordering::SeqCst), 1);
    assert_eq!(seen.pre_tls, ["counted"]);
    assert_eq!(seen.sni.as_deref(), Some("server.invalid"));
    assert_eq!(seen.peer, peer.addr);
    assert_eq!(seen.chain, chain_of("p256.crt.pem"));
    // The observation offers the schemes a default hello lacks, so that such a server can be looked at.
    for s in tlskit_cli::observe::EXTRA_SCHEMES {
        assert!(settings.sigalgs.contains(&s), "{s:#06x}");
    }
}

#[test]
fn text_from_a_peer_cannot_carry_control_characters_to_the_terminal() {
    use tlskit_cli::names::safe_text;
    assert_eq!(safe_text("CN=plain, O=Org"), "CN=plain, O=Org");
    assert_eq!(safe_text("a\nb"), "a\\u{000a}b");
    assert_eq!(safe_text("a\rb\tc"), "a\\u{000d}b\\u{0009}c");
    assert_eq!(safe_text("\u{1b}[31mred"), "\\u{001b}[31mred");
    assert_eq!(
        safe_text("x\u{7f}\u{85}\u{9b}"),
        "x\\u{007f}\\u{0085}\\u{009b}"
    );
    assert_eq!(safe_text("a\u{2028}b\u{2029}"), "a\\u{2028}b\\u{2029}");
    assert_eq!(safe_text("\u{202e}evil\u{2066}"), "\\u{202e}evil\\u{2066}");
    assert_eq!(safe_text("naïve 日本"), "naïve 日本");
}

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

/// A certificate over the key of the P-256 fixture whose subject and issuer common name is `cn` (a `UTF8String`).
fn cert_named(cn: &[u8]) -> Vec<u8> {
    let cat =
        |parts: &[&[u8]]| -> Vec<u8> { parts.iter().flat_map(|p| p.iter().copied()).collect() };
    let sigalg = tlv(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let time = tlv(0x17, b"250101000000Z");
    let validity = tlv(0x30, &cat(&[&time, &time]));
    let atv = tlv(
        0x30,
        &cat(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, cn)]),
    );
    let name = tlv(0x30, &tlv(0x31, &atv));
    let spki = tlskit_pki::spki::spki_of_certificate(&chain_of("p256.crt.pem")[0])
        .unwrap()
        .to_vec();
    let tbs = tlv(
        0x30,
        &cat(&[
            &[0xa0, 0x03, 0x02, 0x01, 0x02],
            &[0x02, 0x01, 0x01],
            &sigalg,
            &name,
            &validity,
            &name,
            &spki,
        ]),
    );
    tlv(0x30, &cat(&[&tbs, &sigalg, &[0x03, 0x02, 0x00, 0x00]]))
}

#[test]
fn a_hostile_name_in_a_certificate_stays_one_harmless_line() {
    // An escape sequence and a line that pretends to be a second value.
    let der = cert_named(b"evil\x1b[2J\r\nsha256:0000 \xe2\x80\xae");
    // A plain name comes through as it is: the test would pass for the wrong reason if nothing parsed.
    let plain = run(
        &["cert", "-", "--show", "subject"],
        Some(&cert_named(b"plain")),
    );
    assert_eq!(
        (plain.code, plain.stdout.as_str()),
        (0, "CN=plain\n"),
        "{}",
        plain.stderr
    );
    for args in [
        vec!["cert", "-", "--show", "subject,issuer"],
        vec!["cert", "-"],
        vec!["cert", "-", "--json"],
    ] {
        let r = run(&args, Some(&der));
        assert_eq!(r.code, 0, "{args:?}: {}", r.stderr);
        for out in [&r.stdout, &r.stderr] {
            assert!(
                !out.chars()
                    .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
                "{args:?}: a control character reached the output: {out:?}"
            );
        }
        assert!(
            !r.stdout
                .lines()
                .any(|l| l.trim_start().starts_with("sha256:0000")),
            "{args:?}: the name started a line of its own:\n{}",
            r.stdout
        );
        if args.contains(&"--show") {
            assert_eq!(
                r.stdout.lines().count(),
                2,
                "two fields, two lines: {:?}",
                r.stdout
            );
            assert!(r.stdout.contains("evil"), "{:?}", r.stdout);
        }
    }
}
