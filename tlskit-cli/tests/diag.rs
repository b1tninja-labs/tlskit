//! `dtls connect --dtls-version 1.3` with `--show` and `--save-chain`, the key check of `connect --cert`, and what
//! `probe` asks about EdDSA, CCM and x448. Every peer is on loopback.

// Test code: the support module is shared and not every helper is used here.
#![allow(clippy::pedantic, dead_code)]

mod support;

use std::net::{TcpListener, UdpSocket};
use std::thread::JoinHandle;

use support::{HANG, HANG_SECS, J, Listener, data, json_lines, pin_of, run};
use tlskit::dtls13_server::{Config, Server};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::DatagramEngine;
use tlskit_io::udp::UdpDriver;
use tlskit_pki::credential::Credential;

/// A DTLS 1.3 server of the library on loopback, for one association: it echoes until the client closes.
fn dtls13_peer() -> (String, JoinHandle<bool>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    let t = std::thread::spawn(move || {
        socket.set_read_timeout(Some(HANG)).unwrap();
        let mut buf = vec![0u8; 65_536];
        let Ok((n, peer)) = socket.recv_from(&mut buf) else {
            return false;
        };
        socket.connect(peer).unwrap();
        let credential =
            Credential::from_pem_files(data("p256.crt.pem"), data("p256.pk8.pem")).unwrap();
        let cfg = Config::new(
            credential.chain().to_vec(),
            peer.to_string().into_bytes(),
            [7; 32],
        );
        let signer = credential.signer(tlskit_io::random::boxed()).unwrap();
        let mut engine = Server::new(cfg, tlskit_io::random::boxed(), signer).unwrap();
        let clock = MonotonicClock::new();
        DatagramEngine::handle_datagram(&mut engine, clock.now_ms(), &buf[..n]).unwrap();
        let mut d = UdpDriver::new(engine, socket, clock).unwrap();
        if d.handshake(HANG).is_err() {
            return false;
        }
        while let Ok(Some(data)) = d.recv(HANG) {
            if d.send(&data).is_err() {
                break;
            }
        }
        true
    });
    (addr, t)
}

fn temp(name: &str) -> String {
    std::env::temp_dir()
        .join(format!("tlskit-cli-diag-{}-{name}", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

fn certificate_blocks(path: &str) -> usize {
    let text = std::fs::read_to_string(path).unwrap();
    let _ = std::fs::remove_file(path);
    text.matches("-----BEGIN CERTIFICATE-----").count()
}

#[test]
fn dtls_connect_speaks_dtls_13_when_asked() {
    let (addr, peer) = dtls13_peer();
    let pin = pin_of("p256.crt.pem", false);
    let saved = temp("dtls13.pem");
    let r = run(
        &[
            "dtls",
            "connect",
            &addr,
            "--dtls-version",
            "1.3",
            "--pin",
            &pin,
            "--send",
            "ping",
            "--save-chain",
            &saved,
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "ping", "{}", r.stderr);
    assert!(r.stderr.contains("version      DTLS 1.3"), "{}", r.stderr);
    assert!(r.stderr.contains("TLS_AES_128_GCM_SHA256"), "{}", r.stderr);
    assert!(r.stderr.contains("(verified under the leaf key)"));
    assert_eq!(certificate_blocks(&saved), 1);
    assert!(peer.join().unwrap());
}

#[test]
fn dtls_connect_shows_facts_on_stdout_in_both_versions() {
    let pin = pin_of("p256.crt.pem", false);
    let show = |addr: &str, version: &str| {
        let r = run(
            &[
                "dtls",
                "connect",
                addr,
                "--dtls-version",
                version,
                "--pin",
                &pin,
                "--show",
                "version,pin,suite,chain-length",
                "--timeout",
                HANG_SECS,
            ],
            None,
        );
        assert_eq!(r.code, 0, "{version}: {}", r.stderr);
        r.stdout
    };
    let (addr, peer) = dtls13_peer();
    assert_eq!(
        show(&addr, "1.3"),
        format!("TLS 1.3\n{pin}\nTLS_AES_128_GCM_SHA256\n1\n")
    );
    assert!(peer.join().unwrap());

    let l = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &data("p256.crt.pem"),
        "--key",
        &data("p256.pk8.pem"),
    ]);
    let text = show(&l.target(), "1.2");
    assert!(
        text.starts_with(&format!("TLS 1.2\n{pin}\nTLS_ECDHE_ECDSA_WITH_")),
        "{text}"
    );
}

#[test]
fn dtls_connect_refuses_what_it_cannot_answer_before_any_datagram() {
    let held = UdpSocket::bind("127.0.0.1:0").unwrap();
    held.set_nonblocking(true).unwrap();
    let addr = held.local_addr().unwrap().to_string();
    for (extra, says) in [
        (&["--dtls-version", "1.1"][..], "is not 1.2 or 1.3"),
        (
            &["--dtls-version", "1.3", "--ems", "off"],
            "DTLS 1.2 policy",
        ),
        (&["--show", "group"], "cannot tell"),
        (&["--show", "server-extensions"], "cannot tell"),
        (&["--show", "pin", "--send", "x"], "exchanges no data"),
    ] {
        let mut args = vec!["dtls", "connect", &addr, "--insecure", "--timeout", "1"];
        args.extend_from_slice(extra);
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{extra:?}: {}", r.stderr);
        assert!(r.stderr.contains(says), "{extra:?}: {}", r.stderr);
    }
    assert!(
        held.recv_from(&mut [0; 2048]).is_err(),
        "a datagram was sent"
    );
}

#[test]
fn connect_refuses_a_client_key_of_another_certificate_before_connecting() {
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    held.set_nonblocking(true).unwrap();
    let addr = held.local_addr().unwrap().to_string();
    let r = run(
        &[
            "connect",
            &addr,
            "--insecure",
            "--cert",
            &data("p256.crt.pem"),
            "--key",
            &data("p384.pk8.pem"),
            "--timeout",
            "1",
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("the private key does not belong to the certificate"),
        "{}",
        r.stderr
    );
    assert!(held.accept().is_err(), "a connection was made");
}

/// A server limited to CCM and x448 with an Ed25519 key: the version attempts must find it, and each of the three must
/// be reported.
#[test]
fn probe_asks_about_ed25519_ccm_and_x448() {
    let l = Listener::with(
        "ed25519",
        &[
            "--suites",
            "TLS_AES_128_CCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
            "--groups",
            "x448",
        ],
    );
    let r = run(
        &[
            "probe",
            &l.target(),
            "--json",
            "--concurrency",
            "4",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    let outcome = |category: &str, name: &str, version: &str| {
        let text = |j: &J, k: &str| j.get(k).and_then(J::str).map(str::to_owned);
        lines
            .iter()
            .find(|j| {
                text(j, "category").as_deref() == Some(category)
                    && text(j, "name").as_deref() == Some(name)
                    && text(j, "version").as_deref() == Some(version)
            })
            .and_then(|j| text(j, "outcome"))
            .unwrap_or_else(|| panic!("no line for {category} {name} {version}"))
    };
    for (version, suite) in [
        ("TLS 1.3", "TLS_AES_128_CCM_SHA256 (0x1304)"),
        ("TLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM (0xc0ac)"),
    ] {
        assert_eq!(outcome("version", version, version), "accepted");
        assert_eq!(outcome("suite", suite, version), "accepted");
        assert_eq!(outcome("group", "x448", version), "accepted");
        assert_eq!(outcome("sigalg", "ed25519", version), "accepted");
        assert_eq!(outcome("sigalg", "ed448", version), "rejected");
    }
}

/// The lines of a key log as `(label, random, secret)`; the file is removed.
fn key_log_lines(path: &str) -> Vec<(String, String, String)> {
    let text = std::fs::read_to_string(path).unwrap();
    let _ = std::fs::remove_file(path);
    text.lines()
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 3, "{l}");
            (f[0].to_owned(), f[1].to_owned(), f[2].to_owned())
        })
        .collect()
}

#[test]
fn dtls_connect_writes_the_key_log_the_user_names_in_both_versions() {
    let pin = pin_of("p256.crt.pem", false);
    let go = |addr: &str, version: &str, extra: &[&str]| {
        let mut a = vec![
            "dtls",
            "connect",
            addr,
            "--dtls-version",
            version,
            "--pin",
            &pin,
            "--send",
            "x",
            "--timeout",
            HANG_SECS,
        ];
        a.extend_from_slice(extra);
        let r = run(&a, None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        r
    };
    let cert = data("p256.crt.pem");
    let key = data("p256.pk8.pem");
    for (version, want) in [
        ("1.2", &["CLIENT_RANDOM"][..]),
        (
            "1.3",
            &[
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                "CLIENT_TRAFFIC_SECRET_0",
                "SERVER_TRAFFIC_SECRET_0",
                "EXPORTER_SECRET",
            ],
        ),
    ] {
        let listener = (version == "1.2").then(|| {
            Listener::start(&[
                "dtls",
                "listen",
                "0",
                "--cert",
                &cert,
                "--key",
                &key,
                "--timeout",
                HANG_SECS,
            ])
        });
        let (addr, peer) = match &listener {
            Some(l) => (l.target(), None),
            None => {
                let (addr, t) = dtls13_peer();
                (addr, Some(t))
            }
        };
        let path = temp(&format!("dtls-keys-{version}"));
        let r = go(&addr, version, &["--keylog", &path]);
        let lines = key_log_lines(&path);
        assert_eq!(
            lines.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
            want,
            "{version}"
        );
        for (_, random, secret) in &lines {
            assert_eq!(random.len(), 64);
            assert!(!r.stderr.contains(secret) && !r.stdout.contains(secret));
        }
        assert!(r.stderr.contains("line(s) appended"), "{}", r.stderr);
        if let Some(t) = peer {
            assert!(t.join().unwrap());
        }
    }
}

#[test]
fn a_handshake_that_fails_leaves_the_secrets_derived_before_the_failure() {
    // The pin is another certificate's: the client has the handshake secrets and refuses the server's chain.
    let l = Listener::p256(&[]);
    let path = temp("failed-keys");
    let other = pin_of("p521.crt.pem", false);
    let r = run(
        &["connect", &l.target(), "--pin", &other, "--keylog", &path],
        None,
    );
    assert_ne!(r.code, 0, "{}", r.stderr);
    let labels: Vec<String> = key_log_lines(&path).into_iter().map(|l| l.0).collect();
    assert_eq!(
        labels,
        [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET"
        ]
    );
    assert!(r.stderr.contains("2 line(s) appended"), "{}", r.stderr);
}
