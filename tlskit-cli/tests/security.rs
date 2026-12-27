//! Fail-closed behaviour of the command line: a random source that fails, what a session file may be resumed under,
//! the permissions of the files that hold secrets, wiping, and address fallback.

mod support;

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use support::{Listener, data, pin_of, run};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{self, FailClosedRandom, ProtocolVersion, Random, RandomError, RandomFailure};
use tlskit::tls13_server_resume::{Resumption13, TicketKey};
use tlskit::{dtls, dtls_server, tls12, tls12_server, tls13_server};
use tlskit_cli::secrets::{Guarded, TicketSecret};
use tlskit_cli::session::{self, Stored};
use tlskit_cli::trust::InsecureAcceptAny;
use tlskit_io::engine::{DatagramEngine, StreamEngine};

// ---- a random source that fails ----

struct NoEntropy;

impl Random for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

fn failing() -> (FailClosedRandom, RandomFailure) {
    FailClosedRandom::new(Box::new(NoEntropy))
}

fn p256() -> (Vec<Vec<u8>>, tlskit_pki::key::PrivateKey) {
    let read = |n: &str| std::fs::read_to_string(data(n)).unwrap();
    (
        tlskit_cli::certs::load_chain(&read("p256.crt.pem")).unwrap(),
        tlskit_cli::certs::load_private_key(&read("p256.pk8.pem")).unwrap(),
    )
}

fn client(version: ProtocolVersion) -> tls::Client<InsecureAcceptAny> {
    let mut b = tls::Config::builder();
    b.floor = version;
    b.ceiling = version;
    b.cipher_suites
        .retain(|s| (0x1301..=0x1305).contains(s) == (version == ProtocolVersion::Tls13));
    tls::Client::new(
        b.build().unwrap(),
        tlskit_io::random::boxed(),
        InsecureAcceptAny::new().0,
    )
    .unwrap()
}

/// Feeds the two engines each other's output until the server fails or both are silent; returns what the server sent
/// in the call that failed.
fn until_server_fails(
    client: &mut impl StreamEngine,
    server: &mut impl StreamEngine,
) -> Option<Vec<u8>> {
    for _ in 0..8 {
        let to_server = client.take_output();
        if to_server.is_empty() {
            break;
        }
        let r = server.handle_input(&to_server, 0);
        let out = server.take_output();
        if r.is_err() {
            return Some(out);
        }
        client.handle_input(&out, 0).unwrap();
    }
    None
}

#[test]
fn a_tls12_server_whose_random_source_failed_sends_nothing() {
    let (chain, key) = p256();
    let signer = tlskit_cli::certs::server_signer12(key).unwrap();
    let cfg = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(chain, signer)]);
    let (rng, failure) = failing();
    let server = tls12_server::Server::new(cfg, Box::new(rng)).unwrap();
    let mut server = Guarded::new(server, failure);
    let sent = until_server_fails(&mut client(ProtocolVersion::Tls12), &mut server);
    assert_eq!(sent, Some(Vec::new()), "no ServerHello from zero octets");
    assert!(!server.is_established() && server.poll_event().is_none());
    assert!(server.send_application_data(b"x").is_err() && server.take_output().is_empty());
}

#[test]
fn a_tls13_ticket_is_never_sealed_after_the_random_source_failed() {
    let (chain, key) = p256();
    let tlskit_pki::key::PrivateKey::P256(key) = key else {
        panic!("a P-256 fixture")
    };
    let cfg = tls13_server::ServerConfig {
        certificate_chain: chain,
        ..tls13_server::ServerConfig::default()
    };
    let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
    let (rng, failure) = failing();
    let server = tls13_server::Server::new(cfg, inputs, EcdsaSigner::p256(key))
        .unwrap()
        .with_resumption(Resumption13::new(TicketKey::new([9; 32]), Box::new(rng)))
        .unwrap();
    let mut server = Guarded::new(server, failure);
    let sent = until_server_fails(&mut client(ProtocolVersion::Tls13), &mut server);
    // The failing call is the one that takes the client's Finished and draws the ticket nonce.
    assert_eq!(sent, Some(Vec::new()), "no ticket under an all-zero nonce");
    assert!(!server.is_established());
}

#[test]
fn a_dtls_server_whose_random_source_failed_sends_nothing() {
    let (chain, key) = p256();
    let signer = tlskit_cli::certs::server_signer12(key).unwrap();
    let tls = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(chain, signer)]);
    let cfg = dtls_server::Config::new(tls, b"peer".to_vec(), [1; 32]);
    let (rng, failure) = failing();
    let server = dtls_server::Server::new(cfg, Box::new(rng)).unwrap();
    let mut server = Guarded::new(server, failure);
    let client_cfg = dtls::Config {
        tls: tls12::Config {
            server_name: Some("lab".to_owned()),
            ..tls12::Config::default()
        },
        ..dtls::Config::default()
    };
    let mut client = dtls::Client::new(
        client_cfg,
        Box::new(tlskit_io::random::fail_closed().0),
        InsecureAcceptAny::new().0,
        0,
    )
    .unwrap();
    let mut failed = false;
    for _ in 0..8 {
        while let Some(d) = DatagramEngine::poll_transmit(&mut client) {
            failed |= server.handle_datagram(0, &d).is_err();
        }
        while let Some(d) = server.poll_transmit() {
            assert!(!failed, "a datagram after the random source failed");
            DatagramEngine::handle_datagram(&mut client, 0, &d).unwrap();
        }
    }
    assert!(failed && !server.is_established());
}

/// `listen` and `dtls listen` cannot be given a failing source from outside, so their wiring is checked in the source:
/// each keeps the failure handle and puts the engine behind it, and the listener holds one wiping ticket key.
#[test]
fn the_listeners_keep_the_failure_handle() {
    for (name, source) in [
        ("listen.rs", include_str!("../src/listen.rs")),
        ("dtls_cmd.rs", include_str!("../src/dtls_cmd.rs")),
    ] {
        assert!(!source.contains("fail_closed().0"), "{name}");
        assert!(source.contains("Guarded::new("), "{name}");
    }
    let listen = include_str!("../src/listen.rs");
    assert!(listen.contains("ticket_key: TicketSecret,"));
    assert!(!listen.contains("TicketKey::new"));
}

// ---- wiping ----

/// Compiles only while `T` has a `Drop` of its own.
#[allow(drop_bounds)]
fn has_drop<T: Drop>() {}

#[test]
fn the_ticket_key_and_stored_secrets_are_wiped() {
    let mut key = TicketSecret::filled(|k| {
        k.fill(7);
        Ok::<(), ()>(())
    })
    .unwrap();
    assert!(!key.is_wiped() && std::mem::needs_drop::<TicketSecret>());
    assert_eq!(format!("{key:?}"), "TicketSecret(<redacted>)");
    key.wipe();
    assert!(key.is_wiped());

    has_drop::<Stored>();
    let mut s = stored();
    s.wipe();
    let Stored::Tls12 {
        main_secret,
        ticket,
        ..
    } = &s
    else {
        unreachable!()
    };
    assert!(main_secret.iter().all(|b| *b == 0));
    assert!(ticket.as_ref().unwrap().iter().all(|b| *b == 0));
}

// ---- the files that hold secrets ----

fn temp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tlskit-cli-sec-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn stored() -> Stored {
    Stored::Tls12 {
        server: "s".to_owned(),
        suite: 0xc02b,
        session_id: vec![1, 2],
        main_secret: vec![0xab; 48],
        ems: true,
        created_unix_ms: 1,
        ticket: Some(vec![0xcd; 8]),
    }
}

/// The session file is a new file renamed over the old one: another link to the old file never sees the secrets.
#[test]
fn the_session_file_is_replaced_not_rewritten() {
    let (file, link) = (temp("replaced"), temp("replaced-link"));
    std::fs::write(&file, "old").unwrap();
    std::fs::hard_link(&file, &link).unwrap();
    session::write_with_trust(&file, &stored(), Some("insecure")).unwrap();
    assert_eq!(std::fs::read_to_string(&link).unwrap(), "old");
    assert_eq!(
        session::read_with_trust(&file).unwrap(),
        Some((stored(), Some("insecure".to_owned())))
    );
    // Nothing is left beside it, and a directory is not replaced.
    let name = file.file_name().unwrap().to_str().unwrap().to_owned();
    let beside = std::fs::read_dir(file.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("{name}."))
        })
        .count();
    assert_eq!(beside, 0);
    assert!(session::write(&std::env::temp_dir(), &stored()).is_err());
    for p in [file, link] {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(unix)]
#[test]
fn an_existing_wide_secret_file_ends_at_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let (s, k) = (temp("mode-session"), temp("mode-keylog"));
    for p in [&s, &k] {
        std::fs::write(p, "").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    session::write(&s, &stored()).unwrap();
    tlskit_cli::keylog::append(&k, &["X".to_owned()]).unwrap();
    assert_eq!((mode(&s), mode(&k)), (0o600, 0o600));
    for p in [s, k] {
        let _ = std::fs::remove_file(p);
    }
}

// ---- resumption and the trust setting ----

fn connect(target: &str, file: &Path, max: &str, trust: &[&str]) -> support::Run {
    let mut a = vec![
        "connect",
        target,
        "--max-version",
        max,
        "--send",
        "x",
        "--idle",
        "100",
        "--session-file",
        file.to_str().unwrap(),
    ];
    a.extend_from_slice(trust);
    run(&a, None)
}

/// A resumed handshake calls no Authenticator, so a stored session is offered only under the trust setting it was
/// made under.
#[test]
fn a_session_is_resumed_only_under_the_trust_setting_that_stored_it() {
    let l = Listener::p256(&[]);
    let t = l.target();
    let own = pin_of("p256.crt.pem", true);
    let other = pin_of("rsa.crt.pem", true);
    let resumed = |r: &support::Run| r.stderr.contains("resumed      yes");
    for max in ["1.3", "1.2"] {
        let f = temp(&format!("trust-{max}"));
        assert_eq!(connect(&t, &f, max, &["--insecure"]).code, 0);
        // Another key's pin, and no pin at all: a full handshake, refused.
        for trust in [&["--pin", other.as_str()][..], &[]] {
            let r = connect(&t, &f, max, trust);
            assert_eq!(r.code, 3, "{max} {trust:?}\n{}", r.stderr);
            assert!(!resumed(&r), "{}", r.stderr);
        }
        // The refused runs did not offer the session, so it is still there for the run that made it.
        let r = connect(&t, &f, max, &["--insecure"]);
        assert!(r.code == 0 && resumed(&r), "{max}\n{}", r.stderr);
        // A matching pin does not inherit an --insecure session either; its own it resumes.
        let r = connect(&t, &f, max, &["--pin", &own]);
        assert!(r.code == 0 && !resumed(&r), "{max}\n{}", r.stderr);
        let r = connect(&t, &f, max, &["--pin", &own]);
        assert!(r.code == 0 && resumed(&r), "{max}\n{}", r.stderr);
        // A file that does not say how the server was authenticated is not resumed.
        let text = std::fs::read_to_string(&f).unwrap();
        let without: String = text
            .split_inclusive('\n')
            .filter(|l| !l.starts_with("trust "))
            .collect();
        assert_ne!(text, without);
        std::fs::write(&f, without).unwrap();
        let r = connect(&t, &f, max, &["--pin", &own]);
        assert!(r.code == 0 && !resumed(&r), "{max}\n{}", r.stderr);
        let _ = std::fs::remove_file(&f);
    }
}

// ---- address fallback ----

/// The addresses of `localhost` when there is more than one; the listener goes on the last, so that the first answers
/// nothing.
fn last_of_localhost() -> Option<SocketAddr> {
    let all: Vec<SocketAddr> = ("localhost", 1u16).to_socket_addrs().unwrap().collect();
    if all.len() < 2 || all.first().map(SocketAddr::ip) == all.last().map(SocketAddr::ip) {
        eprintln!("this machine gives `localhost` one address: fallback was not run");
        return None;
    }
    all.last().copied()
}

#[test]
fn connect_and_dtls_connect_try_the_next_address() {
    let Some(last) = last_of_localhost() else {
        return;
    };
    let bind = last.ip().to_string();
    let cert = data("p256.crt.pem");
    let key = data("p256.pk8.pem");
    for (listen, connect) in [
        (&["listen"][..], &["connect"][..]),
        (&["dtls", "listen"], &["dtls", "connect"]),
    ] {
        let mut args = listen.to_vec();
        args.extend(["0", "--cert", &cert, "--key", &key, "--bind", &bind]);
        let l = Listener::start(&args);
        let target = format!("localhost:{}", l.addr.port());
        let mut args = connect.to_vec();
        args.extend([
            target.as_str(),
            "--insecure",
            "--send",
            "ping",
            "--idle",
            "100",
            "--timeout",
            "30",
        ]);
        let r = run(&args, None);
        assert_eq!((r.code, r.stdout.as_str()), (0, "ping"), "{}", r.stderr);
        assert!(
            r.stderr.contains(&format!("peer {}", l.addr)),
            "{}",
            r.stderr
        );
    }
}

// ---- the library ----

#[test]
fn the_library_says_it_has_no_stable_api() {
    assert!(include_str!("../src/lib.rs").contains("#![doc(hidden)]"));
    assert!(include_str!("../README.md").contains("no stable API"));
}
