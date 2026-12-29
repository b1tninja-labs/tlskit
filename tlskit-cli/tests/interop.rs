//! Interoperability with the system's `openssl` over loopback (`ROADMAP.md` D39), both ways: `tlskit connect`, the
//! library's client, against `openssl s_server`, and `openssl s_client` against `tlskit listen`, its server.
//!
//! Off by default: the tests return at once unless `TLSKIT_INTEROP` is set, so no third-party peer runs in an
//! ordinary `cargo test`. `TLSKIT_OPENSSL` names the program (default: `openssl` on the path). Set, a missing or
//! failing `openssl` is a test failure. Only the processes started here are stopped.
//!
//!     TLSKIT_INTEROP=1 cargo test -p tlskit-cli --test interop -- --nocapture

mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tlskit_cli::out::exit;

use support::{HANG, HANG_SECS, Listener, data, pin_of, run};

/// Stops and reaps the child when the test leaves, however it leaves.
struct Owned(Child);

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn openssl() -> Option<String> {
    if std::env::var_os("TLSKIT_INTEROP").is_none() {
        eprintln!("skipped: set TLSKIT_INTEROP=1 to run against the system openssl");
        return None;
    }
    Some(std::env::var("TLSKIT_OPENSSL").unwrap_or_else(|_| "openssl".to_owned()))
}

const VERSIONS: [(&str, &str, &str); 2] =
    [("-tls1_2", "1.2", "TLSv1.2"), ("-tls1_3", "1.3", "TLSv1.3")];

#[test]
fn the_client_talks_to_openssl_s_server() {
    let Some(program) = openssl() else { return };
    for kind in ["p256", "rsa"] {
        for (flag, version, name) in VERSIONS {
            let port = TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .expect("a free port")
                .port();
            let address = format!("127.0.0.1:{port}");
            let child = Command::new(&program)
                .args(["s_server", "-accept", &address, "-www", flag])
                .args(["-cert", &data(&format!("{kind}.crt.pem"))])
                .args(["-key", &data(&format!("{kind}.pk8.pem"))])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn openssl s_server");
            let mut server = Owned(child);
            let mut out = BufReader::new(server.0.stdout.take().expect("stdout"));
            let mut line = String::new();
            while !line.starts_with("ACCEPT") {
                line.clear();
                assert_ne!(
                    out.read_line(&mut line).expect("read"),
                    0,
                    "s_server ended early"
                );
            }
            // Drained so that the server never blocks on a full pipe.
            std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
            let pin = pin_of(&format!("{kind}.crt.pem"), false);
            let got = run(
                &[
                    "connect",
                    &address,
                    "--pin",
                    &pin,
                    "--min-version",
                    version,
                    "--max-version",
                    version,
                    "--send",
                    "GET / HTTP/1.0\r\n\r\n",
                    "--timeout",
                    HANG_SECS,
                ],
                None,
            );
            assert_eq!(got.code, exit::OK, "{kind} {name}: {}", got.stderr);
            // The status page names the negotiated version.
            assert!(got.stdout.contains(name), "{kind} {name}: {}", got.stdout);
        }
    }
}

#[test]
fn openssl_s_client_talks_to_the_server() {
    let Some(program) = openssl() else { return };
    for kind in ["p256", "rsa"] {
        for (flag, _, name) in VERSIONS {
            let server = Listener::with(kind, &["--once", "--reply", "pong from tlskit"]);
            let cert = data(&format!("{kind}.crt.pem"));
            let child = Command::new(&program)
                .args(["s_client", "-connect", &server.target(), flag, "-quiet"])
                .args(["-CAfile", &cert, "-verify_return_error"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn openssl s_client");
            let mut client = Owned(child);
            let mut stdin = client.0.stdin.take().expect("stdin");
            stdin.write_all(b"ping\n").expect("write");
            let deadline = Instant::now() + HANG;
            while client.0.try_wait().expect("wait").is_none() {
                assert!(Instant::now() < deadline, "{kind} {name}: s_client hung");
                std::thread::sleep(Duration::from_millis(20));
            }
            let mut got = String::new();
            let mut err = String::new();
            let _ = client
                .0
                .stdout
                .take()
                .expect("stdout")
                .read_to_string(&mut got);
            let _ = client
                .0
                .stderr
                .take()
                .expect("stderr")
                .read_to_string(&mut err);
            assert!(
                got.contains("pong from tlskit"),
                "{kind} {name}: {got:?} {err}"
            );
        }
    }
}
