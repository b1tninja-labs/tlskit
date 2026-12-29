//! `listen` and `dtls listen` check `--key` against the leaf of `--cert` before they open a socket.

// Test code: the support module is shared and not every helper is used here.
#![allow(clippy::pedantic, dead_code)]

mod support;

use std::net::{TcpListener, UdpSocket};

use support::{data, run};

/// The port is taken by the test, so a listener that got as far as binding it would fail with another code and message
/// (and could not be left serving).
fn refused(command: &[&str], port: u16) {
    let port = port.to_string();
    let (cert, key) = (data("p256.crt.pem"), data("p384.pk8.pem"));
    let mut args = command.to_vec();
    args.extend([port.as_str(), "--cert", &cert, "--key", &key]);
    let r = run(&args, None);
    assert_eq!(r.code, 2, "{command:?}: {}", r.stderr);
    assert!(
        r.stderr
            .contains("the private key does not belong to the certificate"),
        "{command:?}: {}",
        r.stderr
    );
    assert!(!r.stderr.contains("listening on"), "{}", r.stderr);
}

#[test]
fn listen_refuses_a_key_of_another_certificate_at_start_up() {
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    refused(&["listen"], held.local_addr().unwrap().port());
}

#[test]
fn dtls_listen_refuses_a_key_of_another_certificate_at_start_up() {
    let held = UdpSocket::bind("127.0.0.1:0").unwrap();
    refused(&["dtls", "listen"], held.local_addr().unwrap().port());
}
