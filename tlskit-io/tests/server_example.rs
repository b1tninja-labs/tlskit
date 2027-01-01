//! `examples/tls_server.rs`, the server of `docs/usage.md` section 11, run against clients that behave and clients that
//! break each of its limits. Loopback only.

#[path = "../examples/tls_server.rs"]
#[allow(dead_code)]
mod tls_server;

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tls_server::common::{self, Pinned};
use tls_server::{Echo, Limits};
use tlskit::tls;
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::tcp::TcpDriver;

/// A bound on anything that should happen: a test that reaches it has failed.
const HANG: Duration = Duration::from_secs(30);

/// A deadline short enough to wait for.
const SHORT: Duration = Duration::from_millis(300);

fn server(limits: Limits) -> (Arc<Echo>, TcpListener, Pinned) {
    let (key, certificate, trust) = common::server_identity();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        Arc::new(Echo::new(key, certificate, limits)),
        listener,
        trust,
    )
}

fn dial(listener: &TcpListener) -> TcpStream {
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    stream.set_read_timeout(Some(HANG)).unwrap();
    stream
}

fn connect(listener: &TcpListener, trust: Pinned) -> TcpDriver<tls::Client<Pinned>> {
    connect_with(listener, tls::Config::builder(), trust)
}

fn connect_with(
    listener: &TcpListener,
    config: tls::ConfigBuilder,
    trust: Pinned,
) -> TcpDriver<tls::Client<Pinned>> {
    TcpDriver::connect(
        "127.0.0.1",
        listener.local_addr().unwrap().port(),
        config,
        trust,
        MonotonicClock::new(),
        HANG,
    )
    .unwrap()
}

/// Accepts one connection in the background; what it ended with.
fn accept(
    echo: &Arc<Echo>,
    listener: &TcpListener,
) -> std::thread::JoinHandle<Option<Result<(), DriveError>>> {
    let echo = Arc::clone(echo);
    let listener = listener.try_clone().unwrap();
    std::thread::spawn(move || {
        echo.accept_one(&listener)
            .unwrap()
            .map(|connection| connection.join().unwrap())
    })
}

#[test]
fn a_client_that_behaves_is_echoed_and_its_slot_is_given_back() {
    let (echo, listener, trust) = server(Limits::default());
    let served = accept(&echo, &listener);
    let mut client = connect(&listener, trust);
    client.send(b"ping").unwrap();
    assert_eq!(client.recv(HANG).unwrap(), Some(b"ping".to_vec()));
    client.close().unwrap();
    assert!(matches!(served.join().unwrap(), Some(Ok(()))));
    assert_eq!(echo.open(), 0);
}

#[test]
fn a_tls12_client_that_closes_first_ends_cleanly() {
    let (echo, listener, trust) = server(Limits::default());
    let served = accept(&echo, &listener);
    let tls12 = tls::Config::builder()
        .with_floor(tls::ProtocolVersion::Tls12)
        .with_ceiling(tls::ProtocolVersion::Tls12)
        .with_cipher_suites(vec![0xc02b]);
    let mut client = connect_with(&listener, tls12, trust);
    client.send(b"ping").unwrap();
    assert_eq!(client.recv(HANG).unwrap(), Some(b"ping".to_vec()));
    client.close().unwrap();
    let end = served.join().unwrap().expect("served");
    assert!(end.is_ok(), "{end:?}");
}

#[test]
fn a_connection_over_the_cap_is_closed_unserved() {
    let (echo, listener, _) = server(Limits {
        connections: 1,
        ..Limits::default()
    });
    let held = dial(&listener);
    let first = echo.accept_one(&listener).unwrap().expect("the one slot");
    let mut refused = dial(&listener);
    assert!(echo.accept_one(&listener).unwrap().is_none());
    assert_eq!(refused.read(&mut [0; 1]).unwrap_or(0), 0);
    assert_eq!(echo.open(), 1);
    drop(held);
    assert!(first.join().unwrap().is_err());
    assert_eq!(echo.open(), 0);
}

#[test]
fn a_handshake_that_trickles_ends_at_the_deadline() {
    let (echo, listener, _) = server(Limits {
        handshake: SHORT,
        ..Limits::default()
    });
    let mut client = dial(&listener);
    let served = accept(&echo, &listener);
    let start = Instant::now();
    // One octet of a hello at a time, each well within any per-read timeout.
    let hello = [22, 3, 1, 0, 200, 1, 0, 0, 196];
    for octet in hello.iter().chain(std::iter::repeat_n(&0, 100)) {
        if served.is_finished() || client.write_all(&[*octet]).is_err() {
            break;
        }
        std::thread::sleep(SHORT / 10);
    }
    assert!(matches!(
        served.join().unwrap(),
        Some(Err(DriveError::Timeout))
    ));
    assert!(start.elapsed() < HANG);
}

#[test]
fn a_hello_over_the_size_limit_is_refused() {
    let (echo, listener, _) = server(Limits {
        handshake_size: 1024,
        ..Limits::default()
    });
    let mut client = dial(&listener);
    let served = accept(&echo, &listener);
    // A ClientHello that announces 2048 octets.
    client.write_all(&[22, 3, 1, 0, 4, 1, 0, 8, 0]).unwrap();
    let mut alert = [0; 7];
    client.read_exact(&mut alert).unwrap();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 47], "illegal_parameter");
    assert!(matches!(
        served.join().unwrap(),
        Some(Err(DriveError::Tls(_)))
    ));
}

#[test]
fn an_idle_connection_is_closed() {
    let (echo, listener, trust) = server(Limits {
        idle: SHORT,
        ..Limits::default()
    });
    let served = accept(&echo, &listener);
    let mut client = connect(&listener, trust);
    // The server's `close_notify`, and no application data.
    assert_eq!(client.recv(HANG).unwrap(), None);
    assert!(matches!(served.join().unwrap(), Some(Ok(()))));
}

#[test]
fn a_busy_connection_ends_at_its_lifetime() {
    let (echo, listener, trust) = server(Limits {
        lifetime: SHORT * 3,
        ..Limits::default()
    });
    let served = accept(&echo, &listener);
    let mut client = connect(&listener, trust);
    let start = Instant::now();
    while client.send(b"still here").is_ok() && matches!(client.recv(HANG), Ok(Some(_))) {
        assert!(start.elapsed() < HANG);
        std::thread::sleep(SHORT / 10);
    }
    assert!(start.elapsed() >= SHORT * 2);
    served.join().unwrap().expect("served").ok();
    assert_eq!(echo.open(), 0);
}

#[test]
fn a_client_that_does_not_read_is_dropped() {
    let (echo, listener, trust) = server(Limits {
        write: SHORT,
        ..Limits::default()
    });
    let served = accept(&echo, &listener);
    let mut client = connect(&listener, trust);
    let block = vec![0x5a; 64 * 1024];
    let start = Instant::now();
    // Send without reading the echo until the server gives up and the connection breaks.
    while client.send(&block).is_ok() {
        assert!(start.elapsed() < HANG);
    }
    let end = served.join().unwrap().expect("served");
    // The server's own deadline, not the driver's default of 30 s.
    assert!(start.elapsed() < HANG / 3);
    assert!(
        matches!(&end, Err(DriveError::Io(e)) if e.kind() == ErrorKind::TimedOut),
        "{end:?}"
    );
    assert_eq!(echo.open(), 0);
}

#[test]
fn a_stream_cut_without_close_notify_is_a_truncation() {
    let (echo, listener, trust) = server(Limits::default());
    let served = accept(&echo, &listener);
    let mut client = connect(&listener, trust);
    client.send(b"ping").unwrap();
    assert_eq!(client.recv(HANG).unwrap(), Some(b"ping".to_vec()));
    drop(client);
    assert!(matches!(
        served.join().unwrap(),
        Some(Err(DriveError::Truncated))
    ));
}
