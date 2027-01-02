//! `examples/tls_server.rs`, the server of `docs/usage.md` section 11, run against clients that behave and clients that
//! break each of its limits. Loopback only.

#[path = "../examples/tls_server.rs"]
#[allow(dead_code)]
mod tls_server;

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tls_server::common::{self, Pinned};
use tls_server::{Echo, Limits};
use tlskit::record::{
    ContentType, HandshakeBuffer, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
};
use tlskit::{tls, tls12};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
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

/// A client that sends data and `close_notify` in one write, so that the server reads both before it can answer.
/// What the client gets back before the server's own `close_notify`.
fn send_and_close_at_once(config: tls::ConfigBuilder) -> Vec<Vec<u8>> {
    let (echo, listener, trust) = server(Limits::default());
    let served = accept(&echo, &listener);
    let mut client = connect_with(&listener, config, trust);
    client.engine_mut().send_application_data(b"ping").unwrap();
    client.close().unwrap();
    let mut got = Vec::new();
    while let Some(data) = client.recv(HANG).unwrap() {
        got.push(data);
    }
    let end = served.join().unwrap().expect("served");
    assert!(end.is_ok(), "{end:?}");
    got
}

fn only_tls12() -> tls::ConfigBuilder {
    tls::Config::builder()
        .with_floor(tls::ProtocolVersion::Tls12)
        .with_ceiling(tls::ProtocolVersion::Tls12)
        .with_cipher_suites(vec![0xc02b])
}

#[test]
fn data_sent_with_close_notify_is_echoed_over_tls13() {
    let got = send_and_close_at_once(tls::Config::builder());
    assert_eq!(got, [b"ping".to_vec()]);
}

#[test]
fn data_sent_with_close_notify_ends_cleanly_over_tls12() {
    // TLS 1.2 answers `close_notify` at once and nothing can follow that answer: there is no echo.
    assert_eq!(send_and_close_at_once(only_tls12()), Vec::<Vec<u8>>::new());
}

#[test]
fn a_tls12_client_that_closes_first_ends_cleanly() {
    let (echo, listener, trust) = server(Limits::default());
    let served = accept(&echo, &listener);
    let mut client = connect_with(&listener, only_tls12(), trust);
    client.send(b"ping").unwrap();
    assert_eq!(client.recv(HANG).unwrap(), Some(b"ping".to_vec()));
    client.close().unwrap();
    let end = served.join().unwrap().expect("served");
    assert!(end.is_ok(), "{end:?}");
}

/// With room for exactly one connection under `limits`, a second is closed unserved.
fn one_is_admitted(limits: Limits) {
    let (echo, listener, _) = server(limits);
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
fn a_connection_over_the_cap_is_closed_unserved() {
    one_is_admitted(Limits {
        connections: 1,
        ..Limits::default()
    });
}

#[test]
fn a_connection_over_the_cap_of_its_source_is_closed_unserved() {
    one_is_admitted(Limits {
        connections_per_source: 1,
        ..Limits::default()
    });
}

#[test]
fn a_handshake_over_the_rate_of_its_source_is_closed_unserved() {
    one_is_admitted(Limits {
        handshakes_per_source: 1,
        rate_window: HANG * 10,
        ..Limits::default()
    });
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn a_source_is_an_ipv4_address_or_an_ipv6_slash_64() {
    let (echo, _, _) = server(Limits {
        connections_per_source: 1,
        ..Limits::default()
    });
    let now = Instant::now();
    let first = echo.admit(ip("2001:db8:0:1::1"), now);
    assert!(first.is_some());
    assert!(
        echo.admit(ip("2001:db8:0:1:ffff:ffff:ffff:ffff"), now)
            .is_none()
    );
    assert!(echo.admit(ip("2001:db8:0:2::1"), now).is_some());
    drop(first);
    assert!(echo.admit(ip("2001:db8:0:1::2"), now).is_some());
    // IPv4 clients of a dual-stack listener are told apart, and are the same source as over IPv4.
    let mapped = echo.admit(ip("::ffff:192.0.2.1"), now);
    assert!(mapped.is_some());
    assert!(echo.admit(ip("192.0.2.1"), now).is_none());
    assert!(echo.admit(ip("::ffff:192.0.2.2"), now).is_some());
}

#[test]
fn handshakes_are_limited_per_source_and_in_total_in_each_window() {
    let window = Duration::from_secs(10);
    let (echo, _, _) = server(Limits {
        handshakes: 3,
        handshakes_per_source: 2,
        rate_window: window,
        ..Limits::default()
    });
    let now = Instant::now();
    let admitted = |peer: &str, at: Instant| echo.admit(ip(peer), at).is_some();
    // Each slot is dropped at once: a closed connection still counts for its window.
    assert!(admitted("192.0.2.1", now));
    assert!(admitted("192.0.2.1", now));
    assert!(!admitted("192.0.2.1", now), "its source's rate");
    assert!(admitted("192.0.2.2", now), "the refusal counted nothing");
    assert!(!admitted("192.0.2.3", now), "the total rate");
    assert!(admitted("192.0.2.1", now + window));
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
    // One octet of a hello at a time, each well within any per-read timeout, until the server gives up. The record
    // announces 16 384 octets and the hello 16 000, so neither is ever complete.
    let header = [22, 3, 1, 0x40, 0, 1, 0, 0x3e, 0x80];
    for octet in header.iter().copied().chain(std::iter::repeat(0)) {
        if served.is_finished() || start.elapsed() >= HANG || client.write_all(&[octet]).is_err() {
            break;
        }
        std::thread::sleep(SHORT / 10);
    }
    assert!(matches!(
        served.join().unwrap(),
        Some(Err(DriveError::Timeout))
    ));
    // Far above the deadline for a loaded machine, far below what a deadline that each octet restarts would take.
    assert!(start.elapsed() < SHORT * 20, "{:?}", start.elapsed());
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

/// A TLS 1.2 handshake made by hand, for a client that can then send records `tls::Client` never writes: it drops an
/// empty `send_application_data`. Returns the stream and the sender under the client's keys.
fn tls12_by_hand(listener: &TcpListener, mut trust: Pinned) -> (TcpStream, Tls12Sender) {
    let mut stream = dial(listener);
    let config = tls12::Config::default().with_cipher_suites(vec![
        tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256,
    ]);
    let (mut handshake, hello) = tls12::Handshake::new(config, random::boxed()).unwrap();
    let mut sender = Tls12Sender::new();
    let mut out = Vec::new();
    sender
        .write(ContentType::Handshake, &hello, &mut out)
        .unwrap();
    stream.write_all(&out).unwrap();
    let mut receiver = Tls12Receiver::new();
    let mut messages = HandshakeBuffer::new();
    let mut input = Vec::new();
    // Until the client's Finished has gone; the server's own is not read.
    let mut finished = false;
    while !finished {
        let mut buf = [0; 4096];
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "the server closed during the handshake");
        input.extend_from_slice(&buf[..n]);
        while !finished {
            let Ok((record, used)) = receiver.read(&input) else {
                break;
            };
            input.drain(..used);
            messages.push(&record.data).unwrap();
            while let Some(message) = messages.next_message().unwrap() {
                let mut out = Vec::new();
                for output in handshake
                    .handle_handshake(&message.encoded, &mut trust)
                    .unwrap()
                {
                    match output {
                        tls12::Output::Handshake(m) => {
                            sender.write(ContentType::Handshake, &m, &mut out).unwrap();
                            finished = sender.is_protected();
                        }
                        tls12::Output::ChangeCipherSpec => sender
                            .write(ContentType::ChangeCipherSpec, &[1], &mut out)
                            .unwrap(),
                        tls12::Output::WriteKeys(k) => sender
                            .install(
                                &Tls12WriteKeys::new(
                                    Tls12Protection::AesGcm128,
                                    k.mac_key(),
                                    k.key(),
                                    k.fixed_iv(),
                                )
                                .unwrap(),
                            )
                            .unwrap(),
                        other => panic!("{other:?}"),
                    }
                }
                stream.write_all(&out).unwrap();
            }
        }
    }
    (stream, sender)
}

#[test]
fn empty_records_do_not_hold_off_the_idle_deadline() {
    let (echo, listener, trust) = server(Limits {
        idle: SHORT,
        ..Limits::default()
    });
    let served = accept(&echo, &listener);
    let (mut stream, mut sender) = tls12_by_hand(&listener, trust);
    let start = Instant::now();
    while !served.is_finished() && start.elapsed() < HANG {
        let mut record = Vec::new();
        sender
            .write(ContentType::ApplicationData, &[], &mut record)
            .unwrap();
        assert!(!record.is_empty(), "an empty record is still a record");
        if stream.write_all(&record).is_err() {
            break;
        }
        std::thread::sleep(SHORT / 10);
    }
    let end = served.join().unwrap().expect("served");
    assert!(end.is_ok(), "the idle close: {end:?}");
    assert!(start.elapsed() < SHORT * 20, "{:?}", start.elapsed());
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
    // The server's own deadline, not the driver's default of 30 s. Filling the socket buffers takes seconds on a loaded
    // machine, so the bound leaves room for that.
    assert!(start.elapsed() < HANG * 2 / 3);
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
