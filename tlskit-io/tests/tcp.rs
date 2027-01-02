//! The `tlskit-io` TCP driver rows: the crate's own clients, driven by `TcpDriver` and the operating-system entropy,
//! against its own test-peer servers (also driven by `TcpDriver`) on 127.0.0.1. No third-party peer exists here, so
//! this shows the driver and the engines agree, not interoperability with a deployed server.

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::JoinHandle;
use std::time::Duration;

use support::{AcceptAll, NAME, RejectAll};
use tlskit::auth::{Authenticator, ProtocolVersion};
use tlskit::tls::{self, Event};
use tlskit::tls12::{self, Config as Config12};
use tlskit::tls12_msg::{CipherSuite, NamedGroup as Group12};
use tlskit::tls13::{self, Config as Config13};
use tlskit::{Alert, Error};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

const T: Duration = Duration::from_secs(10);

/// Runs `f` on a thread with the first connection to a fresh listener.
fn serve<R: Send + 'static>(
    f: impl FnOnce(TcpStream) -> R + Send + 'static,
) -> (SocketAddr, JoinHandle<R>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    (addr, std::thread::spawn(move || f(l.accept().unwrap().0)))
}

/// Echoes application data until the peer's `close_notify`, then closes. Returns what it saw.
fn echo<E: StreamEngine>(engine: E, stream: TcpStream) -> Result<Vec<u8>, DriveError> {
    let mut d = TcpDriver::new(engine, stream, MonotonicClock::new()).unwrap();
    d.handshake(T)?;
    let mut seen = Vec::new();
    while let Some(data) = d.recv(T)? {
        seen.extend_from_slice(&data);
        d.send(&data)?;
    }
    // TLS 1.2 answers the peer's close_notify by itself, so a second close may say the connection is over.
    let _ = d.close();
    Ok(seen)
}

fn client_driver<E: StreamEngine>(engine: E, addr: SocketAddr) -> TcpDriver<E> {
    TcpDriver::new(
        engine,
        TcpStream::connect(addr).unwrap(),
        MonotonicClock::new(),
    )
    .unwrap()
}

fn facade(auth: impl Authenticator + 'static, tls12_only: bool) -> tls::Client<impl Authenticator> {
    let mut b = tls::Config::builder().with_server_name(Some(NAME.into()));
    if tls12_only {
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
    }
    tls::Client::new(b.build().unwrap(), random::boxed(), auth).unwrap()
}

fn client13() -> tls13::Client<AcceptAll> {
    let cfg = Config13::default().with_server_name(Some(NAME.into()));
    let inputs = random::client_inputs(&cfg.key_share_groups, false).unwrap();
    tls13::Client::new(cfg, inputs, AcceptAll).unwrap()
}

fn client12() -> tls12::Client<AcceptAll> {
    let cfg = Config12::default()
        .with_server_name(Some(NAME.into()))
        .with_cipher_suites(vec![CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256])
        .with_groups(vec![Group12::SECP256R1]);
    tls12::Client::new(cfg, random::boxed(), AcceptAll).unwrap()
}

/// Hello, a large write that spans records and TCP segments, a close, and everything echoed back in order.
fn exercise<E: StreamEngine>(d: &mut TcpDriver<E>) {
    d.handshake(T).unwrap();
    assert!(d.engine().is_established());
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    d.send(b"hello").unwrap();
    d.send(&big).unwrap();
    let mut got = Vec::new();
    while got.len() < 5 + big.len() {
        got.extend(d.recv(T).unwrap().expect("echo before close"));
    }
    assert_eq!(&got[..5], b"hello");
    assert_eq!(&got[5..], &big[..]);
    d.close().unwrap();
    // The server answers close_notify with its own, then the stream ends: a clean close, not a truncation.
    assert_eq!(d.recv(T).unwrap(), None);
    // The stream then ends after a close_notify: nothing more, in particular no truncation.
    assert!(matches!(d.recv(T), Err(DriveError::Closed)));
}

#[test]
fn facade_client_tls13_echo_with_close_notify() {
    let (addr, h) = serve(|s| echo(support::server13(), s));
    let mut c = client_driver(facade(AcceptAll, false), addr);
    exercise(&mut c);
    assert_eq!(c.engine().version(), Some(ProtocolVersion::Tls13));
    let seen = h.join().unwrap().unwrap();
    assert_eq!(seen.len(), 5 + 200_000);
}

/// The driver tells the facade the time with every read, so a ticket is stamped with the driver's clock and not with
/// the clock the connection was constructed with (which here is zero).
#[test]
fn the_facade_is_told_the_drivers_clock() {
    use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
    use tlskit_io::store::LockedStore;

    let (addr, h) = serve(|s| echo(support::server13_with_tickets(), s));
    let store = LockedStore::new(MemorySessionStore::new(4, Policy12::default()));
    let config = tls::Config::builder()
        .with_server_name(Some(NAME.into()))
        .with_resumption(true)
        .with_session_store(Some(store.handle()))
        .build()
        .unwrap();
    let client = tls::Client::new_at(config, random::boxed(), AcceptAll, 0).unwrap();
    let mut c = client_driver(client, addr);
    c.handshake(T).unwrap();
    // The ticket is in flight behind the handshake; the clock moves on before the client reads it.
    std::thread::sleep(Duration::from_millis(120));
    c.send(b"x").unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"x"[..]));
    let ticket = store.lock().take(NAME, 1_000_000).expect("a ticket");
    assert!(
        ticket.received_at_ms() >= 100,
        "stamped {} ms: the driver's reading, not the construction time",
        ticket.received_at_ms()
    );
    c.close().unwrap();
    let _ = c.recv(T);
    h.join().unwrap().unwrap();
}

#[test]
fn facade_client_tls12_echo_with_close_notify() {
    let (addr, h) = serve(|s| echo(support::server12(), s));
    let mut c = client_driver(facade(AcceptAll, true), addr);
    exercise(&mut c);
    assert_eq!(c.engine().version(), Some(ProtocolVersion::Tls12));
    assert_eq!(h.join().unwrap().unwrap().len(), 5 + 200_000);
}

#[test]
fn tls13_engine_client_echo() {
    let (addr, h) = serve(|s| echo(support::server13(), s));
    let mut c = client_driver(client13(), addr);
    exercise(&mut c);
    h.join().unwrap().unwrap();
}

#[test]
fn tls12_engine_client_echo() {
    let (addr, h) = serve(|s| echo(support::server12(), s));
    let mut c = client_driver(client12(), addr);
    exercise(&mut c);
    h.join().unwrap().unwrap();
}

/// A server that finishes the handshake and then drops the socket without `close_notify`.
fn cut_after_handshake<E: StreamEngine>(engine: E, stream: TcpStream) {
    let mut d = TcpDriver::new(engine, stream, MonotonicClock::new()).unwrap();
    d.handshake(T).unwrap();
    d.send(b"partial").unwrap();
    // `d` and its stream drop here.
}

#[test]
fn eof_without_close_notify_is_a_truncation_tls13() {
    let (addr, h) = serve(|s| cut_after_handshake(support::server13(), s));
    let mut c = client_driver(client13(), addr);
    c.handshake(T).unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"partial"[..]));
    assert!(matches!(c.recv(T), Err(DriveError::Truncated)));
    // The engine was told the transport is gone: it takes no more application data.
    assert!(c.send(b"too late").is_err());
    h.join().unwrap();
}

#[test]
fn eof_without_close_notify_is_a_truncation_tls12_and_the_facade() {
    let (addr, h) = serve(|s| cut_after_handshake(support::server12(), s));
    let mut c = client_driver(client12(), addr);
    c.handshake(T).unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"partial"[..]));
    assert!(matches!(c.recv(T), Err(DriveError::Truncated)));
    h.join().unwrap();

    let (addr, h) = serve(|s| cut_after_handshake(support::server13(), s));
    let mut c = client_driver(facade(AcceptAll, false), addr);
    c.handshake(T).unwrap();
    c.recv(T).unwrap();
    // The event itself is what the engine reports, not only the error mapped from it.
    assert_eq!(c.next_event(T).unwrap(), Event::TruncatedClose);
    h.join().unwrap();
}

#[test]
fn a_stream_that_ends_during_the_handshake_is_a_truncation() {
    let (addr, h) = serve(drop);
    let mut c = client_driver(client13(), addr);
    assert!(matches!(c.handshake(T), Err(DriveError::Truncated)));
    h.join().unwrap();
}

#[test]
fn a_silent_server_times_out_and_the_call_returns_in_time() {
    let (addr, h) = serve(|s| {
        std::thread::sleep(Duration::from_millis(1500));
        drop(s);
    });
    let mut c = client_driver(client13(), addr);
    let start = std::time::Instant::now();
    assert!(matches!(
        c.handshake(Duration::from_millis(200)),
        Err(DriveError::Timeout)
    ));
    let spent = start.elapsed();
    assert!(
        spent >= Duration::from_millis(190),
        "returned early: {spent:?}"
    );
    assert!(spent < Duration::from_millis(1200), "overslept: {spent:?}");
    h.join().unwrap();
}

#[test]
fn an_idle_established_connection_times_out_on_recv() {
    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server13(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        std::thread::sleep(Duration::from_millis(800));
    });
    let mut c = client_driver(client13(), addr);
    c.handshake(T).unwrap();
    assert!(matches!(
        c.recv(Duration::from_millis(150)),
        Err(DriveError::Timeout)
    ));
    h.join().unwrap();
}

#[test]
fn a_rejected_server_gets_the_alert_before_the_error() {
    // The Authenticator refuses: the client's fatal alert must reach the server before the client reports it.
    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server13(), s, MonotonicClock::new()).unwrap();
        d.handshake(T)
    });
    let mut c = client_driver(
        {
            let cfg = Config13::default().with_server_name(Some(NAME.into()));
            let inputs = random::client_inputs(&cfg.key_share_groups, false).unwrap();
            tls13::Client::new(cfg, inputs, RejectAll(Alert::BadCertificate)).unwrap()
        },
        addr,
    );
    assert!(matches!(
        c.handshake(T),
        Err(DriveError::Tls(Error::Alert(Alert::BadCertificate)))
    ));
    match h.join().unwrap() {
        Err(DriveError::AlertReceived(Alert::BadCertificate)) => {}
        other => panic!("the server should have received bad_certificate, got {other:?}"),
    }
}

#[test]
fn a_garbage_server_is_a_protocol_error_not_a_hang() {
    use std::io::Write;
    let (addr, h) = serve(|mut s| {
        s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef])
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
    });
    let mut c = client_driver(client13(), addr);
    assert!(matches!(c.handshake(T), Err(DriveError::Tls(_))));
    h.join().unwrap();
}

#[test]
fn a_server_engine_sees_a_truncation_too() {
    // The test-peer servers cannot tell the transport ended; the driver reports it for them.
    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server13(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        d.recv(T)
    });
    let mut c = client_driver(client13(), addr);
    c.handshake(T).unwrap();
    drop(c); // no close_notify
    assert!(matches!(h.join().unwrap(), Err(DriveError::Truncated)));

    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server12(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        d.recv(T)
    });
    let mut c = client_driver(client12(), addr);
    c.handshake(T).unwrap();
    drop(c);
    assert!(matches!(h.join().unwrap(), Err(DriveError::Truncated)));
}

/// A peer driven by hand: it sends its last handshake flight and what `last` queues in one write, so both reach the
/// driver in one read.
fn finish_with<E: StreamEngine>(engine: &mut E, stream: &mut TcpStream, last: impl FnOnce(&mut E)) {
    stream.set_read_timeout(Some(T)).unwrap();
    let mut buf = [0; 16 * 1024];
    loop {
        let mut done = false;
        while let Some(e) = engine.poll_event() {
            done |= e == Event::HandshakeComplete;
        }
        if done {
            last(engine);
            stream.write_all(&engine.take_output()).unwrap();
            return;
        }
        stream.write_all(&engine.take_output()).unwrap();
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "the driver's side closed during the handshake");
        engine.handle_input(&buf[..n], 0).unwrap();
    }
}

fn queued<E: StreamEngine>(mut engine: E) -> Vec<Event> {
    std::iter::from_fn(|| engine.poll_event()).collect()
}

fn early() -> Event {
    Event::ApplicationData(b"early".to_vec())
}

fn send_early<E: StreamEngine>(engine: &mut E) {
    engine.send_application_data(b"early").unwrap();
}

#[test]
fn into_engine_keeps_data_that_came_with_the_clients_finished() {
    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server13(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        queued(d.into_engine())
    });
    let mut stream = TcpStream::connect(addr).unwrap();
    finish_with(&mut client13(), &mut stream, send_early);
    assert_eq!(h.join().unwrap(), [early()]);
}

#[test]
fn into_engine_keeps_data_that_came_with_the_servers_finished() {
    let (addr, h) = serve(|mut s| {
        finish_with(&mut support::server12(), &mut s, send_early);
        s
    });
    let mut c = client_driver(client12(), addr);
    c.handshake(T).unwrap();
    assert_eq!(queued(c.into_engine()), [early()]);
    drop(h.join().unwrap());
}

/// Data, `close_notify` and the end of the stream all right behind the handshake: the driver still reports them in order
/// and does not call the stream cut.
#[test]
fn data_and_close_notify_behind_the_handshake_are_delivered_in_order() {
    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server13(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        let mut got = [0; 16];
        let n = d.read(&mut got).unwrap();
        assert_eq!(&got[..n], b"early");
        assert_eq!(d.read(&mut got).unwrap(), 0);
        assert!(matches!(d.recv(T), Err(DriveError::Closed)));
    });
    let mut stream = TcpStream::connect(addr).unwrap();
    finish_with(&mut client13(), &mut stream, |c| {
        send_early(c);
        StreamEngine::close(c).unwrap();
    });
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    h.join().unwrap();
}
