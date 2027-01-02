//! `examples/tls_duplex.rs`, the reader and writer threads of `docs/usage.md` section 11, over loopback.

#[path = "../examples/tls_duplex.rs"]
#[allow(dead_code)]
mod tls_duplex;

use std::io::Write;
use std::net::TcpListener;
use std::sync::mpsc::TrySendError;
use std::time::{Duration, Instant};

use tls_duplex::common::{self, Pinned};
use tls_duplex::{Deadlines, Duplex, Outgoing};
use tlskit::{Alert, tls};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::tcp::TcpDriver;

/// A bound on anything that should happen: a test that reaches it has failed.
const HANG: Duration = Duration::from_secs(30);

type Client = TcpDriver<tls::Client<Pinned>>;

fn connect(deadlines: Deadlines) -> (Client, Duplex) {
    connect_with(deadlines, tls::Config::builder())
}

fn connect_with(deadlines: Deadlines, config: tls::ConfigBuilder) -> (Client, Duplex) {
    let (key, certificate, trust) = common::server_identity();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let engine = tls_duplex::engine(&key, certificate).unwrap();
        tls_duplex::start(engine, stream, deadlines).unwrap()
    });
    let client = TcpDriver::connect(
        "127.0.0.1",
        port,
        config,
        trust,
        MonotonicClock::new(),
        HANG,
    )
    .unwrap();
    (client, server.join().unwrap())
}

fn tls12() -> tls::ConfigBuilder {
    tls::Config::builder()
        .with_floor(tls::ProtocolVersion::Tls12)
        .with_ceiling(tls::ProtocolVersion::Tls12)
        .with_cipher_suites(vec![0xc02b])
}

fn data(octets: &[u8]) -> Outgoing {
    Outgoing::Data(octets.to_vec())
}

fn finished<T>(handle: &std::thread::JoinHandle<T>, within: Duration) -> bool {
    let start = Instant::now();
    while !handle.is_finished() && start.elapsed() < within {
        std::thread::sleep(Duration::from_millis(10));
    }
    handle.is_finished()
}

/// What the two threads ended with. Both must end well before the idle deadline would end them.
fn join(connection: Duplex) -> (Result<(), DriveError>, Result<(), DriveError>) {
    assert!(finished(&connection.reader, HANG / 3), "the reader");
    assert!(finished(&connection.writer, HANG / 3), "the writer");
    (
        connection.reader.join().unwrap(),
        connection.writer.join().unwrap(),
    )
}

/// Queues 16 KiB messages for a client that does not read until the queue has stayed full for half a second: the
/// writer is then blocked in a write.
fn fill(connection: &Duplex) {
    let start = Instant::now();
    let mut full_since = None;
    loop {
        assert!(start.elapsed() < HANG, "the queue never stayed full");
        match connection.outgoing.try_send(data(&[0x5a; 16 * 1024])) {
            Ok(()) => full_since = None,
            Err(TrySendError::Full(_)) => {
                let since = *full_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_millis(500) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(TrySendError::Disconnected(_)) => panic!("the writer stopped"),
        }
    }
}

#[test]
fn the_server_writes_while_its_reader_waits() {
    writes_while_the_reader_waits(tls::Config::builder());
}

#[test]
fn a_tls12_connection_is_written_while_its_reader_waits() {
    writes_while_the_reader_waits(tls12());
}

fn writes_while_the_reader_waits(config: tls::ConfigBuilder) {
    let (mut client, connection) = connect_with(Deadlines::default(), config);
    // The client has sent nothing, so the reader is blocked on the socket.
    connection.outgoing.send(data(b"pushed")).unwrap();
    assert_eq!(client.recv(HANG).unwrap(), Some(b"pushed".to_vec()));
    client.send(b"ping").unwrap();
    assert_eq!(client.recv(HANG).unwrap(), Some(b"ping".to_vec()));
    client.close().unwrap();
    let (reader, writer) = join(connection);
    assert!(reader.is_ok() && writer.is_ok(), "{reader:?} {writer:?}");
}

#[test]
fn pushed_and_echoed_messages_all_arrive_in_order() {
    const COUNT: usize = 100;
    let (mut client, connection) = connect(Deadlines::default());
    let outgoing = connection.outgoing.clone();
    let pusher = std::thread::spawn(move || {
        for i in 0..COUNT {
            outgoing.send(data(format!("push {i}").as_bytes())).unwrap();
        }
    });
    for i in 0..COUNT {
        client.send(format!("echo {i}").as_bytes()).unwrap();
    }
    let (mut of_push, mut of_echo) = (0, 0);
    while of_push < COUNT || of_echo < COUNT {
        // A record out of the engine's order would fail its check here.
        let got = client.recv(HANG).unwrap().expect("still open");
        let got = String::from_utf8(got).unwrap();
        if got == format!("push {of_push}") {
            of_push += 1;
        } else {
            assert_eq!(got, format!("echo {of_echo}"));
            of_echo += 1;
        }
    }
    pusher.join().unwrap();
    client.close().unwrap();
    let (reader, writer) = join(connection);
    assert!(reader.is_ok() && writer.is_ok(), "{reader:?} {writer:?}");
}

#[test]
fn a_key_update_is_answered_when_there_is_nothing_else_to_send() {
    let (mut client, connection) = connect(Deadlines::default());
    client.engine_mut().key_update(true).unwrap();
    let start = Instant::now();
    loop {
        // Sends the request, then reads what the server answers with.
        let quiet = client.recv(Duration::from_millis(100));
        assert!(matches!(quiet, Err(DriveError::Timeout)), "{quiet:?}");
        // Refused for as long as the first request is not answered.
        if client.engine_mut().key_update(true).is_ok() {
            break;
        }
        assert!(start.elapsed() < HANG / 3, "no KeyUpdate from the server");
    }
    client.close().unwrap();
    let (reader, writer) = join(connection);
    assert!(reader.is_ok() && writer.is_ok(), "{reader:?} {writer:?}");
}

#[test]
fn a_bad_record_is_answered_with_an_alert_and_ends_both_threads() {
    let (mut client, connection) = connect(Deadlines::default());
    // A sender stays, so the writer cannot be ending because its queue did.
    let outgoing = connection.outgoing.clone();
    let mut record = [0; 37];
    record[..5].copy_from_slice(&[23, 3, 3, 0, 32]);
    client.stream().write_all(&record).unwrap();
    let end = client.recv(HANG);
    assert!(
        matches!(end, Err(DriveError::AlertReceived(Alert::BadRecordMac))),
        "{end:?}"
    );
    let (reader, writer) = join(connection);
    assert!(matches!(reader, Err(DriveError::Tls(_))), "{reader:?}");
    assert!(writer.is_ok(), "{writer:?}");
    assert!(outgoing.send(Outgoing::Wake).is_err());
}

#[test]
fn a_client_that_does_not_read_ends_both_threads() {
    let (client, connection) = connect(Deadlines {
        write: Duration::from_secs(2),
        ..Deadlines::default()
    });
    fill(&connection);
    // The client stays connected and sends nothing: only the writer's shutdown can end the reader this early.
    let (reader, writer) = join(connection);
    assert!(matches!(writer, Err(DriveError::Timeout)), "{writer:?}");
    assert!(reader.is_err(), "{reader:?}");
    drop(client);
}

#[test]
fn a_blocked_write_does_not_hold_the_engine() {
    let (client, connection) = connect(Deadlines {
        write: HANG,
        ..Deadlines::default()
    });
    fill(&connection);
    let mut record = [0; 37];
    record[..5].copy_from_slice(&[23, 3, 3, 0, 32]);
    client.stream().write_all(&record).unwrap();
    // The reader needs the engine to refuse the record, and gets it while the writer is still in its write.
    assert!(finished(&connection.reader, HANG / 3), "the reader");
    assert!(!connection.writer.is_finished());
    drop(client);
    let (reader, writer) = join(connection);
    assert!(reader.is_err() && writer.is_err(), "{reader:?} {writer:?}");
}

#[test]
fn tls12_data_followed_by_close_notify_is_a_clean_end() {
    let (mut client, connection) = connect_with(Deadlines::default(), tls12());
    // Both records in one write, so that the server's engine is closed before the echo of the first is sent.
    client.engine_mut().send_application_data(b"last").unwrap();
    client.engine_mut().close().unwrap();
    let records = client.engine_mut().take_output();
    client.stream().write_all(&records).unwrap();
    assert_eq!(client.recv(HANG).unwrap(), None);
    let (reader, writer) = join(connection);
    assert!(reader.is_ok() && writer.is_ok(), "{reader:?} {writer:?}");
}

#[test]
fn data_sent_before_the_client_saw_the_servers_close_is_dropped_until_its_close_notify() {
    let (mut client, connection) = connect(Deadlines::default());
    connection.outgoing.send(Outgoing::Close).unwrap();
    assert_eq!(client.recv(HANG).unwrap(), None);
    assert!(finished(&connection.writer, HANG / 3), "the writer");
    // TLS 1.3 closes one direction at a time: the client may still send.
    client.send(b"still talking").unwrap();
    assert!(
        !finished(&connection.reader, Duration::from_millis(500)),
        "the reader did not wait for the client's close_notify"
    );
    client.close().unwrap();
    let (reader, writer) = join(connection);
    assert!(reader.is_ok() && writer.is_ok(), "{reader:?} {writer:?}");
}

/// Windows leaves a connection indeterminate once a blocking call on it has timed out, and this reader goes on using
/// its socket after a quiet turn. Read from the source: a second handle on the socket does not report the option.
#[test]
fn the_example_gives_its_socket_no_timeout() {
    let source = include_str!("../examples/tls_duplex.rs");
    assert!(!source.contains("set_read_timeout("));
    assert!(!source.contains("set_write_timeout("));
    assert!(source.contains("set_nonblocking(true)"));
}
