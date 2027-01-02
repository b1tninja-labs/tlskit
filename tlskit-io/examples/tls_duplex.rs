//! One TLS connection read by one thread and written by another, as a relay such as TURN over TLS needs: the server
//! has data for the client whenever its own side produces it, not only in answer. This one echoes, and anything else
//! may queue data on the same connection.
//!
//!     cargo run -p tlskit-io --example tls_duplex
//!
//! `TcpDriver::recv` takes `&mut self` and the driver has no split, so this drives the engine itself:
//!
//! * The engine is behind a mutex that is **never held across a socket call**.
//! * **Only the writer thread writes**, once the handshake is done, so records leave in the order the engine made them.
//! * The reader **wakes the writer after each input**, which may have queued a `KeyUpdate` or an alert.
//! * What waits to be written is a **bounded queue**. A full one stops the echo, and with it the reading.
//! * **A failure in either thread shuts the socket down and ends the other.**
//! * **The socket is non-blocking** and both threads sleep between tries: Windows leaves a connection indeterminate once
//!   a blocking call on it has timed out, and does not wake a waiting read when the socket is shut down. An idle
//!   connection wakes its reader about a hundred times a second, and input may wait 10 ms to be read.
//!
//! Admission (connection caps and handshake rates) is that of `tls_server.rs` and is left out here.
//! `tlskit-io/tests/duplex_example.rs` runs this file.

// Visible to the test that includes this file.
pub(crate) mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tlskit::signer::EcdsaSigner;
use tlskit::tls::{self, Event};
use tlskit::tls12_server::{Credential, ServerConfig as Config12};
use tlskit::tls13_server::ServerConfig as Config13;
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

type Server = tls::Server<EcdsaSigner>;

/// The messages that may wait for the writer. With a bound on each message this bounds what one connection queues.
const QUEUE: usize = 32;

/// The longest the reader waits for input before it looks for a writer that has stopped.
const TURN: Duration = Duration::from_millis(100);

/// The longest sleep before a socket that had nothing to give, or no room, is tried again.
const POLL: Duration = Duration::from_millis(10);

/// The deadlines of one connection; see `tls_server.rs` for what each is for.
#[derive(Clone, Copy)]
pub(crate) struct Deadlines {
    pub(crate) handshake: Duration,
    /// Without application data from the client.
    pub(crate) idle: Duration,
    /// When reading stops. What is queued by then is still written.
    pub(crate) lifetime: Duration,
    /// To hand one message's records to the socket.
    pub(crate) write: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(60),
            lifetime: Duration::from_secs(3600),
            write: Duration::from_secs(10),
        }
    }
}

/// What the writer is asked to do.
pub(crate) enum Outgoing {
    /// Send this to the client. Keep each one small: the queue counts messages, not octets.
    Data(Vec<u8>),
    /// Write what the engine queued by itself.
    Wake,
    /// Send `close_notify` after what is queued before this, and stop. What the client still sends is dropped, and
    /// the reader waits for its `close_notify` until the idle or lifetime deadline.
    Close,
}

/// A running connection.
pub(crate) struct Duplex {
    /// For whoever has data for the client: `send` waits while the queue is full, `try_send` refuses. Both fail once
    /// the writer has stopped.
    pub(crate) outgoing: SyncSender<Outgoing>,
    pub(crate) reader: JoinHandle<Result<(), DriveError>>,
    pub(crate) writer: JoinHandle<Result<(), DriveError>>,
}

struct Engine {
    tls: Server,
    /// The reader gave up: the writer sends what the engine still holds, an alert if one is due, and stops.
    failed: bool,
}

struct Shared {
    engine: Mutex<Engine>,
    stream: TcpStream,
    /// The writer failed or panicked.
    stopped: AtomicBool,
    /// The writer sent `close_notify` and stopped: there is nothing left to echo with.
    closed: AtomicBool,
}

impl Shared {
    /// For one call into the engine, and never across a socket call.
    fn engine(&self) -> MutexGuard<'_, Engine> {
        // Poisoned: the other thread panicked inside the engine. Panic too; the guards below close the socket.
        self.engine.lock().expect("the engine")
    }
}

/// The engine of one connection, TLS 1.3 and 1.2, as in `tls_server.rs`.
pub(crate) fn engine(key: &[u8; 32], certificate: Vec<u8>) -> tlskit::Result<Server> {
    let chain = vec![certificate];
    let tls13 = tls::ServerTls13::new(
        Config13::default().with_certificate_chain(chain.clone()),
        common::signer(key),
    )
    .with_max_handshake_size(16 * 1024);
    let signer = Box::new(common::signer(key));
    let tls12 =
        Config12::new(vec![Credential::ecdhe(chain, signer)]).with_max_handshake_size(16 * 1024);
    tls::Server::new(Some(tls13), Some(tls12), random::boxed())
}

/// Runs the handshake on the calling thread, then starts the reader and the writer.
pub(crate) fn start(
    mut tls: Server,
    stream: TcpStream,
    deadlines: Deadlines,
) -> Result<Duplex, DriveError> {
    let accepted = Instant::now();
    // No call on the socket blocks, so none is given a timeout: `read_by` and `write_by` keep the deadlines.
    stream.set_nonblocking(true)?;
    handshake(&mut tls, &stream, accepted + deadlines.handshake)?;
    let shared = Arc::new(Shared {
        engine: Mutex::new(Engine { tls, failed: false }),
        stream,
        stopped: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    });
    let (outgoing, queue) = sync_channel(QUEUE);
    let writer = {
        let shared = Arc::clone(&shared);
        std::thread::Builder::new().spawn(move || write_loop(&shared, &queue, deadlines.write))?
    };
    let reader = {
        let outgoing = outgoing.clone();
        let end = accepted + deadlines.lifetime;
        // A failure to start drops the closure and its sender, and the writer closes the connection when the last
        // sender has gone.
        std::thread::Builder::new()
            .spawn(move || reader(&shared, &outgoing, deadlines.idle, end))?
    };
    Ok(Duplex {
        outgoing,
        reader,
        writer,
    })
}

/// Events that follow `HandshakeComplete` stay in the engine, for the reader. (`TcpDriver::into_engine` would lose
/// those the driver had already taken.)
fn handshake(tls: &mut Server, stream: &TcpStream, deadline: Instant) -> Result<(), DriveError> {
    let mut buf = [0; 4096];
    loop {
        while let Some(event) = tls.poll_event() {
            match event {
                Event::HandshakeComplete => {
                    return write_by(stream, &tls.take_output(), deadline);
                }
                Event::AlertReceived(alert) => return Err(DriveError::AlertReceived(alert)),
                Event::PeerClosed => return Err(DriveError::Closed),
                _ => {}
            }
        }
        let n = read_by(stream, &mut buf, deadline)?;
        let handled = tls.handle_input(&buf[..n]);
        // The server's flight, or the alert for what was wrong.
        let written = write_by(stream, &tls.take_output(), deadline);
        handled?;
        written?;
    }
}

/// The time to `deadline`, or the error once it has passed.
fn left(deadline: Instant) -> Result<Duration, DriveError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(DriveError::Timeout);
    }
    Ok(left)
}

/// Sleeps before the socket is tried again: `wait` doubles up to `POLL`, and the sleep ends by `deadline`.
fn pause(wait: &mut Duration, deadline: Instant) -> Result<(), DriveError> {
    std::thread::sleep((*wait).min(left(deadline)?));
    *wait = (*wait * 2).min(POLL);
    Ok(())
}

/// At least one octet by `deadline`.
fn read_by(mut stream: &TcpStream, buf: &mut [u8], deadline: Instant) -> Result<usize, DriveError> {
    let mut wait = Duration::from_millis(1);
    loop {
        left(deadline)?;
        match stream.read(buf) {
            Ok(0) => return Err(DriveError::Truncated),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => pause(&mut wait, deadline)?,
            Err(e) => return Err(e.into()),
        }
    }
}

/// All of `data` by one `deadline`, however many writes that takes.
fn write_by(mut stream: &TcpStream, mut data: &[u8], deadline: Instant) -> Result<(), DriveError> {
    let mut wait = Duration::from_millis(1);
    while !data.is_empty() {
        left(deadline)?;
        match stream.write(data) {
            Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero).into()),
            Ok(n) => {
                data = &data[n..];
                wait = Duration::from_millis(1);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => pause(&mut wait, deadline)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// When the writer stops, however it does, a panic included: after a clean close only the writing side is shut, as the
/// reader may still be waiting for the client's `close_notify`; otherwise both are, and the reader is told.
struct Stop<'a> {
    shared: &'a Shared,
    clean: bool,
}

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let how = if self.clean {
            // Before the queue goes, so that a reader whose send fails sees why.
            self.shared.closed.store(true, Ordering::SeqCst);
            Shutdown::Write
        } else {
            self.shared.stopped.store(true, Ordering::SeqCst);
            Shutdown::Both
        };
        let _ = self.shared.stream.shutdown(how);
    }
}

fn write_loop(
    shared: &Shared,
    queue: &Receiver<Outgoing>,
    write: Duration,
) -> Result<(), DriveError> {
    let mut stop = Stop {
        shared,
        clean: false,
    };
    loop {
        let item = queue.recv().unwrap_or(Outgoing::Close);
        let closing = matches!(item, Outgoing::Close);
        // The lock is for these calls only: the socket is written after it is released.
        let (output, failed, queued) = {
            let mut engine = shared.engine();
            let queued = match item {
                Outgoing::Data(data) if !engine.failed => {
                    match engine.tls.send_application_data(&data) {
                        // The client's `close_notify` can be read before what came ahead of it is echoed, and a
                        // TLS 1.2 connection is then over.
                        Err(_) if engine.tls.is_closed() => Ok(()),
                        sent => sent,
                    }
                }
                // A TLS 1.2 connection has answered the client's `close_notify` already and says so with an error.
                Outgoing::Close if !engine.failed => {
                    let _ = engine.tls.close();
                    Ok(())
                }
                _ => Ok(()),
            };
            (engine.tls.take_output(), engine.failed, queued)
        };
        write_by(&shared.stream, &output, Instant::now() + write)?;
        if failed {
            return Ok(());
        }
        queued?;
        if closing {
            stop.clean = true;
            return Ok(());
        }
    }
}

/// A reader that panics leaves senders behind, so the writer would not notice by itself.
struct OnPanic<'a>(&'a Shared, &'a SyncSender<Outgoing>);

impl Drop for OnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.0.stream.shutdown(Shutdown::Both);
            let _ = self.1.try_send(Outgoing::Close);
        }
    }
}

/// The reader thread: how it ends decides how the writer ends.
fn reader(
    shared: &Shared,
    outgoing: &SyncSender<Outgoing>,
    idle: Duration,
    end: Instant,
) -> Result<(), DriveError> {
    let _on_panic = OnPanic(shared, outgoing);
    let result = read_loop(shared, outgoing, idle, end);
    if result.is_ok() {
        // After what is queued already. The writer's deadline bounds each wait.
        let _ = outgoing.send(Outgoing::Close);
    } else {
        shared.engine().failed = true;
        // A full queue wakes the writer by itself.
        let _ = outgoing.try_send(Outgoing::Wake);
    }
    result
}

/// `Ok` after the client's `close_notify` or at a deadline.
fn read_loop(
    shared: &Shared,
    outgoing: &SyncSender<Outgoing>,
    idle: Duration,
    end: Instant,
) -> Result<(), DriveError> {
    let mut buf = vec![0; 4096];
    let mut quiet_until = Instant::now() + idle;
    loop {
        loop {
            // A statement of its own, so that the lock is released before the event is acted on.
            let event = shared.engine().tls.poll_event();
            match event {
                Some(Event::ApplicationData(data)) if data.is_empty() => {}
                Some(Event::ApplicationData(data)) => {
                    // The echo. This waits while the queue is full, and nothing more is read meanwhile.
                    // After the server's own `close_notify` the data is dropped, and the client's is still to come.
                    if outgoing.send(Outgoing::Data(data)).is_err()
                        && !shared.closed.load(Ordering::SeqCst)
                    {
                        return Err(DriveError::Closed);
                    }
                    quiet_until = Instant::now() + idle;
                }
                Some(Event::PeerClosed) => return Ok(()),
                Some(Event::AlertReceived(alert)) => return Err(DriveError::AlertReceived(alert)),
                Some(_) => {}
                None => break,
            }
        }
        if shared.stopped.load(Ordering::SeqCst) {
            return Err(DriveError::Closed);
        }
        let deadline = quiet_until.min(end);
        let n = match read_by(
            &shared.stream,
            &mut buf,
            deadline.min(Instant::now() + TURN),
        ) {
            // The end of a turn, not of the time allowed.
            Err(DriveError::Timeout) if Instant::now() < deadline => continue,
            Err(DriveError::Timeout) => return Ok(()),
            other => other?,
        };
        let handled = shared.engine().tls.handle_input(&buf[..n]);
        // Whatever the input made the engine queue. A full queue wakes the writer by itself.
        let _ = outgoing.try_send(Outgoing::Wake);
        handled?;
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(10);
    let (key, certificate, trust) = common::server_identity();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept()?;
        start(engine(&key, certificate)?, stream, Deadlines::default())
    });
    let mut client = TcpDriver::connect(
        "127.0.0.1",
        port,
        tls::Config::builder(),
        trust,
        MonotonicClock::new(),
        timeout,
    )?;
    let connection = server.join().expect("the accepting thread")?;
    connection
        .outgoing
        .send(Outgoing::Data(b"the server speaks first".to_vec()))?;
    client.send(b"hello over TLS")?;
    for _ in 0..2 {
        if let Some(data) = client.recv(timeout)? {
            println!("{}", String::from_utf8_lossy(&data));
        }
    }
    client.close()?;
    connection.reader.join().expect("the reader")?;
    connection.writer.join().expect("the writer")?;
    Ok(())
}
