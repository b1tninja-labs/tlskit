//! A TLS echo server that does what `docs/usage.md` section 11 asks of a server on an untrusted network: a cap on open
//! connections, a lowered handshake size limit, a deadline for the handshake, for silence, for the whole connection and
//! for each write, output never queued behind a slow reader, and a connection dropped at its first failure.
//!
//!     cargo run -p tlskit-io --example tls_server
//!
//! The key is made at start and the certificate is a stand-in (`common`): a real server loads both. The numbers in
//! [`Limits::default`] are examples, not recommendations for any protocol. `tlskit-io/tests/server_example.rs` runs
//! this file against clients that break each rule.

// Visible to the test that includes this file.
pub(crate) mod common;

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tlskit::signer::EcdsaSigner;
use tlskit::tls;
use tlskit::tls12_server::{Credential, ServerConfig as Config12};
use tlskit::tls13_server::ServerConfig as Config13;
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

/// What the engines leave to the caller.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// Open connections, established or not. One more is closed before anything is built for it.
    pub(crate) connections: usize,
    /// The handshake data buffered from a client, in both versions (`max_handshake_size`).
    pub(crate) handshake_size: usize,
    /// From accept to `HandshakeComplete`, however the client spaces its octets.
    pub(crate) handshake: Duration,
    /// Without application data from the client. Empty records and other chatter do not count.
    pub(crate) idle: Duration,
    /// The whole connection, so that a client cannot hold its slot, or keep the server working, for ever.
    pub(crate) lifetime: Duration,
    /// To hand one reply to the socket. A client that does not read is dropped.
    pub(crate) write: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 256,
            handshake_size: 16 * 1024,
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(60),
            lifetime: Duration::from_secs(3600),
            write: Duration::from_secs(10),
        }
    }
}

/// The server: its identity, its limits and the count of open connections.
pub(crate) struct Echo {
    key: [u8; 32],
    certificate: Vec<u8>,
    limits: Limits,
    open: Arc<AtomicUsize>,
}

/// One of the [`Limits::connections`], given back however the connection ends, a panic included.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Echo {
    /// Use an ECDSA or `EdDSA` key: RSA signing here is not blinded.
    pub(crate) fn new(key: [u8; 32], certificate: Vec<u8>, limits: Limits) -> Self {
        Self {
            key,
            certificate,
            limits,
            open: Arc::default(),
        }
    }

    /// Connections open now.
    pub(crate) fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    /// Accepts one connection and serves it on a thread of its own. `None` when the server is full: the connection
    /// was closed unserved. A server calls this in a loop; one thread does the accepting, so the count cannot be
    /// passed.
    pub(crate) fn accept_one(
        self: &Arc<Self>,
        listener: &TcpListener,
    ) -> std::io::Result<Option<JoinHandle<Result<(), DriveError>>>> {
        let (stream, _) = listener.accept()?;
        if self.open() >= self.limits.connections {
            return Ok(None);
        }
        self.open.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(&self.open));
        let echo = Arc::clone(self);
        std::thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                echo.serve(stream)
            })
            .map(Some)
    }

    /// The engine of one connection. Resumption and client authentication stay off, which is the default.
    fn engine(&self) -> tlskit::Result<tls::Server<EcdsaSigner>> {
        let chain = vec![self.certificate.clone()];
        let tls13 = tls::ServerTls13::new(
            Config13::default().with_certificate_chain(chain.clone()),
            common::signer(&self.key),
        )
        .with_max_handshake_size(self.limits.handshake_size);
        let signer = Box::new(common::signer(&self.key));
        let tls12 = Config12::new(vec![Credential::ecdhe(chain, signer)])
            .with_max_handshake_size(self.limits.handshake_size);
        tls::Server::new(Some(tls13), Some(tls12), random::boxed())
    }

    /// One connection. Any error returns, which drops the engine and the socket.
    fn serve(&self, stream: TcpStream) -> Result<(), DriveError> {
        let accepted = Instant::now();
        let mut driver = TcpDriver::new(self.engine()?, stream, MonotonicClock::new())?;
        driver.handshake(self.limits.handshake)?;
        driver.set_io_timeout(self.limits.write);
        let end = accepted + self.limits.lifetime;
        let mut quiet_until = Instant::now() + self.limits.idle;
        loop {
            let left = quiet_until
                .min(end)
                .saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            // The driver takes every event of the engine after every input, and reports an end of the stream without
            // `close_notify` as `DriveError::Truncated`.
            match driver.recv(left) {
                Ok(Some(data)) if data.is_empty() => {}
                Ok(Some(data)) => {
                    // One deadline for the whole reply, and nothing more is read until it has gone: a client that
                    // does not read cannot make the server queue.
                    driver.write_all(&data)?;
                    quiet_until = Instant::now() + self.limits.idle;
                }
                // The client's `close_notify`. A TLS 1.2 connection is then over and has answered it, and `close`
                // says so with an error; a TLS 1.3 connection still has its own to send.
                Ok(None) => {
                    let _ = driver.close();
                    return Ok(());
                }
                Err(DriveError::Timeout) => break,
                Err(e) => return Err(e),
            }
        }
        driver.close()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(10);
    let (key, certificate, trust) = common::server_identity();
    let echo = Arc::new(Echo::new(key, certificate, Limits::default()));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();

    let server = std::thread::spawn(move || echo.accept_one(&listener));
    let mut client = TcpDriver::connect(
        "127.0.0.1",
        port,
        tls::Config::builder(),
        trust,
        MonotonicClock::new(),
        timeout,
    )?;
    client.send(b"hello over TLS")?;
    if let Some(reply) = client.recv(timeout)? {
        println!("{}", String::from_utf8_lossy(&reply));
    }
    client.close()?;
    if let Some(connection) = server.join().expect("the accepting thread")? {
        connection.join().expect("the connection thread")?;
    }
    Ok(())
}
