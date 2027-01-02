//! A TLS echo server that does what `docs/usage.md` section 11 asks of a server on an untrusted network: caps on open
//! connections, in total and per source address, limits on the rate of handshakes, a lowered handshake size limit, a deadline for the handshake, for silence, for the whole connection and
//! for each write, output never queued behind a slow reader, and a connection dropped at its first failure.
//!
//!     cargo run -p tlskit-io --example tls_server
//!
//! The key is made at start and the certificate is a stand-in (`common`): a real server loads both. The numbers in
//! [`Limits::default`] are examples, not recommendations for any protocol. `tlskit-io/tests/server_example.rs` runs
//! this file against clients that break each rule.

// Visible to the test that includes this file.
pub(crate) mod common;

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
    /// Open connections from one source: an IPv4 address, or an IPv6 /64.
    pub(crate) connections_per_source: usize,
    /// Handshakes begun in one `rate_window`, from everyone together. One more is closed before anything is built for
    /// it.
    pub(crate) handshakes: usize,
    /// Handshakes begun in one `rate_window` from one source.
    pub(crate) handshakes_per_source: usize,
    /// The window of the two handshake limits. It is fixed, not sliding: two windows' worth can arrive around its end.
    pub(crate) rate_window: Duration,
    /// The handshake data buffered from a client, in both versions (`max_handshake_size`).
    pub(crate) handshake_size: usize,
    /// From accept to `HandshakeComplete`, however the client spaces its octets.
    pub(crate) handshake: Duration,
    /// Without application data from the client. Empty records and other chatter do not count.
    pub(crate) idle: Duration,
    /// The whole connection, so that a client cannot hold its slot, or keep the server working, for ever.
    pub(crate) lifetime: Duration,
    /// To hand 64 KiB to the socket, which is more than one reply here. A client that does not read is dropped. It is
    /// not the only write deadline: see [`Echo::accept_one`] and `serve`.
    pub(crate) write: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 256,
            connections_per_source: 16,
            handshakes: 100,
            handshakes_per_source: 10,
            rate_window: Duration::from_secs(1),
            handshake_size: 16 * 1024,
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(60),
            lifetime: Duration::from_secs(3600),
            write: Duration::from_secs(10),
        }
    }
}

/// The server: its identity, its limits and who holds its connections.
pub(crate) struct Echo {
    key: [u8; 32],
    certificate: Vec<u8>,
    limits: Limits,
    admission: Arc<Mutex<Admission>>,
}

/// The count of open connections and of the handshakes of the current window, each by source. Neither map grows past
/// its limit: only an admitted connection is entered.
struct Admission {
    open: HashMap<IpAddr, usize>,
    window_began: Instant,
    begun: HashMap<IpAddr, usize>,
}

/// What the per-source limits count. One host commonly has a whole IPv6 /64, so that is one source. An IPv4 client of
/// a dual-stack listener arrives as `::ffff:a.b.c.d` and counts as its IPv4 address.
fn source(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn lock(admission: &Mutex<Admission>) -> MutexGuard<'_, Admission> {
    // Nothing that holds the lock can leave the counts half changed.
    admission.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One of the [`Limits::connections`], given back however the connection ends, a panic included.
pub(crate) struct Slot {
    admission: Arc<Mutex<Admission>>,
    source: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut admission = lock(&self.admission);
        if let Some(count) = admission.open.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                admission.open.remove(&self.source);
            }
        }
    }
}

impl Echo {
    /// Use an ECDSA or `EdDSA` key: RSA signing here is not blinded.
    pub(crate) fn new(key: [u8; 32], certificate: Vec<u8>, limits: Limits) -> Self {
        Self {
            key,
            certificate,
            limits,
            admission: Arc::new(Mutex::new(Admission {
                open: HashMap::new(),
                window_began: Instant::now(),
                begun: HashMap::new(),
            })),
        }
    }

    /// Connections open now.
    #[allow(dead_code)] // The test reads it.
    pub(crate) fn open(&self) -> usize {
        lock(&self.admission).open.values().sum()
    }

    /// A slot for a connection from `peer`, or `None` when a limit of the server or of its source is reached. A
    /// refused connection counts against nothing, so one source cannot use up the total rate with refusals.
    pub(crate) fn admit(&self, peer: IpAddr, now: Instant) -> Option<Slot> {
        let source = source(peer);
        let limits = &self.limits;
        let mut admission = lock(&self.admission);
        if now.saturating_duration_since(admission.window_began) >= limits.rate_window {
            admission.window_began = now;
            admission.begun.clear();
        }
        let of_source = |map: &HashMap<IpAddr, usize>| map.get(&source).copied().unwrap_or(0);
        if admission.open.values().sum::<usize>() >= limits.connections
            || of_source(&admission.open) >= limits.connections_per_source
            || admission.begun.values().sum::<usize>() >= limits.handshakes
            || of_source(&admission.begun) >= limits.handshakes_per_source
        {
            return None;
        }
        *admission.open.entry(source).or_default() += 1;
        *admission.begun.entry(source).or_default() += 1;
        Some(Slot {
            admission: Arc::clone(&self.admission),
            source,
        })
    }

    /// Accepts one connection and serves it on a thread of its own. `None` when a limit is reached: the connection
    /// was closed unserved.
    ///
    /// A server calls this in a loop and does not leave the loop on an error (no `?`): an accept can fail because one
    /// client went away or because the process is out of descriptors, and a thread can fail to start. Log it, pause
    /// for a moment so that a lasting failure does not spin, and go on.
    pub(crate) fn accept_one(
        self: &Arc<Self>,
        listener: &TcpListener,
    ) -> std::io::Result<Option<JoinHandle<Result<(), DriveError>>>> {
        let (stream, peer) = listener.accept()?;
        let Some(slot) = self.admit(peer.ip(), Instant::now()) else {
            return Ok(None);
        };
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
            // `close_notify` as `DriveError::Truncated`. What it writes inside this call (a `KeyUpdate`, an alert) has
            // what is left of `left`, not `Limits::write`.
            match driver.recv(left) {
                // Nothing to echo, or nothing that can be: data read together with the client's `close_notify` is still
                // answered in TLS 1.3, while TLS 1.2 is over by then.
                Ok(Some(data)) if data.is_empty() || !driver.engine().is_established() => {}
                Ok(Some(data)) => {
                    // `write_all` has a new deadline for each 64 KiB; a reply here is one record, so it has one.
                    // Nothing more is read until it has gone: a client that does not read cannot make the server queue.
                    driver.write_all(&data)?;
                    quiet_until = Instant::now() + self.limits.idle;
                }
                // The client's `close_notify`. A TLS 1.2 connection is then over and has answered it, and `close`
                // says so with an error; a TLS 1.3 connection still has its own to send.
                // `close` gives each write of the socket 30 s, even past the lifetime.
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
