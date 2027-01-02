//! A blocking driver for a stream engine over a [`TcpStream`].

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use tlskit::auth::Authenticator;
use tlskit::tls::{self, Event};

use crate::clock::MonotonicClock;
use crate::engine::StreamEngine;
use crate::{DriveError, handshake_step, random, recv_step};

/// Runs a [`StreamEngine`] over a connected [`TcpStream`]: reads with a deadline, feeds the engine, writes whatever it
/// queued, and hands back its events. Nothing here is asynchronous; every call with a `timeout` blocks for at most that,
/// reading and writing together.
///
/// After a write has timed out no more is written (the state of such a socket is not defined on every system): later
/// calls that have something to send fail with [`std::io::ErrorKind::BrokenPipe`].
///
/// When the engine fails, the alert it queued is written before the error is returned. When the peer closes the
/// stream without `close_notify` the event [`Event::TruncatedClose`] is delivered (by the engine, or by the driver for
/// engines that cannot tell), never a clean close.
///
/// The driver takes an event from the engine only when it is about to hand it out, so events it has not delivered are
/// still in the engine after [`TcpDriver::into_engine`]. (After a failed call, and once the stream has ended, the driver
/// holds the rest itself.)
///
/// The driver is also [`Read`] and [`Write`] for application data, after the handshake, each call bounded by
/// [`TcpDriver::set_io_timeout`]. `Ok(0)` from `read` means `close_notify` came; a stream cut without it is
/// [`ErrorKind::UnexpectedEof`], on this call and every later one. The [`DriveError`] is the inner error of the
/// [`std::io::Error`], except for a socket error, which is passed on as it is.
pub struct TcpDriver<E: StreamEngine> {
    engine: E,
    stream: TcpStream,
    clock: MonotonicClock,
    events: VecDeque<Event>,
    buf: Vec<u8>,
    eof: bool,
    peer_closed: bool,
    /// Output taken from the engine; the octets from `pending_at` on are not yet written.
    pending: Vec<u8>,
    pending_at: usize,
    write_timed_out: bool,
    /// Application data a `read` call had no room for: the octets from `unread_at` on.
    unread: Vec<u8>,
    unread_at: usize,
    io_timeout: Duration,
}

impl<E: StreamEngine> TcpDriver<E> {
    /// Wraps a connected stream (`TCP_NODELAY` is set, a failure to set it is ignored) with a write timeout of 30 s, the one for
    /// [`TcpDriver::send`] and [`TcpDriver::close`], which take none.
    ///
    /// # Errors
    ///
    /// The write timeout cannot be set.
    pub fn new(engine: E, stream: TcpStream, clock: MonotonicClock) -> std::io::Result<Self> {
        let _ = stream.set_nodelay(true);
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        Ok(Self {
            engine,
            stream,
            clock,
            events: VecDeque::new(),
            buf: vec![0; 16 * 1024 + 512],
            eof: false,
            peer_closed: false,
            pending: Vec::new(),
            pending_at: 0,
            write_timed_out: false,
            unread: Vec::new(),
            unread_at: 0,
            io_timeout: WRITE_TIMEOUT,
        })
    }

    /// How long one call of [`Read::read`], [`Write::write`] or [`Write::flush`] may block (30 s until set).
    pub fn set_io_timeout(&mut self, timeout: Duration) {
        self.io_timeout = timeout;
    }

    /// The most octets one read of the socket takes (16 896 until set, one full record; at least 1). A larger buffer
    /// reads several records at once, a smaller one saves memory on an idle connection.
    pub fn set_read_size(&mut self, octets: usize) {
        self.buf = vec![0; octets.max(1)];
    }

    /// The engine, for queries (negotiated version, peer certificates, ...).
    #[must_use]
    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// The engine, for calls the driver does not wrap (`resolve_authentication`, ...). Whatever it queues is written
    /// by the next driver call.
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    /// The stream, for its addresses and options.
    #[must_use]
    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    /// Gives the engine back, dropping the stream.
    ///
    /// Events the driver has not delivered stay in the engine, in order: read them with its `poll_event`. That includes
    /// application data that arrived with the peer's last handshake flight. What a [`Read::read`] call had no room for
    /// has already left the engine and is dropped here; [`TcpDriver::recv`] returns it first, without reading the
    /// socket. Octets still in the socket are lost with the stream.
    #[must_use]
    pub fn into_engine(self) -> E {
        self.engine
    }

    /// Writes what the engine queued, by `deadline` if there is one, else with [`WRITE_TIMEOUT`] for each write.
    fn flush_output(&mut self, deadline: Option<Instant>) -> Result<(), DriveError> {
        // What an earlier call wrote is dropped here, once, and not after every short write.
        self.pending.drain(..self.pending_at);
        self.pending_at = 0;
        if self.pending.is_empty() {
            self.pending = self.engine.take_output();
        } else {
            self.pending.append(&mut self.engine.take_output());
        }
        if self.pending.is_empty() {
            return Ok(());
        }
        if self.write_timed_out {
            return Err(std::io::Error::from(ErrorKind::BrokenPipe).into());
        }
        while self.pending_at < self.pending.len() {
            // Even with the deadline passed, one short attempt: an alert due still goes out on a healthy socket.
            let left = deadline.map_or(WRITE_TIMEOUT, |d| {
                d.saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1))
            });
            self.stream.set_write_timeout(Some(left))?;
            match self.stream.write(&self.pending[self.pending_at..]) {
                Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero).into()),
                Ok(n) => {
                    self.pending_at += n;
                    if self.pending_at < self.pending.len()
                        && deadline.is_some_and(|d| Instant::now() >= d)
                    {
                        return Err(DriveError::Timeout);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    self.write_timed_out = true;
                    return Err(DriveError::Timeout);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(self.stream.flush()?)
    }

    /// Takes the next event from the engine if the driver holds none. Taking no more than that leaves the rest for a
    /// caller of [`TcpDriver::into_engine`].
    fn pull(&mut self) {
        let next = self.events.is_empty().then(|| self.engine.poll_event());
        if let Some(e) = next.flatten() {
            self.hold(e);
        }
    }

    /// Takes every event, where the connection is over and they have to be looked through.
    fn drain(&mut self) {
        while let Some(e) = self.engine.poll_event() {
            self.hold(e);
        }
    }

    fn hold(&mut self, e: Event) {
        self.peer_closed |= e == Event::PeerClosed;
        self.events.push_back(e);
    }

    /// Runs until an event is queued, the stream ended, or `deadline` passed.
    fn fill(&mut self, deadline: Instant) -> Result<(), DriveError> {
        loop {
            self.flush_output(Some(deadline))?;
            self.pull();
            // So the socket is read only once the engine has no event left.
            if !self.events.is_empty() || self.eof {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(DriveError::Timeout);
            }
            self.stream.set_read_timeout(Some(left))?;
            match self.stream.read(&mut self.buf) {
                Ok(0) => self.end_of_stream(),
                Err(e) if is_reset(&e) => self.end_of_stream(),
                Ok(n) => {
                    let now = self.clock.now_ms();
                    if let Err(e) = self.engine.handle_input(&self.buf[..n], now) {
                        // The alert the engine queued goes out first; a dead socket does not hide the cause.
                        let _ = self.flush_output(Some(deadline));
                        self.drain();
                        let received = self.events.iter().find_map(|ev| match ev {
                            Event::AlertReceived(a) => Some(*a),
                            _ => None,
                        });
                        return Err(received.map_or(DriveError::Tls(e), DriveError::AlertReceived));
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(DriveError::Timeout);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// The transport ended: tell the engine and make sure the caller sees a truncation unless `close_notify` came.
    fn end_of_stream(&mut self) {
        self.eof = true;
        self.engine.transport_closed();
        self.drain();
        let told = self.events.iter().any(|e| *e == Event::TruncatedClose);
        if !self.peer_closed && !told {
            self.events.push_back(Event::TruncatedClose);
        }
    }

    /// The next event, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Timeout`], [`DriveError::Io`], [`DriveError::Tls`] or [`DriveError::AlertReceived`] as the
    /// input is handled, and [`DriveError::Closed`] when the stream has ended and every event was delivered.
    pub fn next_event(&mut self, timeout: Duration) -> Result<Event, DriveError> {
        if let Some(data) = self.take_unread() {
            return Ok(Event::ApplicationData(data));
        }
        self.fill(Instant::now() + timeout)?;
        self.events.pop_front().ok_or(DriveError::Closed)
    }

    /// Runs the handshake to completion within `timeout`. Events that arrive before it completes and are not
    /// application data stay queued; application data before completion cannot happen.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`]; [`DriveError::AuthenticationNeeded`] when the verdict was deferred (resolve it on
    /// [`TcpDriver::engine_mut`] and call again).
    pub fn handshake(&mut self, timeout: Duration) -> Result<(), DriveError> {
        let deadline = Instant::now() + timeout;
        loop {
            self.fill(deadline)?;
            let Some(e) = self.events.pop_front() else {
                return Err(DriveError::Closed);
            };
            if let Some(done) = handshake_step(&e) {
                return done;
            }
        }
    }

    /// Queues application data and writes it.
    ///
    /// # Errors
    ///
    /// The engine refuses (handshake not complete, connection over) or the write fails.
    pub fn send(&mut self, data: &[u8]) -> Result<(), DriveError> {
        self.engine.send_application_data(data)?;
        self.flush_output(None)
    }

    /// The next application data, or `None` after the peer's `close_notify`, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`]; the end of the stream without `close_notify` is [`DriveError::Truncated`].
    pub fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, DriveError> {
        if let Some(data) = self.take_unread() {
            return Ok(Some(data));
        }
        let deadline = Instant::now() + timeout;
        loop {
            self.fill(deadline)?;
            let Some(e) = self.events.pop_front() else {
                return Err(DriveError::Closed);
            };
            if let Some(done) = recv_step(e) {
                return done;
            }
        }
    }

    /// Sends `close_notify` and shuts the write side of the stream.
    ///
    /// # Errors
    ///
    /// The engine says the connection is over, or the write fails.
    pub fn close(&mut self) -> Result<(), DriveError> {
        self.engine.close()?;
        self.flush_output(None)?;
        let _ = self.stream.shutdown(Shutdown::Write);
        Ok(())
    }

    /// What a `read` call left behind, so that `recv` and `next_event` see it first.
    fn take_unread(&mut self) -> Option<Vec<u8>> {
        if self.unread_at >= self.unread.len() {
            return None;
        }
        let mut data = std::mem::take(&mut self.unread);
        data.drain(..self.unread_at);
        self.unread_at = 0;
        Some(data)
    }
}

impl<A: Authenticator> TcpDriver<tls::Client<A>> {
    /// Connects to `host` and runs the handshake, all within `timeout`. `host` is a DNS name or an IP address literal
    /// (without brackets). It is also the server name, the one the `Authenticator` judges the certificate against,
    /// unless `config.server_name` is already set. The randomness is the operating system's.
    ///
    /// `clock` times the connection; with resumption use one clock for every connection that shares a session store.
    /// The name lookup is the system's and is not bounded by `timeout`; the addresses it gives are tried in order.
    /// An `Authenticator` that answers `Defer` cannot be resolved here (the driver is dropped with the error): use
    /// [`TcpDriver::new`] and [`TcpDriver::handshake`].
    ///
    /// # Errors
    ///
    /// [`DriveError::Tls`] for a configuration that does not build (nothing is dialled then), [`DriveError::Io`] when
    /// no address accepts, and whatever [`TcpDriver::handshake`] reports.
    pub fn connect(
        host: &str,
        port: u16,
        mut config: tls::ConfigBuilder,
        auth: A,
        clock: MonotonicClock,
        timeout: Duration,
    ) -> Result<Self, DriveError> {
        let deadline = Instant::now() + timeout;
        config.server_name.get_or_insert_with(|| host.to_owned());
        let config = config.build().map_err(tlskit::Error::from)?;
        let engine = tls::Client::new_at(config, random::boxed(), auth, clock.now_ms())?;
        let stream = dial(host, port, deadline)?;
        let mut driver = Self::new(engine, stream, clock)?;
        driver.handshake(deadline.saturating_duration_since(Instant::now()))?;
        Ok(driver)
    }
}

/// The first address of `host` that accepts a connection before `deadline`.
fn dial(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, DriveError> {
    let mut last = DriveError::Io(std::io::Error::from(ErrorKind::NotFound));
    for addr in (host, port).to_socket_addrs()? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DriveError::Timeout);
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == ErrorKind::TimedOut => last = DriveError::Timeout,
            Err(e) => last = DriveError::Io(e),
        }
    }
    Err(last)
}

impl<E: StreamEngine> Read for TcpDriver<E> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        // A loop: a record may carry no data, which is not the end of the stream.
        while self.unread_at >= self.unread.len() {
            if self.peer_closed && self.events.is_empty() {
                return Ok(0);
            }
            match self.recv(self.io_timeout) {
                Ok(Some(data)) => {
                    self.unread = data;
                    self.unread_at = 0;
                }
                Ok(None) => return Ok(0),
                // Every event was delivered and the peer never said `close_notify`: a cut stream stays cut.
                Err(DriveError::Closed) => return Err(to_io(DriveError::Truncated)),
                Err(e) => return Err(to_io(e)),
            }
        }
        let n = out.len().min(self.unread.len() - self.unread_at);
        out[..n].copy_from_slice(&self.unread[self.unread_at..self.unread_at + n]);
        self.unread_at += n;
        Ok(n)
    }
}

impl<E: StreamEngine> Write for TcpDriver<E> {
    /// Sends at most 64 KiB of `data` and says how much.
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if !self.engine.is_established() {
            return Err(std::io::Error::from(ErrorKind::NotConnected));
        }
        let n = data.len().min(WRITE_CHUNK);
        self.engine
            .send_application_data(&data[..n])
            .map_err(|e| to_io(e.into()))?;
        Write::flush(self)?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_output(Some(Instant::now() + self.io_timeout))
            .map_err(to_io)
    }
}

/// The most one `write` call takes, so that its timeout bounds a known amount of work.
const WRITE_CHUNK: usize = 64 * 1024;

fn to_io(e: DriveError) -> std::io::Error {
    let e = match e {
        DriveError::Io(inner) => return inner,
        other => other,
    };
    let kind = match &e {
        DriveError::Timeout => ErrorKind::TimedOut,
        DriveError::Truncated => ErrorKind::UnexpectedEof,
        DriveError::Closed => ErrorKind::NotConnected,
        DriveError::AlertReceived(_) => ErrorKind::ConnectionAborted,
        DriveError::Tls(_) => ErrorKind::InvalidData,
        // A stream engine reports no early data.
        DriveError::AuthenticationNeeded | DriveError::EarlyData | DriveError::Io(_) => {
            ErrorKind::Other
        }
    };
    std::io::Error::new(kind, e)
}

/// The write timeout of the calls that take no `timeout`.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// A reset or abort is the peer ending the transport without `close_notify`, like an end of stream.
fn is_reset(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    )
}
