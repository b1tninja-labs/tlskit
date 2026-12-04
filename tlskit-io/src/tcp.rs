//! A blocking driver for a stream engine over a [`TcpStream`].

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use tlskit::tls::Event;

use crate::clock::MonotonicClock;
use crate::engine::StreamEngine;
use crate::{DriveError, handshake_step, recv_step};

/// Runs a [`StreamEngine`] over a connected [`TcpStream`]: reads with a deadline, feeds the engine, writes whatever it
/// queued, and hands back its events. Nothing here is asynchronous; every call blocks for at most its `timeout`.
///
/// When the engine fails, the alert it queued is written before the error is returned. When the peer closes the
/// stream without `close_notify` the event [`Event::TruncatedClose`] is delivered (by the engine, or by the driver for
/// engines that cannot tell), never a clean close.
pub struct TcpDriver<E: StreamEngine> {
    engine: E,
    stream: TcpStream,
    clock: MonotonicClock,
    events: VecDeque<Event>,
    buf: Vec<u8>,
    eof: bool,
    peer_closed: bool,
}

impl<E: StreamEngine> TcpDriver<E> {
    /// Wraps a connected stream (`TCP_NODELAY` is set, a failure to set it is ignored) with a write timeout of 30 s.
    ///
    /// # Errors
    ///
    /// The write timeout cannot be set.
    pub fn new(engine: E, stream: TcpStream, clock: MonotonicClock) -> std::io::Result<Self> {
        let _ = stream.set_nodelay(true);
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        Ok(Self {
            engine,
            stream,
            clock,
            events: VecDeque::new(),
            buf: vec![0; 16 * 1024 + 512],
            eof: false,
            peer_closed: false,
        })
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
    #[must_use]
    pub fn into_engine(self) -> E {
        self.engine
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let out = self.engine.take_output();
        if out.is_empty() {
            return Ok(());
        }
        self.stream.write_all(&out)?;
        self.stream.flush()
    }

    fn drain(&mut self) {
        while let Some(e) = self.engine.poll_event() {
            self.peer_closed |= e == Event::PeerClosed;
            self.events.push_back(e);
        }
    }

    /// Runs until an event is queued, the stream ended, or `deadline` passed.
    fn fill(&mut self, deadline: Instant) -> Result<(), DriveError> {
        loop {
            self.flush()?;
            self.drain();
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
                    let data = self.buf[..n].to_vec();
                    if let Err(e) = self.engine.handle_input(&data, now) {
                        // The alert the engine queued goes out first; a dead socket does not hide the cause.
                        let _ = self.flush();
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
        Ok(self.flush()?)
    }

    /// The next application data, or `None` after the peer's `close_notify`, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`]; the end of the stream without `close_notify` is [`DriveError::Truncated`].
    pub fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, DriveError> {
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
        self.flush()?;
        let _ = self.stream.shutdown(Shutdown::Write);
        Ok(())
    }
}

/// A reset or abort is the peer ending the transport without `close_notify`, like an end of stream.
fn is_reset(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    )
}
