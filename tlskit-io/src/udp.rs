//! A blocking driver for a datagram engine over a [`UdpSocket`].

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use tlskit::tls::Event;

use crate::clock::MonotonicClock;
use crate::engine::{DatagramEngine, DatagramEvent};
use crate::{DriveError, handshake_step, recv_step};

/// Runs a [`DatagramEngine`] over a connected [`UdpSocket`]: sends what the engine queues, calls its
/// `handle_timeout` when `next_deadline` passes (the read timeout is set to the time left), feeds it each datagram,
/// and hands back its events.
///
/// The socket must be connected (`UdpSocket::connect`), so only the peer's datagrams are read. An ICMP error that the
/// system reports on a connected socket (`ConnectionReset`, `ConnectionRefused`) is ignored: UDP is unreliable, and
/// the retransmission budget of the engine, or the caller's timeout, ends a handshake nobody answers.
///
/// 0-RTT data (a DTLS 1.3 server with early data enabled) can be replayed, so it is never handed out as application
/// data. While any is waiting, [`UdpDriver::handshake`], [`UdpDriver::recv`] and [`UdpDriver::next_event`] fail with
/// [`DriveError::EarlyData`]; read it with [`UdpDriver::take_early_data`] and call again.
///
/// The driver takes an event from the engine only when it is about to hand it out, so events it has not delivered are
/// still in the engine after [`UdpDriver::into_engine`]. (After a failed call the driver holds the rest itself.)
///
/// A datagram longer than the receive buffer ([`UdpDriver::set_max_datagram`]) is dropped whole, like a lost one.
pub struct UdpDriver<E: DatagramEngine> {
    engine: E,
    socket: UdpSocket,
    clock: MonotonicClock,
    events: VecDeque<Event>,
    early: Vec<Vec<u8>>,
    buf: Vec<u8>,
}

impl<E: DatagramEngine> UdpDriver<E> {
    /// Wraps a connected socket. `clock` must be the clock the engine's start time was read from.
    ///
    /// # Errors
    ///
    /// The socket is not connected.
    pub fn new(engine: E, socket: UdpSocket, clock: MonotonicClock) -> std::io::Result<Self> {
        socket.peer_addr()?;
        Ok(Self {
            engine,
            socket,
            clock,
            events: VecDeque::new(),
            early: Vec::new(),
            buf: vec![0; MAX_DATAGRAM + 1],
        })
    }

    /// The longest datagram the driver receives, from 1 to 65 535 octets. Until set it is 18 445, the longest DTLS 1.2
    /// record with its header; raise it for a peer that packs several records into larger datagrams.
    pub fn set_max_datagram(&mut self, octets: usize) {
        // One octet more than asked for, so that a longer datagram cut off by the system can be told apart.
        self.buf = vec![0; octets.clamp(1, 65_535) + 1];
    }

    /// The engine, for queries.
    #[must_use]
    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// The engine, for calls the driver does not wrap. Whatever it queues is sent by the next driver call.
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    /// The socket, for its addresses and options.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Gives the engine back, dropping the socket.
    ///
    /// Events the driver has not delivered stay in the engine, in order: read them with its `poll_event`. That includes
    /// application data that arrived with the peer's last handshake flight. 0-RTT data the driver is holding is dropped
    /// here: take it first with [`UdpDriver::take_early_data`]. Datagrams still in the socket are lost with it.
    #[must_use]
    pub fn into_engine(self) -> E {
        self.engine
    }

    /// The 0-RTT records that have arrived and were not read yet, oldest first. **An attacker can replay them** unless
    /// the server's replay defence holds, and they arrived before the handshake was complete: act on them only where a
    /// repeat does no harm.
    pub fn take_early_data(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.early)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        while let Some(d) = self.engine.poll_transmit() {
            match self.socket.send(&d) {
                Ok(_) => {}
                Err(e) if ignorable(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Takes events from the engine until the driver holds one, and any early data ahead of it. Taking no more than
    /// that leaves the rest for a caller of [`UdpDriver::into_engine`].
    fn pull(&mut self) {
        while self.events.is_empty() {
            let Some(e) = self.engine.poll_event() else {
                return;
            };
            self.hold(e);
        }
    }

    /// Takes every event, where the association has failed and they have to be looked through.
    fn drain(&mut self) {
        while let Some(e) = self.engine.poll_event() {
            self.hold(e);
        }
    }

    fn hold(&mut self, e: DatagramEvent) {
        match e {
            DatagramEvent::Event(e) => self.events.push_back(e),
            DatagramEvent::EarlyData(d) => self.early.push(d.0),
        }
    }

    fn fail(&mut self, e: tlskit::Error) -> DriveError {
        let _ = self.flush();
        self.drain();
        let received = self.events.iter().find_map(|ev| match ev {
            Event::AlertReceived(a) => Some(*a),
            _ => None,
        });
        received.map_or(DriveError::Tls(e), DriveError::AlertReceived)
    }

    /// Runs until an event is queued, the association is over, or `deadline` passed.
    fn fill(&mut self, deadline: Instant) -> Result<(), DriveError> {
        loop {
            self.flush()?;
            self.pull();
            // Before any event: the caller must not get past early data without having seen that there is some.
            if !self.early.is_empty() {
                return Err(DriveError::EarlyData);
            }
            if !self.events.is_empty() || self.engine.is_closed() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(DriveError::Timeout);
            }
            let now_ms = self.clock.now_ms();
            let mut wait = left;
            if let Some(due) = self.engine.next_deadline() {
                if due <= now_ms {
                    if let Err(e) = self.engine.handle_timeout(now_ms) {
                        return Err(self.fail(e));
                    }
                    continue;
                }
                wait = wait.min(Duration::from_millis(due - now_ms));
            }
            // A zero read timeout is an error in `std`: wait at least a millisecond.
            self.socket
                .set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
            match self.socket.recv(&mut self.buf) {
                Ok(n) if n == self.buf.len() => {} // too long: the system cut it off
                Ok(n) => {
                    let now = self.clock.now_ms();
                    if let Err(e) = self.engine.handle_datagram(now, &self.buf[..n]) {
                        return Err(self.fail(e));
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) if ignorable(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// The next event, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Timeout`], [`DriveError::Io`], [`DriveError::Tls`] (also the spent retransmission budget) or
    /// [`DriveError::AlertReceived`]; [`DriveError::Closed`] when the association is over and every event was delivered.
    pub fn next_event(&mut self, timeout: Duration) -> Result<Event, DriveError> {
        self.fill(Instant::now() + timeout)?;
        self.events.pop_front().ok_or(DriveError::Closed)
    }

    /// Runs the handshake to completion within `timeout`.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`].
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

    /// Queues application data (one record, one datagram) and sends it.
    ///
    /// # Errors
    ///
    /// The engine refuses or the send fails.
    pub fn send(&mut self, data: &[u8]) -> Result<(), DriveError> {
        let now = self.clock.now_ms();
        self.engine.send_application_data(now, data)?;
        Ok(self.flush()?)
    }

    /// The next application data, or `None` after the peer's `close_notify`, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`].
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

    /// Sends `close_notify` (not retransmitted).
    ///
    /// # Errors
    ///
    /// The engine says the association is over, or the send fails.
    pub fn close(&mut self) -> Result<(), DriveError> {
        self.engine.close()?;
        Ok(self.flush()?)
    }
}

/// A DTLS 1.2 record at its longest: a 13-octet header and 2^14 + 2048 octets.
const MAX_DATAGRAM: usize = 13 + (1 << 14) + 2048;

/// Windows reports a datagram longer than the buffer as an error (`WSAEMSGSIZE`) where other systems cut it off.
fn oversize(e: &std::io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(10_040)
}

fn ignorable(e: &std::io::Error) -> bool {
    oversize(e)
        || matches!(
            e.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused | ErrorKind::Interrupted
        )
}
