//! Secrets the command line holds itself: the listener's ticket key, and the guard around the engines whose random
//! source cannot report a failure as an error.

use tlskit::tls::{Event, RandomFailure};
use tlskit::tls13_server_resume::TicketKey;
use tlskit::{Alert, Error, Result, ct};
use tlskit_io::engine::{DatagramEngine, DatagramEvent, StreamEngine};

/// The ticket key of one `listen` run: held once, in one place on the heap, and wiped on drop. Its `Debug` is
/// redacted. Each connection's [`TicketKey`] is made from it (and wipes itself).
pub struct TicketSecret(Box<[u8; 32]>);

impl TicketSecret {
    /// A key filled by `fill`, in place.
    ///
    /// # Errors
    ///
    /// What `fill` returns.
    pub fn filled<E>(
        fill: impl FnOnce(&mut [u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<Self, E> {
        let mut key = Self(Box::new([0; 32]));
        fill(&mut key.0[..])?;
        Ok(key)
    }

    /// A key object for one engine.
    #[must_use]
    pub fn key(&self) -> TicketKey {
        TicketKey::new(*self.0)
    }

    /// Overwrites the key with zeros (also done on drop).
    pub fn wipe(&mut self) {
        ct::zeroize(&mut self.0[..]);
    }

    /// Whether the key is all zeros.
    #[must_use]
    pub fn is_wiped(&self) -> bool {
        ct::eq(&self.0[..], &[0; 32])
    }
}

impl Drop for TicketSecret {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl core::fmt::Debug for TicketSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TicketSecret(<redacted>)")
    }
}

/// An engine behind the [`RandomFailure`] of the [`tlskit::tls::FailClosedRandom`] it draws from. That source hands
/// out zeros when it fails, so once it has failed nothing the engine computed may reach the peer: every call returns
/// `internal_error`, no octet or event is handed out, and the connection is to be dropped.
pub struct Guarded<E> {
    engine: E,
    failure: RandomFailure,
}

impl<E> Guarded<E> {
    /// Wraps `engine`, whose random source reports to `failure`.
    pub const fn new(engine: E, failure: RandomFailure) -> Self {
        Self { engine, failure }
    }

    /// The engine, to read what it negotiated.
    pub const fn inner(&self) -> &E {
        &self.engine
    }

    /// Whether the random source has failed: nothing the engine computed since may be used.
    #[must_use]
    pub fn random_failed(&self) -> bool {
        self.failure.has_failed()
    }

    fn check(&self) -> Result<()> {
        if self.failure.has_failed() {
            Err(Error::Alert(Alert::InternalError))
        } else {
            Ok(())
        }
    }

    /// Runs one call on the engine between two checks.
    fn call(&mut self, f: impl FnOnce(&mut E) -> Result<()>) -> Result<()> {
        self.check()?;
        let r = f(&mut self.engine);
        self.check()?;
        r
    }
}

impl<E: StreamEngine> StreamEngine for Guarded<E> {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        self.call(|e| e.handle_input(data, now_ms))
    }
    fn take_output(&mut self) -> Vec<u8> {
        let out = self.engine.take_output();
        if self.failure.has_failed() {
            Vec::new()
        } else {
            out
        }
    }
    fn poll_event(&mut self) -> Option<Event> {
        self.check().ok()?;
        self.engine.poll_event()
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        self.call(|e| e.send_application_data(data))
    }
    fn close(&mut self) -> Result<()> {
        self.call(E::close)
    }
    fn transport_closed(&mut self) {
        self.engine.transport_closed();
    }
    fn is_established(&self) -> bool {
        self.check().is_ok() && self.engine.is_established()
    }
}

impl<E: DatagramEngine> DatagramEngine for Guarded<E> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        self.call(|e| e.handle_datagram(now_ms, datagram))
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        self.call(|e| e.handle_timeout(now_ms))
    }
    fn next_deadline(&self) -> Option<u64> {
        self.engine.next_deadline()
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.check().ok()?;
        self.engine.poll_transmit()
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        self.check().ok()?;
        self.engine.poll_event()
    }
    fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        self.call(|e| e.send_application_data(now_ms, data))
    }
    fn close(&mut self) -> Result<()> {
        self.call(E::close)
    }
    fn is_established(&self) -> bool {
        self.check().is_ok() && self.engine.is_established()
    }
    fn is_closed(&self) -> bool {
        self.engine.is_closed()
    }
}
