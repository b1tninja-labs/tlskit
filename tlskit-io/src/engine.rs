//! What the drivers need from an engine, implemented for the engine types of `tlskit`.
//!
//! Every engine reports the one event type of the front end, [`tlskit::tls::Event`]; the TLS 1.2 `Closed` and the
//! DTLS `Alert` and `Closed` are mapped to `PeerClosed` and `AlertReceived`.

use tlskit::auth::Authenticator;
use tlskit::tls::Event;
use tlskit::tls13_server::Signer as Signer13;
use tlskit::{
    dtls, dtls_dual, dtls_server, dtls13_client, dtls13_server, tls, tls12, tls12_server, tls13,
    tls13_server,
};

type Result<T> = tlskit::Result<T>;

/// A stream engine: octets in, octets out, no timers (TLS over TCP).
pub trait StreamEngine {
    /// Consumes received octets; `now_ms` is the clock reading (ticket ages).
    ///
    /// # Errors
    ///
    /// As the engine's `handle_input`; a fatal alert due is already in [`StreamEngine::take_output`].
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()>;
    /// The octets to send, emptied by the call.
    fn take_output(&mut self) -> Vec<u8>;
    /// The next event.
    fn poll_event(&mut self) -> Option<Event>;
    /// Queues application data.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    fn send_application_data(&mut self, data: &[u8]) -> Result<()>;
    /// Queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    fn close(&mut self) -> Result<()>;
    /// The transport ended. Engines that cannot tell (the servers) do nothing: the driver reports the
    /// truncation itself.
    fn transport_closed(&mut self) {}
    /// True once the handshake is complete and the connection has not ended.
    fn is_established(&self) -> bool;
}

/// What a [`DatagramEngine`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::module_name_repetitions)]
pub enum DatagramEvent {
    /// An event every engine has.
    Event(Event),
    /// 0-RTT application data a DTLS 1.3 server accepted. An attacker can replay it unless the server's replay defence
    /// holds, and it arrives before the handshake is complete, so it is never [`Event::ApplicationData`].
    EarlyData(EarlyData),
}

/// The octets of one 0-RTT record. `Debug` shows only the length: they are plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct EarlyData(pub Vec<u8>);

impl std::fmt::Debug for EarlyData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EarlyData({} octets)", self.0.len())
    }
}

/// A datagram engine with timers (DTLS over UDP).
pub trait DatagramEngine {
    /// Consumes one datagram at `now_ms`.
    ///
    /// # Errors
    ///
    /// As the engine's `handle_datagram`.
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()>;
    /// The clock reached the deadline.
    ///
    /// # Errors
    ///
    /// The retransmission budget is spent.
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()>;
    /// When `handle_timeout` must next be called.
    fn next_deadline(&self) -> Option<u64>;
    /// The next datagram to send.
    fn poll_transmit(&mut self) -> Option<Vec<u8>>;
    /// The next event, or early data.
    fn poll_event(&mut self) -> Option<DatagramEvent>;
    /// Queues application data at `now_ms` (DTLS 1.3 starts timers from it; DTLS 1.2 does not use it).
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the association is over.
    fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()>;
    /// Queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the association is already over.
    fn close(&mut self) -> Result<()>;
    /// True once the handshake is complete and the association has not ended.
    fn is_established(&self) -> bool;
    /// True once the association is over.
    fn is_closed(&self) -> bool;
}

fn from13(e: tls13::Event) -> Option<Event> {
    Some(match e {
        tls13::Event::HandshakeComplete => Event::HandshakeComplete,
        tls13::Event::ApplicationData(d) => Event::ApplicationData(d),
        tls13::Event::PeerClosed => Event::PeerClosed,
        tls13::Event::AlertReceived(a) => Event::AlertReceived(a),
        tls13::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
        tls13::Event::TruncatedClose => Event::TruncatedClose,
        tls13::Event::AlertSent(a) => Event::AlertSent(a),
        tls13::Event::CertificateStatus { entry, response } => {
            Event::CertificateStatus { entry, response }
        }
        // A variant this driver does not know carries nothing it can report; errors come from the calls.
        _ => return None,
    })
}

fn from12(e: tls12::Event) -> Option<Event> {
    Some(match e {
        tls12::Event::HandshakeComplete => Event::HandshakeComplete,
        tls12::Event::ApplicationData(d) => Event::ApplicationData(d),
        tls12::Event::Closed => Event::PeerClosed,
        tls12::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
        tls12::Event::TruncatedClose => Event::TruncatedClose,
        tls12::Event::AlertReceived(a) => Event::AlertReceived(a),
        tls12::Event::AlertSent(a) => Event::AlertSent(a),
        tls12::Event::CertificateStatus { entry, response } => {
            Event::CertificateStatus { entry, response }
        }
        // A variant this driver does not know carries nothing it can report; errors come from the calls.
        _ => return None,
    })
}

/// The DTLS 1.3 events a driver can report. The others (session tickets, key updates, connection IDs, path
/// validation, post-handshake authentication, and whether early data was accepted) carry no application data, have no
/// [`Event`] and are `None`.
fn from_dtls13(e: dtls13_client::Event) -> Option<DatagramEvent> {
    use dtls13_client::Event as E;
    let event = match e {
        E::EarlyData(d) => return Some(DatagramEvent::EarlyData(EarlyData(d))),
        E::HandshakeComplete => Event::HandshakeComplete,
        E::ApplicationData(d) => Event::ApplicationData(d),
        E::Alert(a) => Event::AlertReceived(a),
        E::Closed => Event::PeerClosed,
        _ => return None,
    };
    Some(DatagramEvent::Event(event))
}

fn from_dual(e: dtls_dual::Event) -> Option<DatagramEvent> {
    let event = match e {
        dtls_dual::Event::HandshakeComplete { .. } => Event::HandshakeComplete,
        dtls_dual::Event::ApplicationData(d) => Event::ApplicationData(d),
        dtls_dual::Event::Alert(a) => Event::AlertReceived(a),
        dtls_dual::Event::Closed => Event::PeerClosed,
        dtls_dual::Event::Dtls13(e) => return from_dtls13(e),
        _ => return None,
    };
    Some(DatagramEvent::Event(event))
}

fn from_dtls(e: dtls::Event) -> Option<Event> {
    Some(match e {
        dtls::Event::HandshakeComplete => Event::HandshakeComplete,
        dtls::Event::ApplicationData(d) => Event::ApplicationData(d),
        dtls::Event::Alert(a) => Event::AlertReceived(a),
        dtls::Event::Closed => Event::PeerClosed,
        _ => return None,
    })
}

impl<A: Authenticator> StreamEngine for tls::Client<A> {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        // Tickets and sessions that arrive in `data` are stamped with the driver's clock (a no-op without resumption).
        tls::Client::set_time(self, now_ms);
        tls::Client::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls::Client::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls::Client::poll_event(self)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls::Client::close(self)
    }
    fn transport_closed(&mut self) {
        tls::Client::transport_closed(self);
    }
    fn is_established(&self) -> bool {
        tls::Client::is_established(self)
    }
}

/// The combined server of the front end. It cannot be told that the transport ended:
/// the driver reports the truncation.
impl<S: Signer13> StreamEngine for tls::Server<S> {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls::Server::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls::Server::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls::Server::poll_event(self)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls::Server::close(self)
    }
    fn is_established(&self) -> bool {
        // Not `is_closed`, which in TLS 1.3 is true after the peer's `close_notify` alone: that closes the peer's side
        // only, and this one may still write (RFC 9846, section 6.1).
        tls::Server::is_established(self)
    }
}

impl<A: Authenticator> StreamEngine for tls13::Client<A> {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        self.handle_input_at(data, now_ms)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls13::Client::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        std::iter::from_fn(|| tls13::Client::poll_event(self)).find_map(from13)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls13::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls13::Client::close(self);
        Ok(())
    }
    fn transport_closed(&mut self) {
        tls13::Client::transport_closed(self);
    }
    fn is_established(&self) -> bool {
        self.is_connected()
    }
}

impl<A: Authenticator> StreamEngine for tls12::Client<A> {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls12::Client::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls12::Client::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        std::iter::from_fn(|| tls12::Client::poll_event(self)).find_map(from12)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls12::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls12::Client::close(self)
    }
    fn transport_closed(&mut self) {
        tls12::Client::transport_closed(self);
    }
    fn is_established(&self) -> bool {
        tls12::Client::is_established(self) && !tls12::Client::is_closed(self)
    }
}

impl<S: Signer13> StreamEngine for tls13_server::Server<S> {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls13_server::Server::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls13_server::Server::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        std::iter::from_fn(|| tls13_server::Server::poll_event(self)).find_map(from13)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls13_server::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls13_server::Server::close(self);
        Ok(())
    }
    fn is_established(&self) -> bool {
        self.is_connected()
    }
}

impl StreamEngine for tls12_server::Server {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls12_server::Server::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls12_server::Server::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        std::iter::from_fn(|| tls12_server::Server::poll_event(self)).find_map(from12)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls12_server::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls12_server::Server::close(self)
    }
    fn is_established(&self) -> bool {
        tls12_server::Server::is_established(self) && !tls12_server::Server::is_closed(self)
    }
}

impl<A: Authenticator> DatagramEngine for dtls::Client<A> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls::Client::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls::Client::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls::Client::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls::Client::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        std::iter::from_fn(|| dtls::Client::poll_event(self))
            .find_map(from_dtls)
            .map(DatagramEvent::Event)
    }
    fn send_application_data(&mut self, _now_ms: u64, data: &[u8]) -> Result<()> {
        dtls::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls::Client::close(self)
    }
    fn is_established(&self) -> bool {
        dtls::Client::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls::Client::is_closed(self)
    }
}

impl DatagramEngine for dtls_server::Server {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls_server::Server::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls_server::Server::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls_server::Server::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls_server::Server::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        std::iter::from_fn(|| dtls_server::Server::poll_event(self))
            .find_map(from_dtls)
            .map(DatagramEvent::Event)
    }
    fn send_application_data(&mut self, _now_ms: u64, data: &[u8]) -> Result<()> {
        dtls_server::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls_server::Server::close(self)
    }
    fn is_established(&self) -> bool {
        dtls_server::Server::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls_server::Server::is_closed(self)
    }
}

// DTLS 1.3, and the engines that serve DTLS 1.3 or 1.2. What carries no application data and has no `Event` is consumed
// and dropped by `poll_event`: a caller that needs session tickets, connection IDs or post-handshake authentication drives
// the engine itself. 0-RTT data is passed on as `DatagramEvent::EarlyData`.

impl<A: Authenticator> DatagramEngine for dtls13_client::Client<A> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls13_client::Client::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls13_client::Client::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls13_client::Client::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls13_client::Client::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        // The events with no `Event` are passed over, so that `None` still means "nothing is queued".
        std::iter::from_fn(|| dtls13_client::Client::poll_event(self)).find_map(from_dtls13)
    }
    fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        dtls13_client::Client::send_application_data(self, now_ms, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls13_client::Client::close(self)
    }
    fn is_established(&self) -> bool {
        dtls13_client::Client::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls13_client::Client::is_closed(self)
    }
}

impl<S: Signer13> DatagramEngine for dtls13_server::Server<S> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls13_server::Server::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls13_server::Server::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls13_server::Server::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls13_server::Server::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        // The events with no `Event` are passed over, so that `None` still means "nothing is queued".
        std::iter::from_fn(|| dtls13_server::Server::poll_event(self)).find_map(from_dtls13)
    }
    fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        dtls13_server::Server::send_application_data(self, now_ms, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls13_server::Server::close(self)
    }
    fn is_established(&self) -> bool {
        dtls13_server::Server::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls13_server::Server::is_closed(self)
    }
}

impl<A: Authenticator> DatagramEngine for dtls_dual::Client<A> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls_dual::Client::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls_dual::Client::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls_dual::Client::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls_dual::Client::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        // The events with no `Event` are passed over, so that `None` still means "nothing is queued".
        std::iter::from_fn(|| dtls_dual::Client::poll_event(self)).find_map(from_dual)
    }
    fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        dtls_dual::Client::send_application_data(self, now_ms, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls_dual::Client::close(self)
    }
    fn is_established(&self) -> bool {
        dtls_dual::Client::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls_dual::Client::is_closed(self)
    }
}

impl<S: Signer13> DatagramEngine for dtls_dual::Server<S> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls_dual::Server::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls_dual::Server::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls_dual::Server::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls_dual::Server::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        // The events with no `Event` are passed over, so that `None` still means "nothing is queued".
        std::iter::from_fn(|| dtls_dual::Server::poll_event(self)).find_map(from_dual)
    }
    fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        dtls_dual::Server::send_application_data(self, now_ms, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls_dual::Server::close(self)
    }
    fn is_established(&self) -> bool {
        dtls_dual::Server::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls_dual::Server::is_closed(self)
    }
}
