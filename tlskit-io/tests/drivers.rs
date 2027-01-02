//! The drivers beyond the first pairs: the combined server of the front end over `TcpDriver`, `TcpDriver::connect`, the
//! `Read` and `Write` impls, the read size, `DriveError` as an `Error`, DTLS 1.3 and the dual-stack engines over
//! `UdpDriver`, and the datagram size. The peers are the crate's own on 127.0.0.1: no third-party peer.

mod support;

use std::error::Error as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use support::{AcceptAll, NAME, RejectAll};
use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, Verdict};
use tlskit::dtls13_psk::{PskOffer, ServerPsk};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{self, Event};
use tlskit::tls12_msg::CipherSuite as Suite12;
use tlskit::tls13_server_resume::{
    AntiReplay, EarlyDataPolicy, ReplayDefence, ReplayQuery, Resumption13, TicketKey,
};
use tlskit::{Alert, dtls, dtls_dual, dtls13_client, dtls13_server, p256, tls12, tls13};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::{DatagramEngine, DatagramEvent, StreamEngine};
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;
use tlskit_io::udp::UdpDriver;

const T: Duration = Duration::from_secs(10);

fn serve<R: Send + 'static>(
    f: impl FnOnce(TcpStream) -> R + Send + 'static,
) -> (SocketAddr, JoinHandle<R>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    (addr, std::thread::spawn(move || f(l.accept().unwrap().0)))
}

/// The combined server of the front end, with both versions.
fn facade_server() -> tls::Server<EcdsaSigner> {
    let signer = EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap());
    let tls13 = tls::ServerTls13::new(
        tlskit::tls13_server::ServerConfig::default().with_certificate_chain(support::chain()),
        signer,
    );
    tls::Server::new(
        Some(tls13),
        Some(support::server12_config()),
        random::boxed(),
    )
    .unwrap()
}

/// Echoes until the client's `close_notify`.
fn echo(stream: TcpStream) -> Result<Vec<u8>, DriveError> {
    let mut d = TcpDriver::new(facade_server(), stream, MonotonicClock::new())?;
    d.handshake(T)?;
    let mut seen = Vec::new();
    while let Some(data) = d.recv(T)? {
        seen.extend_from_slice(&data);
        d.write_all(&data)?;
    }
    let _ = d.close();
    Ok(seen)
}

fn client_config(tls12_only: bool) -> tls::ConfigBuilder {
    let mut b = tls::Config::builder();
    if tls12_only {
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
    }
    b
}

fn connect<A: Authenticator>(
    host: &str,
    addr: SocketAddr,
    config: tls::ConfigBuilder,
    auth: A,
) -> Result<TcpDriver<tls::Client<A>>, DriveError> {
    TcpDriver::connect(host, addr.port(), config, auth, MonotonicClock::new(), T)
}

/// Records the server name it was told.
#[derive(Default)]
struct Names(Arc<Mutex<Vec<Option<String>>>>);

impl Authenticator for Names {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.0
            .lock()
            .unwrap()
            .push(a.server_name.map(str::to_owned));
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
}

#[test]
fn the_facade_server_serves_both_versions_over_the_driver() {
    for (tls12_only, version) in [
        (false, ProtocolVersion::Tls13),
        (true, ProtocolVersion::Tls12),
    ] {
        let (addr, h) = serve(echo);
        let mut c = connect("127.0.0.1", addr, client_config(tls12_only), AcceptAll).unwrap();
        assert_eq!(c.engine().version(), Some(version));
        c.send(b"both versions").unwrap();
        assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"both versions"[..]));
        c.close().unwrap();
        assert_eq!(c.recv(T).unwrap(), None);
        assert_eq!(h.join().unwrap().unwrap(), b"both versions");
    }
}

#[test]
fn connect_names_the_server_after_the_host_unless_told_otherwise() {
    for (preset, expected) in [(None, "127.0.0.1"), (Some(NAME), NAME)] {
        let (addr, h) = serve(echo);
        let names = Names::default();
        let seen = names.0.clone();
        let mut config = client_config(false);
        config.server_name = preset.map(str::to_owned);
        let mut c = connect("127.0.0.1", addr, config, names).unwrap();
        assert_eq!(seen.lock().unwrap()[..], [Some(expected.to_owned())]);
        c.close().unwrap();
        let _ = h.join().unwrap();
    }
}

#[test]
fn connect_refuses_a_bad_configuration_without_dialling_and_reports_a_closed_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut bad = client_config(false);
    bad.cipher_suites.clear();
    assert!(matches!(
        connect("127.0.0.1", addr, bad, AcceptAll),
        Err(DriveError::Tls(_))
    ));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock,
        "nothing was dialled"
    );
    drop(listener);
    assert!(matches!(
        connect("127.0.0.1", addr, client_config(false), AcceptAll),
        Err(DriveError::Io(_) | DriveError::Timeout)
    ));
}

#[test]
fn connect_times_out_on_a_silent_server() {
    let (addr, h) = serve(|s| {
        std::thread::sleep(Duration::from_millis(1500));
        drop(s);
    });
    let start = Instant::now();
    let r = TcpDriver::connect(
        "127.0.0.1",
        addr.port(),
        client_config(false),
        AcceptAll,
        MonotonicClock::new(),
        Duration::from_millis(250),
    );
    assert!(matches!(r, Err(DriveError::Timeout)));
    assert!(start.elapsed() < Duration::from_millis(1200));
    h.join().unwrap();
}

#[test]
fn read_and_write_move_application_data_and_a_clean_close_stays_an_end_of_file() {
    let (addr, h) = serve(echo);
    let mut c = connect("127.0.0.1", addr, client_config(false), AcceptAll).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    c.write_all(&big).unwrap();
    assert_eq!(c.write(&big).unwrap(), 64 * 1024, "one call is bounded");
    c.flush().unwrap();
    let mut got = vec![0; big.len() + 64 * 1024];
    // An odd buffer size: records are handed out in pieces, nothing lost between calls.
    for chunk in got.chunks_mut(1000) {
        c.read_exact(chunk).unwrap();
    }
    assert_eq!(&got[..big.len()], &big[..]);
    assert_eq!(&got[big.len()..], &big[..64 * 1024]);
    c.close().unwrap();
    let mut rest = [0; 16];
    assert_eq!(c.read(&mut rest).unwrap(), 0);
    assert_eq!(c.read(&mut rest).unwrap(), 0, "and again");
    h.join().unwrap().unwrap();
}

#[test]
fn what_read_left_over_is_what_recv_and_next_event_give_next() {
    let (addr, h) = serve(echo);
    let mut c = connect("127.0.0.1", addr, client_config(false), AcceptAll).unwrap();
    let mut two = [0; 2];
    c.send(b"abcdef").unwrap();
    c.read_exact(&mut two).unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"cdef"[..]));
    c.send(b"ghij").unwrap();
    c.read_exact(&mut two).unwrap();
    assert_eq!(
        c.next_event(T).unwrap(),
        Event::ApplicationData(b"ij".to_vec())
    );
    c.close().unwrap();
    let _ = h.join().unwrap();
}

#[test]
fn a_cut_stream_is_an_unexpected_eof_on_every_read() {
    let (addr, h) = serve(|s| {
        let mut d = TcpDriver::new(support::server13(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        d.send(b"partial").unwrap();
    });
    let mut c = connect("127.0.0.1", addr, client_config(false), AcceptAll).unwrap();
    let mut got = Vec::new();
    let e = c.read_to_end(&mut got).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnexpectedEof);
    assert_eq!(got, b"partial");
    let mut rest = [0; 16];
    for _ in 0..2 {
        assert_eq!(
            c.read(&mut rest).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
    h.join().unwrap();
}

#[test]
fn read_times_out_and_write_needs_the_handshake() {
    let (addr, h) = serve(|s| {
        std::thread::sleep(Duration::from_millis(600));
        drop(s);
    });
    let engine = tls::Client::new(
        client_config(false).build().unwrap(),
        random::boxed(),
        AcceptAll,
    )
    .unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    let mut c = TcpDriver::new(engine, stream, MonotonicClock::new()).unwrap();
    assert_eq!(c.write(b"x").unwrap_err().kind(), ErrorKind::NotConnected);
    c.set_io_timeout(Duration::from_millis(100));
    let start = Instant::now();
    let e = c.read(&mut [0; 16]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_millis(500));
    h.join().unwrap();
}

#[test]
fn a_drive_error_displays_with_display_and_has_its_source() {
    let tls = DriveError::Tls(tlskit::Error::Alert(Alert::BadCertificate));
    assert_eq!(
        tls.to_string(),
        format!("TLS error: {}", tlskit::Error::Alert(Alert::BadCertificate))
    );
    assert_eq!(
        tls.source().unwrap().to_string(),
        tlskit::Error::Alert(Alert::BadCertificate).to_string()
    );
    let io = DriveError::Io(std::io::Error::other("the cause"));
    assert_eq!(io.source().unwrap().to_string(), "the cause");
    assert!(DriveError::Timeout.source().is_none());
}

/// A stream engine that only records how much each `handle_input` call was given.
struct Sizes(Vec<usize>);

impl StreamEngine for Sizes {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> tlskit::Result<()> {
        self.0.push(data.len());
        Ok(())
    }
    fn take_output(&mut self) -> Vec<u8> {
        Vec::new()
    }
    fn poll_event(&mut self) -> Option<Event> {
        None
    }
    fn send_application_data(&mut self, _: &[u8]) -> tlskit::Result<()> {
        Ok(())
    }
    fn close(&mut self) -> tlskit::Result<()> {
        Ok(())
    }
    fn is_established(&self) -> bool {
        false
    }
}

#[test]
fn the_read_size_is_the_callers() {
    let (addr, h) = serve(|mut s| s.write_all(&[7; 1000]).unwrap());
    let stream = TcpStream::connect(addr).unwrap();
    let mut d = TcpDriver::new(Sizes(Vec::new()), stream, MonotonicClock::new()).unwrap();
    d.set_read_size(100);
    assert_eq!(d.next_event(T).unwrap(), Event::TruncatedClose);
    let sizes = &d.engine().0;
    assert_eq!(sizes.iter().sum::<usize>(), 1000);
    assert!(sizes.iter().all(|&n| n <= 100), "{sizes:?}");
    h.join().unwrap();
}

// ---- datagrams --------------------------------------------------------------------------------------------------

/// Two UDP sockets connected to each other.
fn pair() -> (UdpSocket, UdpSocket) {
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.connect(b.local_addr().unwrap()).unwrap();
    b.connect(a.local_addr().unwrap()).unwrap();
    (a, b)
}

fn client13_config() -> dtls13_client::Config {
    dtls13_client::Config::default()
        .with_server_name(Some(NAME.into()))
        .with_timer(support::fast_timer())
}

fn client12_config() -> dtls::Config {
    dtls::Config::default()
        .with_tls(
            tls12::Config::default()
                .with_server_name(Some(NAME.into()))
                .with_cipher_suites(vec![Suite12::ECDHE_ECDSA_AES_128_GCM_SHA256]),
        )
        .with_timer(support::fast_timer())
}

fn server13(peer: SocketAddr) -> dtls13_server::Server<EcdsaSigner> {
    let mut config =
        dtls13_server::Config::new(support::chain(), peer.to_string().into_bytes(), [0x5a; 32]);
    config.timer = support::fast_timer();
    let signer = EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap());
    dtls13_server::Server::new(config, random::boxed(), signer).unwrap()
}

fn dual_client<A: Authenticator>(now: u64, auth: A) -> dtls_dual::Client<A> {
    let config = dtls_dual::Config::new(client13_config(), client12_config());
    dtls_dual::Client::new(config, random::boxed(), random::boxed(), auth, now).unwrap()
}

/// Handshake, one echo, the server's `close_notify`, over `UdpDriver` at both ends.
fn exchange<C, S>(client: impl FnOnce(u64) -> C, server: impl FnOnce(SocketAddr) -> S) -> C
where
    C: DatagramEngine,
    S: DatagramEngine + Send + 'static,
{
    let (a, b) = pair();
    let engine = server(a.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let mut d = UdpDriver::new(engine, b, MonotonicClock::new())?;
        d.handshake(T)?;
        let data = d.recv(T)?.expect("data before close");
        d.send(&data)?;
        d.close()?;
        Ok::<_, DriveError>(data)
    });
    let clock = MonotonicClock::new();
    let mut c = UdpDriver::new(client(clock.now_ms()), a, clock).unwrap();
    c.handshake(T).unwrap();
    assert!(c.engine().is_established());
    c.send(b"datagram").unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"datagram"[..]));
    assert_eq!(c.recv(T).unwrap(), None);
    assert_eq!(h.join().unwrap().unwrap(), b"datagram");
    c.into_engine()
}

#[test]
fn dtls13_client_and_server_run_over_the_driver() {
    exchange(
        |now| {
            dtls13_client::Client::new(client13_config(), random::boxed(), AcceptAll, now).unwrap()
        },
        server13,
    );
}

#[test]
fn the_dual_stack_engines_run_over_the_driver_in_both_versions() {
    let c = exchange(
        |now| dual_client(now, AcceptAll),
        |peer| dtls_dual::Server::new(Some(server13(peer)), Some(support::dtls_server())).unwrap(),
    );
    assert_eq!(c.version(), Some(dtls_dual::Version::Dtls13));
    let c = exchange(
        |now| dual_client(now, AcceptAll),
        |_| dtls_dual::Server::<EcdsaSigner>::new(None, Some(support::dtls_server())).unwrap(),
    );
    assert_eq!(c.version(), Some(dtls_dual::Version::Dtls12));
}

#[test]
fn a_dtls13_server_is_told_that_it_was_rejected() {
    let (a, b) = pair();
    let engine = server13(a.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let mut d = UdpDriver::new(engine, b, MonotonicClock::new())?;
        d.handshake(T)?;
        d.recv(T)
    });
    let clock = MonotonicClock::new();
    let engine = dual_client(clock.now_ms(), RejectAll(Alert::BadCertificate));
    let mut c = UdpDriver::new(engine, a, clock).unwrap();
    assert!(matches!(
        c.handshake(T),
        Err(DriveError::Tls(tlskit::Error::Alert(Alert::BadCertificate)))
    ));
    assert!(matches!(
        h.join().unwrap(),
        Err(DriveError::AlertReceived(Alert::BadCertificate))
    ));
}

/// A datagram engine that reports each datagram it is given as application data.
#[derive(Default)]
struct Recorder(Option<Vec<u8>>);

impl DatagramEngine for Recorder {
    fn handle_datagram(&mut self, _: u64, datagram: &[u8]) -> tlskit::Result<()> {
        self.0 = Some(datagram.to_vec());
        Ok(())
    }
    fn handle_timeout(&mut self, _: u64) -> tlskit::Result<()> {
        Ok(())
    }
    fn next_deadline(&self) -> Option<u64> {
        None
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        None
    }
    fn poll_event(&mut self) -> Option<DatagramEvent> {
        self.0
            .take()
            .map(Event::ApplicationData)
            .map(DatagramEvent::Event)
    }
    fn send_application_data(&mut self, _: u64, _: &[u8]) -> tlskit::Result<()> {
        Ok(())
    }
    fn close(&mut self) -> tlskit::Result<()> {
        Ok(())
    }
    fn is_established(&self) -> bool {
        true
    }
    fn is_closed(&self) -> bool {
        false
    }
}

#[test]
fn a_datagram_longer_than_the_buffer_is_dropped_and_the_size_is_the_callers() {
    let (a, b) = pair();
    let mut d = UdpDriver::new(Recorder::default(), a, MonotonicClock::new()).unwrap();
    let longest = 13 + (1 << 14) + 2048;
    b.send(&vec![1; longest + 1]).unwrap();
    b.send(&vec![2; 30_000]).unwrap();
    b.send(&vec![3; longest]).unwrap();
    // Neither long datagram is handed on, whole or cut, and neither ends the driver.
    assert_eq!(d.recv(T).unwrap(), Some(vec![3; longest]));
    d.set_max_datagram(40_000);
    b.send(&vec![4; 30_000]).unwrap();
    assert_eq!(d.recv(T).unwrap(), Some(vec![4; 30_000]));
    d.set_max_datagram(8);
    b.send(&[5; 9]).unwrap();
    b.send(&[6; 8]).unwrap();
    assert_eq!(d.recv(T).unwrap(), Some(vec![6; 8]));
}

#[test]
fn a_tls13_engine_client_reads_through_the_read_impl() {
    let (addr, h) = serve(echo);
    let config = tls13::Config::default().with_server_name(Some(NAME.into()));
    let inputs = random::client_inputs(&config.key_share_groups, false).unwrap();
    let engine = tls13::Client::new(config, inputs, AcceptAll).unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    let mut c = TcpDriver::new(engine, stream, MonotonicClock::new()).unwrap();
    c.handshake(T).unwrap();
    c.write_all(b"engine").unwrap();
    let mut got = [0; 6];
    c.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"engine");
    c.close().unwrap();
    let _ = h.join().unwrap();
}

/// The replay defence of the test: it remembers nothing, which a real server must not do.
struct NoDefence;

impl AntiReplay for NoDefence {
    fn record(&mut self, _: &ReplayQuery<'_>) -> bool {
        true
    }
}

fn server13_with_early_data(peer: SocketAddr) -> dtls13_server::Server<EcdsaSigner> {
    let resumption = Resumption13::new(TicketKey::new([0x5c; 32]), random::boxed());
    server13(peer).with_psks(
        ServerPsk::default()
            .with_resumption(Some(resumption))
            .with_early_data(Some(EarlyDataPolicy::new(
                1000,
                ReplayDefence::ClientHelloRecording(Box::new(NoDefence)),
            )))
            .with_skip_cookie_for_psk(true),
    )
}

fn psk_client(clock: MonotonicClock, offer: PskOffer) -> dtls13_client::Client<AcceptAll> {
    dtls13_client::Client::new_with_psks(
        client13_config(),
        random::boxed(),
        AcceptAll,
        clock.now_ms(),
        offer,
    )
    .unwrap()
}

/// A full handshake that leaves the client a ticket, then a resumption whose 0-RTT record the server's driver must not
/// lose, nor hand out as ordinary data.
fn early_data_reaches_the_caller<S: DatagramEngine + Send + 'static>(
    server: impl Fn(SocketAddr) -> S,
) {
    let clock = MonotonicClock::new();
    let (a, b) = pair();
    let engine = server(a.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let mut d = UdpDriver::new(engine, b, clock)?;
        d.handshake(T)?;
        let data = d.recv(T)?.expect("data");
        d.send(&data)
    });
    let offer = PskOffer::default().with_request_tickets(true);
    let mut first = UdpDriver::new(psk_client(clock, offer), a, clock).unwrap();
    first.handshake(T).unwrap();
    first.send(b"first").unwrap();
    first.recv(T).unwrap();
    h.join().unwrap().unwrap();
    let ticket = first.engine_mut().take_tickets().remove(0);

    let (a, b) = pair();
    let engine = server(a.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let mut d = UdpDriver::new(engine, b, clock)?;
        // The handshake does not go past the early data by itself.
        assert!(matches!(d.handshake(T), Err(DriveError::EarlyData)));
        // Nor does any other receiving call, however often, until it is taken.
        assert!(matches!(d.recv(T), Err(DriveError::EarlyData)));
        assert!(matches!(d.next_event(T), Err(DriveError::EarlyData)));
        assert_eq!(d.take_early_data(), [b"zero rtt".to_vec()]);
        d.handshake(T)?;
        let data = d.recv(T)?.expect("data");
        d.send(&data)?;
        assert_eq!(d.take_early_data(), Vec::<Vec<u8>>::new());
        Ok::<_, DriveError>(data)
    });
    let offer = PskOffer::default()
        .with_ticket(Some(ticket))
        .with_early_data(true);
    let mut engine = psk_client(clock, offer);
    engine.send_early_data(b"zero rtt").unwrap();
    let mut c = UdpDriver::new(engine, a, clock).unwrap();
    c.handshake(T).unwrap();
    c.send(b"one rtt").unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"one rtt"[..]));
    assert_eq!(h.join().unwrap().unwrap(), b"one rtt");
}

#[test]
fn early_data_is_never_lost_and_never_passes_as_application_data() {
    early_data_reaches_the_caller(server13_with_early_data);
    early_data_reaches_the_caller(|peer| {
        dtls_dual::Server::new(Some(server13_with_early_data(peer)), None).unwrap()
    });
}

#[test]
fn ci_builds_the_examples() {
    let workflow = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../.github/workflows/ci.yml"
    ))
    .unwrap();
    assert!(
        workflow
            .lines()
            .any(|l| l.trim() == "run: cargo build --workspace --examples"),
        "ci.yml builds the examples"
    );
}

/// A datagram peer driven by hand: once its handshake is complete it sends what is left of it and one record of
/// application data in a single datagram.
fn finish_in_one_datagram(mut engine: impl DatagramEngine, socket: &UdpSocket) {
    socket.set_read_timeout(Some(T)).unwrap();
    let clock = MonotonicClock::new();
    let mut buf = vec![0; 65_536];
    loop {
        let mut done = false;
        while let Some(e) = engine.poll_event() {
            done |= e == DatagramEvent::Event(Event::HandshakeComplete);
        }
        if done {
            engine
                .send_application_data(clock.now_ms(), b"early")
                .unwrap();
            let flight: Vec<u8> = std::iter::from_fn(|| engine.poll_transmit())
                .flatten()
                .collect();
            socket.send(&flight).unwrap();
            return;
        }
        while let Some(d) = engine.poll_transmit() {
            socket.send(&d).unwrap();
        }
        let n = socket.recv(&mut buf).unwrap();
        engine.handle_datagram(clock.now_ms(), &buf[..n]).unwrap();
    }
}

fn datagrams_left(mut engine: impl DatagramEngine) -> Vec<DatagramEvent> {
    std::iter::from_fn(|| engine.poll_event()).collect()
}

fn early_datagram() -> DatagramEvent {
    DatagramEvent::Event(Event::ApplicationData(b"early".to_vec()))
}

#[test]
fn into_engine_keeps_data_that_came_with_the_clients_dtls13_finished() {
    let (a, b) = pair();
    let engine = server13(a.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let mut d = UdpDriver::new(engine, b, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        datagrams_left(d.into_engine())
    });
    let client =
        dtls13_client::Client::new(client13_config(), random::boxed(), AcceptAll, 0).unwrap();
    finish_in_one_datagram(client, &a);
    assert_eq!(h.join().unwrap(), [early_datagram()]);
}

#[test]
fn into_engine_keeps_data_that_came_with_the_servers_dtls12_finished() {
    let (a, b) = pair();
    let h = std::thread::spawn(move || {
        finish_in_one_datagram(support::dtls_server(), &b);
        b
    });
    let clock = MonotonicClock::new();
    let engine = dtls::Client::new(
        client12_config(),
        random::boxed(),
        AcceptAll,
        clock.now_ms(),
    )
    .unwrap();
    let mut c = UdpDriver::new(engine, a, clock).unwrap();
    c.handshake(T).unwrap();
    assert_eq!(datagrams_left(c.into_engine()), [early_datagram()]);
    drop(h.join().unwrap());
}
