//! The loop without a blocking driver: one thread, a non-blocking socket and the sans-I/O client. The three rules are
//! the ones an asynchronous runtime needs too (`docs/usage.md`, "Driving from non-blocking or async code"): write what
//! `take_output` gives before waiting, call `transport_closed` when the stream ends, and never take `WouldBlock` for
//! the end. A real program waits for readiness where this one sleeps.
//!
//!     cargo run -p tlskit-io --example nonblocking

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use tlskit::tls;
use tlskit::tls13_server::ServerConfig;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(10);
    let (signer, trust) = common::server_key();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;

    let server = std::thread::spawn(move || -> Result<(), tlskit_io::DriveError> {
        let config = ServerConfig {
            certificate_chain: vec![common::CERTIFICATE.to_vec()],
            ..ServerConfig::default()
        };
        let engine = tls::Server::new(
            Some(tls::ServerTls13::new(config, signer)),
            None,
            random::boxed(),
        )?;
        let mut driver = TcpDriver::new(engine, listener.accept()?.0, MonotonicClock::new())?;
        driver.handshake(timeout)?;
        while let Some(data) = driver.recv(timeout)? {
            driver.send(&data)?;
        }
        driver.close()
    });

    let config = tls::Config::builder()
        .build()
        .map_err(tlskit::Error::from)?;
    let mut client = tls::Client::new(config, random::boxed(), trust)?;
    let mut stream = TcpStream::connect(address)?;
    stream.set_nonblocking(true)?;

    let deadline = Instant::now() + timeout;
    let (mut out, mut buf) = (Vec::new(), [0; 4096]);
    let mut closed = false;
    while !closed {
        if Instant::now() >= deadline {
            return Err("timed out".into());
        }
        out.extend(client.take_output());
        match stream.write(&out) {
            Ok(n) => drop(out.drain(..n)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                client.transport_closed();
                closed = true;
            }
            Ok(n) => client.handle_input(&buf[..n])?,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e.into()),
        }
        while let Some(event) = client.poll_event() {
            match event {
                tls::Event::HandshakeComplete => client.send_application_data(b"ping")?,
                tls::Event::ApplicationData(data) => {
                    println!("{}", String::from_utf8_lossy(&data));
                    client.close()?;
                }
                tls::Event::PeerClosed => closed = true,
                tls::Event::TruncatedClose => return Err("the stream was cut".into()),
                _ => {}
            }
        }
    }
    server.join().expect("the server thread")?;
    Ok(())
}
