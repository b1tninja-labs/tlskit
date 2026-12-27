//! DTLS 1.3 over UDP in one process: `UdpDriver` at both ends, retransmission timers included. The server roles are
//! test peers, not for internet exposure.
//!
//!     cargo run -p tlskit-io --example dtls_echo

mod common;

use std::net::UdpSocket;
use std::time::Duration;

use tlskit::{dtls13_client, dtls13_server};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::udp::UdpDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(10);
    let (signer, trust) = common::server_key();
    let client_socket = UdpSocket::bind("127.0.0.1:0")?;
    let server_socket = UdpSocket::bind("127.0.0.1:0")?;
    client_socket.connect(server_socket.local_addr()?)?;
    server_socket.connect(client_socket.local_addr()?)?;

    // The cookie is bound to the client's address and made with a secret of the server's.
    let mut secret = [0; 32];
    tlskit_io::os::fill_random(&mut secret)?;
    let config = dtls13_server::Config::new(
        vec![common::CERTIFICATE.to_vec()],
        client_socket.local_addr()?.to_string().into_bytes(),
        secret,
    );
    let engine = dtls13_server::Server::new(config, random::boxed(), signer)?;

    let server = std::thread::spawn(move || -> Result<(), tlskit_io::DriveError> {
        let mut driver = UdpDriver::new(engine, server_socket, MonotonicClock::new())?;
        driver.handshake(timeout)?;
        while let Some(data) = driver.recv(timeout)? {
            driver.send(&data)?;
        }
        Ok(())
    });

    let clock = MonotonicClock::new();
    let engine = dtls13_client::Client::new(
        dtls13_client::Config::default(),
        random::boxed(),
        trust,
        clock.now_ms(),
    )?;
    let mut client = UdpDriver::new(engine, client_socket, clock)?;
    client.handshake(timeout)?;
    client.send(b"hello over DTLS")?;
    let reply = client.recv(timeout)?.ok_or("closed early")?;
    println!("{}", String::from_utf8_lossy(&reply));
    client.close()?;
    server.join().expect("the server thread")?;
    Ok(())
}
