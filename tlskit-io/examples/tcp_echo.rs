//! TLS over TCP in one process: a server thread echoes, the client connects with `TcpDriver::connect` and talks through
//! `Read` and `Write`. The server roles are not hardened; this example is not for internet exposure.
//!
//!     cargo run -p tlskit-io --example tcp_echo

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use tlskit::tls;
use tlskit::tls13_server::ServerConfig;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(10);
    let (signer, trust) = common::server_key();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();

    let server = std::thread::spawn(move || -> Result<(), tlskit_io::DriveError> {
        let config = ServerConfig {
            certificate_chain: vec![common::CERTIFICATE.to_vec()],
            ..ServerConfig::default()
        };
        let tls13 = tls::ServerTls13::new(config, signer);
        let engine = tls::Server::new(Some(tls13), None, random::boxed())?;
        let mut driver = TcpDriver::new(engine, listener.accept()?.0, MonotonicClock::new())?;
        driver.handshake(timeout)?;
        while let Some(data) = driver.recv(timeout)? {
            driver.send(&data)?;
        }
        driver.close()
    });

    let mut client = TcpDriver::connect(
        "127.0.0.1",
        port,
        tls::Config::builder(),
        trust,
        MonotonicClock::new(),
        timeout,
    )?;
    client.write_all(b"hello over TLS")?;
    let mut reply = [0; 14];
    client.read_exact(&mut reply)?;
    println!("{}", String::from_utf8_lossy(&reply));
    client.close()?;
    // `Ok(0)`: the server's close_notify. A cut stream would be an error here.
    assert_eq!(client.read(&mut reply)?, 0);
    server.join().expect("the server thread")?;
    Ok(())
}
