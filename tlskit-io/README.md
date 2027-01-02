# tlskit-io

Operating-system entropy, a monotonic millisecond clock and blocking TCP and UDP drivers for the sans-I/O engines of
[`tlskit`](https://github.com/b1tninja-labs/tlskit). The core crate moves no octets, reads no clock and draws no
randomness; this crate supplies those three things with `std` and nothing else.

Modules: `os` (the OS CSPRNG, the only `unsafe` in the workspace), `random` (a `tlskit::tls::Random` over it),
`clock`, `store` (a session store behind a `Mutex`), `engine` (what a driver needs from an engine), `tcp` (`TcpDriver`)
and `udp` (`UdpDriver`).

## A TCP connection

The trust decision is yours: `Authenticator` is where a certificate is judged (see `tlskit-pki` for pins), so the
example takes it from its caller. It is compiled but not run, since it needs a server. `TcpDriver::connect` tells the
`Authenticator` the host as the server name.

```rust,no_run
use std::io::{Read, Write};
use std::time::Duration;

use tlskit::auth::Authenticator;
use tlskit::tls::Config;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::tcp::TcpDriver;

fn fetch(trust: impl Authenticator) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut connection = TcpDriver::connect(
        "example.org",
        443,
        Config::builder(),
        trust,
        MonotonicClock::new(),
        Duration::from_secs(10),
    )?;
    connection.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")?;
    let mut reply = Vec::new();
    // A stream cut without `close_notify` is an error here, never a short reply.
    connection.read_to_end(&mut reply)?;
    connection.close()?;
    Ok(reply)
}
```

## Drivers and examples

* `TcpDriver` runs `tls::Client`, `tls::Server`, the TLS 1.3 and TLS 1.2 client and server engines.
* `UdpDriver` runs the DTLS 1.2, DTLS 1.3 and dual-stack (`dtls_dual`) clients and servers. 0-RTT data is never handed
  out as application data: while some is waiting the receiving calls fail with `DriveError::EarlyData`, and
  `take_early_data` returns it (it can be replayed). Events that carry no data and have no `tls::Event` (session tickets,
  key updates, connection IDs, post-handshake authentication) are passed over. A client that sent early data asks
  `early_data_state()` whether the server took it.
* `cargo run -p tlskit-io --example tcp_echo` (also `nonblocking`, `dtls_echo`), from a checkout of the repository.

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate, except in the one module `os`, which carries a SAFETY argument for each block; no third-party dependency of any kind.
* Published on crates.io as `tlskit-io`, with the same version number as `tlskit` (`ROADMAP.md` D1 and `CHANGELOG.md` in the repository).
* No third-party peer runs in a default `cargo test`; CI runs one gated test of `tlskit connect` and `tlskit listen` against `openssl`. A wider hand run, once, against OpenSSL, Python `ssl`, Schannel and curl is in `docs/notes/interop.md` in the repository: agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
