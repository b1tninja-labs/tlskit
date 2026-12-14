# Changelog

The four crates of this repository (`tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli`) share one version number.

## 0.1.1 (not yet released)

A patch release of 0.1.0 with two fixes and no API change.

### Security

* A TLS 1.2 (and opt-in TLS 1.0/1.1) client queued a `no_renegotiation` alert for every `HelloRequest` of a handshake,
  so a server that had not authenticated could make it queue output without end. Only the first one of a handshake is
  answered now.
* `tlskit_io::tcp::TcpDriver` wrote with a fixed 30 s timeout whatever `timeout` the caller gave `handshake`, `recv` or
  `next_event`. Writes now end by the same deadline; after a write times out, nothing more is written.

### Not fixed in this release

Other defects of 0.1.0 are fixed only on `main`, for 0.2.0: see the `Security` section of its changelog.
