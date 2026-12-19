# Changelog

The four crates of this repository (`tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli`) share one version number.

## 0.1.1 (not yet released)

A patch release of 0.1.0: security fixes only, no API change. Each fix is a backport of the commit on `main` (tests and
all) that fixed it for 0.2.0; where `main` has code 0.1.0 lacks, only the part that applies is here.

### Security

* A TLS 1.2 (and opt-in TLS 1.0/1.1) client queued a `no_renegotiation` alert for every `HelloRequest` of a handshake,
  so a server that had not authenticated could make it queue output without end. Only the first one of a handshake is
  answered now.
* `tlskit_io::tcp::TcpDriver` wrote with a fixed 30 s timeout whatever `timeout` the caller gave `handshake`, `recv` or
  `next_event`. Writes now end by the same deadline; after a write times out, nothing more is written.

* A full single-use ticket ledger forgot its oldest entry, so a recorded 0-RTT ClientHello could be accepted a second time. A
  full ledger now refuses.
* The 0-RTT replay store dropped an entry one tick before the last instant a replay could still look fresh.
* The TLS 1.3 client accepted an ALPN answer naming a protocol it had not offered. It now aborts.
* `tlskit connect` printed the peer's ALPN protocol without escaping control characters.
* The DTLS 1.2 server took an unprotected fatal alert after the handshake, during the hold after its last flight, and
  ended the association: anyone who could send from the client's address could close it. Both DTLS 1.2 engines now drop
  unprotected alerts once the peer's Finished has verified.
* The TLS 1.2 and TLS 1.3 server engines: renegotiation attempts and `KeyUpdate` requests no longer make the server write
  a reply to each (several requests get one answer), nothing is written after `close_notify`, input behind a `Finished`
  or `ClientHello` in the same record is refused, parsing a `ClientHello` with thousands of extensions or key shares
  is linear, and a server name with octets other than printable ASCII is refused (`docs/notes/server-hardening.md`).

### Not fixed in this release

* The TLS 1.2, DTLS 1.2 and TLS 1.0/1.1 clients still accept an ALPN answer they did not offer: the check needs the
  offered protocols passed to those engines, a new public field of `tls12::Offered`, which a patch release cannot add.
  Fixed on `main` for 0.2.0.
* The hardening of the combined TLS 1.3/1.2 server (`tls::Server`) and the DTLS 1.3 engines: 0.1.0 has neither.
