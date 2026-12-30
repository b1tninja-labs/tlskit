# The key log hook (`src/keylog.rs`, D40)

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 9850 sections 1, 1.1, 2, 2.1, 2.2 (`rfc_info`, `rfc_read`) | read | the line is label, `ClientHello.random` and secret separated by single spaces, hexadecimal in either case; the TLS 1.3 labels and `CLIENT_RANDOM`; the format also serves DTLS; secrets are recorded as they are generated; MUST NOT be used in a production system |
| RFC 9850 sections 2.3, 3, 4 | not read | ECH labels (ECH is not built), security considerations, the label registry |
| Wireshark's documentation | not read | that a given Wireshark release reads these lines, DTLS 1.3 among them, is not verified |

Decisions.

* One trait, `KeyLogSink`, held as `Option<KeyLog>` in each configuration; `None` by default. No environment variable,
  no file in the core. This is the one exception to invariant 5 (`AGENTS.md`).
* No cargo feature. RFC 9850 section 1.1 says conditional compilation is the best way to keep a deployed binary from
  enabling key logging; D40 asks for a run-time opt-in. A feature around the hook is an owner decision.
* A value is given when it is derived, before the peer is authenticated: a failed handshake logs what it had.
* A client logs the early secrets when it offers early data, a server when it accepts it.
* Not logged: `KeyUpdate` generations after the first (RFC 9850 names only `_0`), the TLS 1.0 and 1.1 engines, the
  `tlskit listen` command (it has no `--keylog`).
* A dual-stack DTLS client or server has one configuration per version: set `key_log` in both.
