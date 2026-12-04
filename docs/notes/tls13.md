# tls13: the TLS 1.3 client handshake engine

Written 2026-12-04 by the `tls13` agent (wave 2). Code: `src/tls13.rs` (the engine), `src/tls13_msg.rs` (message
codecs and the handshake message reassembler), `src/tls13_keys.rs` (key schedule helpers, transcript hash, Finished,
CertificateVerify content). Tests: `tests/tls13.rs`, `tests/traces.rs`, the scripted server `tests/common/tls13_peer.rs`
and the RFC 8448 data `tests/common/rfc8448_trace.rs`.

## What was read (through `primarysource`, 2026-12-04)

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 9846 (`rfc_info`: PROPOSED STANDARD, current, obsoletes RFC 8446, 5246, 5077, 6961, 7627, 8422) | read | 1 verified erratum (eid 9040, section E.2, backward compatibility for a server: not used by a client); 3 more reported, none in the sections used |
| RFC 9846 §4 and §4.1, cite: `RFC 9846 §4.1 "The Transcript Hash"` (range 1014-1108) | read | message types; transcript hash; `message_hash` replacement after a HelloRetryRequest |
| RFC 9846 §4.2.1 to §4.2.4 (lines 1116-1503) | read | ClientHello fields and the HelloRetryRequest rules (same ClientHello except key share, cookie, early_data, PSK, padding); ServerHello checks; the special random; the downgrade sentinels; second HelloRetryRequest is `unexpected_message`; a retry that changes nothing is `illegal_parameter`; the suite and `selected_version` must be kept; cite: `RFC 9846 §4.2.4 "Hello Retry Request"` |
| RFC 9846 §4.3 to §4.3.3, §4.3.7 to §4.3.9 (lines 1504-1967, 2067-2335) | read | extension table (which message may carry what), order and duplicates, `supported_versions`, cookie, signature scheme list and which schemes are certificate-only, `supported_groups`, `key_share` (HelloRetryRequest and ServerHello forms; uncompressed points; X25519 raw), `psk_key_exchange_modes` |
| RFC 9846 §4.3.4 to §4.3.6, §4.3.10, §4.3.11 | not read | certificate_authorities, oid_filters, post_handshake_auth, early_data and pre_shared_key are not offered or interpreted; the engine refuses them as unoffered extensions. Unverified: the exact wire format of those extensions (not needed) |
| RFC 9846 §4.4 to §4.5.3 (lines 2643-3169) | read | EncryptedExtensions, CertificateRequest, Certificate (empty list from a server is `decode_error`, client sends an empty list when asked), CertificateVerify content (64 spaces, context strings, zero octet, transcript hash), Finished (key, MAC, `decrypt_error`) |
| RFC 9846 §4.7 to §4.7.3 (lines 3186-3411) | read | NewSessionTicket syntax (checked, then ignored); post-handshake authentication needs `post_handshake_auth` (never sent), so a post-handshake CertificateRequest is `unexpected_message`; KeyUpdate (request flag, answer, old keys for the update message, 2^48-1 sending limit) |
| RFC 9846 §5 and §5.1 (lines 3412-3539) | read | only as the interface: ChangeCipherSpec handling, handshake messages may not span key changes, plaintext framing |
| RFC 9846 §6, §6.1, §6.2 (lines 3756-4022) | read | alert list; all error alerts fatal and unknown alerts too; `close_notify` and `user_canceled` are closure alerts |
| RFC 9846 §7.1 to §7.5 (lines 4034-4333), cite: `RFC 9846 §7.1 "Key Schedule"` | read | the key schedule, `traffic upd`, key and iv labels, ECDH rules (X25519 all-zero output aborts, P-256 and P-384 keep leading zeros) |
| RFC 9846 §9.1, §9.2 (lines 4535-4613) | read | mandatory suite, groups and extensions |
| RFC 9846 Appendix A.1 (lines 5457-5503), B.4 (5988-6045), E.4 (6372-6404) | read | client state machine; suite code points; compatibility mode (non-empty session id, dummy ChangeCipherSpec before the second flight) |
| RFC 9846 §5.2 to §5.5, §8, Appendix B.3, C, D, E.1 to E.3, E.5 | not read | record protection belongs to `record`; 0-RTT is refused; downgrade behaviour of a client that offers 1.2 is not in this engine |
| RFC 6066 §3, cite: `RFC 6066 §3 "Server Name Indication"` (lines 292-412) | read | `server_name` encoding (list, `host_name(0)`, 16-bit length); the server answers with empty data; no literal IP addresses (the engine does not check that: the caller's name) |
| RFC 8448 §2 to §3, §5, §7 | read by script and spot checks | see the next section; cite: `RFC 8448 §3 "Simple 1-RTT Handshake"`. §4 (resumption with 0-RTT) and §6 (client authentication) are not used |
| RFC 8448 errata (`rfc_errata RFC8448 status=all`, 2 held for document update) | read | eid 5645: the private X25519 keys shown in the traces are "trimmed" before use (RFC 7748 section 5 clamping): the crate's X25519 clamps, and the public keys in the trace match; eid 5720: the ClientHello of every trace offers DSA signature schemes (`0x0202` and friends, 15 values in `signature_algorithms`), which RFC 9846 section 4.3.3 forbids; the byte-for-byte test must offer them to reproduce the published ClientHello, so `Config::signature_algorithms` is the caller's list and the traces use the published one |

## RFC 8448 vector extraction

The text of RFC 8448 (the RFC Editor text that `primarysource` serves, mirror file read once by a Python script kept
outside the repository, scratch directory only) was parsed into `tests/common/rfc8448_trace.rs`: one `Block` per
`{client}` or `{server}` step with every named octet string; every `(N octets)` length in the RFC was asserted equal to
the number of octets extracted. The script is not part of the build or the tests. The ClientHello, ServerHello,
the keys and the secrets were also compared in the tests with values computed independently (`sha256`, the
scripted server), so an extraction error would show.

Three traces: section 3 (simple 1-RTT, key `x25519`), section 5 (HelloRetryRequest: first ClientHello with an x25519
share, a HelloRetryRequest that asks for secp256r1 and carries a cookie, a second ClientHello of 512 octets with a
`padding` extension, then a P-256 handshake), section 7 (compatibility mode: 32-octet legacy session id and a dummy
ChangeCipherSpec in both directions). Observations that shaped the API:

* The published ClientHello carries `renegotiation_info` (65281), `session_ticket` (35, absent in the HelloRetryRequest
  trace), `record_size_limit` (28), `psk_key_exchange_modes` and a `supported_groups` list with secp521r1 and the five
  finite-field groups. Extension order is the trace's: so the extension list is the caller's
  (`ClientExtension`, with `Raw`), and groups the crate cannot generate shares for may be listed.
* In the second ClientHello the cookie sits after `signature_algorithms` and the padding is last: `Cookie` and
  `PaddingAfterRetry` are placed by the caller in the same list.
* After a HelloRetryRequest the random and the legacy session id are unchanged; the key share is replaced.
* The traces' client random and ephemeral secrets are inputs (`ClientInputs`).
* The "hash" fields of the key derivation blocks are the SHA-256 of the concatenated messages as sent; the test
  recomputes them with `common::sha256`.
* Not covered: the record layer. The client's encrypted record (Finished) is rebuilt in the test with the crate's
  `Aes128Gcm` and a test-side frame and compared with the trace's ciphertext; the ClientHello record header is built the
  same way. The dummy ChangeCipherSpec record is asserted from the trace.

## Design decisions

* The engine is `tls13::Handshake<A: Authenticator>`, a message-level state machine: `handle_message(&[u8])` for one
  complete handshake message, `poll()` for `Action`s (messages to send with their level, key installs with the derived
  key and IV, the dummy ChangeCipherSpec, alerts, completion). The record adapter that gives `handle_input` /
  `take_output` / events is the open row `tls13::client_over_records` (it needs `record`). Reason: everything that can
  be tested without a record layer is tested, and the adapter stays thin (`MessageBuffer` reassembles messages).
* The Authenticator is a type parameter owned by the engine (`authenticator()` reads it back), not passed on every call;
  it is consulted once, at the CertificateVerify, with the chain as opaque octets, the scheme, the signed content and the
  signature. Nothing is parsed or verified by the crate. The `signed_content` is built here (64 spaces, context
  string, zero octet, transcript hash through the Certificate).
* All randomness arrives in `ClientInputs`. P-256 and P-384 scalars out of range are an error from `new` (the caller
  draws again), not reduced.
* Every error carries the alert to send: parse errors are `decode_error`, rule breaks the alert the section names, a
  caller's `Reject(a)` is `a`. After an error the engine queues exactly that alert, forgets all secrets and refuses
  further input.
* Alerts received: `close_notify` after the handshake ends the peer's side; before completion it is fatal;
  `user_canceled` is ignored (section 6.1: keep reading until `close_notify`); everything else, unknown codes included,
  is fatal and sends nothing back.
* A server answer without `supported_versions` (a TLS 1.2 or older server) is refused: `illegal_parameter` when the
  random ends in a downgrade sentinel, `protocol_version` otherwise. A client that also offers TLS 1.2 needs a combined
  hello and a hand-over of the ServerHello to the `tls12` engine: not built (owner decision, below).
* The first ClientHello offers the shares of `Config::key_share_groups`; the HelloRetryRequest group's share is made
  from the secret the caller supplied for that group up front (the crate cannot draw one later). A HelloRetryRequest for
  a group without a secret is `handshake_failure`.
* Compatibility mode: with a non-empty legacy session id the dummy ChangeCipherSpec is requested just before the second
  ClientHello after a HelloRetryRequest, otherwise just before the client's encrypted flight, never twice
  (Appendix E.4 allows either place). The handshake write keys are installed right after the ServerHello so that an alert
  after that point is protected (Appendix A.1 note); the ChangeCipherSpec action is explicitly unprotected.
* Extension acceptance (sections 4.3, 6.2): a server extension valid for its message but never offered is
  `unsupported_extension`; one the table lists for other messages is `illegal_parameter`; an unknown one is acceptable
  only when the caller offered it as `Raw`, and then it is handed back (`server_extensions`) uninterpreted. This reading
  of the two rules together is mine: the RFC states both without saying which wins for, say, `cookie` in
  EncryptedExtensions (I chose `illegal_parameter`).
* A CertificateVerify scheme must be one the client offered and one that is valid in a signed handshake message
  (not PKCS#1 v1.5 and not SHA-1): `illegal_parameter`. The RFC states the first rule for the server; enforcing it on the
  client is conventional.
* Handshake messages larger than 256 KiB are refused by `MessageBuffer` (`TooLong`; the RFC allows 2^24 - 1). A bound
  of this crate's own, stated in the code.
* The exporter and resumption secrets are derived and kept (`Secrets`); no API for them here (rows in M6).
* `NewSessionTicket` is syntax-checked (`decode_error` on a malformed one) and then ignored.

## Mutation checks

Each test below was checked by breaking the code once (a one-line change), running `cargo test --test tls13 --test
traces`, and reverting with `git checkout`. Result in the last column.

| Mutation | Result |
|---|---|
| Finished comparison always true | killed by `a_bad_server_finished_is_decrypt_error_and_installs_nothing` |
| CertificateVerify content uses the client context string | killed by `finished_and_completion_messages`, key update, early data, post-handshake tests, the traces |
| HelloRetryRequest transcript keeps ClientHello1 instead of `message_hash` | killed by `hello_retry_request`, `traces::rfc8448_hello_retry_request_byte_for_byte` |
| session id echo unchecked | killed by `server_hello_checks`, `hello_retry_request_checks` |
| downgrade sentinels unchecked | killed by `server_hello_checks` |
| Authenticator never consulted | killed by `encrypted_extensions_and_certificate_flow`, `authenticator_rejection_ends_the_handshake`, `suites_and_groups` |
| PKCS#1 v1.5 scheme accepted in a CertificateVerify | killed by `certificate_verify_checks` |
| KeyUpdate label wrong | killed by `key_update_is_answered_and_the_secrets_ratchet` |
| second HelloRetryRequest accepted | killed by `only_one_retry_and_the_second_hello_must_be_consistent` |
| client Finished keyed with the server secret | killed by `finished_and_completion_messages`, `client_certificate_unsupported`, the traces |
| duplicate extensions accepted | killed by `server_hello_checks`, `encrypted_extensions_checks` |
| `close_notify` tolerated during the handshake | killed by `alerts_close_and_post_handshake` |
| ServerHello share group not compared with the shares sent (first run SURVIVED: the invalid-point cases hid it; a valid secp256r1 share for an unsent group was added) | killed by `server_hello_checks` |
| no dummy ChangeCipherSpec in compatibility mode | killed by `traces::rfc8448_compatibility_mode_byte_for_byte` |
| empty server certificate list accepted | killed by `certificate_message_checks` |
| application secrets derived before the server Finished is hashed | killed by `finished_and_completion_messages` and others |
| ServerHello `legacy_version` unchecked | killed by `server_hello_checks`, `hello_retry_request_checks` |
| cookie not echoed | killed by `hello_retry_request` |
| unoffered extension accepted in EncryptedExtensions and elsewhere | killed by `encrypted_extensions_checks`, `certificate_message_checks` |
| CertificateRequest not answered with an empty Certificate | killed by `client_certificate_unsupported` |
| KeyUpdate request flag ignored | killed by `key_update_is_answered_and_the_secrets_ratchet` |
| all-zero X25519 shared secret accepted | killed by `server_hello_checks` |

## The `Client` over `record` (added after `record` merged)

`src/tls13_client.rs`: `Client<A>` = `Handshake` + `record::{Tls13Sender, Tls13Receiver, HandshakeBuffer}`. API: `new`,
`handle_input` (any split), `take_output`, `poll_event` (`Event::{HandshakeComplete, ApplicationData, PeerClosed,
AlertReceived}`), `send_application_data`, `close`, `is_connected`, `is_dead`, `handshake()`. Read from `docs/notes/record.md`
("API for the handshake engines"); that note's text, not the record source, was the basis (the source was read only for
signatures).

* The adapter executes the engine's `Action`s in order: `SendHandshake` is written with the sender in its current state
  (plaintext until keys are installed), `SetWriteKeys` is `install` the first time at a level and `key_update()` for an
  application-level update (the engine emits the KeyUpdate message first, as the record note requires), `SetReadKeys` first
  calls `require_aligned()` (a message spanning a key change is `unexpected_message`), then `install` or `key_update()`;
  `SendChangeCipherSpec` is `write_compat_change_cipher_spec`.
* First record version `0x0301` (RFC 9846 section 5.1 SHOULD), the second ClientHello `0x0303`; `set_compat_ccs_allowed(true)`
  after the first ClientHello and `false` when the application read keys are installed (the server Finished was processed).
* Record-level errors (`BadRecordMac`, `RecordOverflow`, `UnexpectedMessage`, interleaving, a malformed alert record, an alert
  that is not exactly two octets, application data before completion) go through `Handshake::abort`, which is the one
  place the secrets are dropped and the alert queued; the alert record is written under the current sending keys. A received
  fatal alert yields `Event::AlertReceived`, no output. After `close_notify` from the peer all further input is ignored
  (section 6.1).
* Not done: padding of outgoing records (`write_padded` is the record layer's), `record_size_limit` (the server's extension is
  surfaced by `Handshake::server_extensions`, not applied), early-data skipping (client never sends it), client-initiated
  KeyUpdate by the application (the engine's `key_update` is called by `send_application_data` only when the record layer
  asks).
* The trace test `rfc8448_records_through_the_client_byte_for_byte` feeds the RFC's server records (whole, 7 octets at a
  time, one octet at a time) and requires the client's output to equal the RFC's records: ClientHello (both, 0x0301 and
  0x0303), compatibility ChangeCipherSpec, the encrypted Finished record, the 50-octet application data record, the closing
  alert; and that the server's records produce the events.
* `Depends on:` of the ClientHello row no longer names `record::tls13_record_protection`: encoding a plaintext ClientHello
  does not need protection. (The ServerHello row depended only on the ClientHello row.)

Adapter mutations (`src/tls13_client.rs`, same method), all killed:

| Mutation | Killed by |
|---|---|
| key-change alignment unchecked | `client_record_level_errors_are_fatal_alerts`, `client_key_update_over_records` |
| KeyUpdate does not ratchet the sender | `client_key_update_over_records` |
| second ClientHello keeps record version 0x0301 | `client_over_records` |
| compatibility CCS never allowed on receive | `client_over_records` |
| application data accepted before completion | `client_record_level_errors_are_fatal_alerts` |
| data after the peer's `close_notify` processed | `client_over_records` |
| alerts always written at warning level | `client_record_level_errors_are_fatal_alerts` |
| compatibility CCS never written | `traces::rfc8448_records_through_the_client_byte_for_byte` |
| received alert ignored | `client_record_level_errors_are_fatal_alerts`, `client_over_records` |

## Not done, unverified or deferred

* The `Client` adapter over `record`, application data, alert and ChangeCipherSpec records (row `tls13::client_over_records`,
  open). Everything that touches records is therefore untested here except the traces' two records built in the test.
* RFC 8448 §4 (resumption and 0-RTT) and §6 (client authentication) are not driven (resumption is M6; client
  authentication is not implemented, section 6 has a client certificate).
* The constant-time property of the Finished comparison is by construction (`ct::eq`) and not measurable by these tests.
* `Secrets` and `TrafficKeys` zeroize on drop (`Secret`); copies handed to the record layer are the caller's to wipe. The
  ephemeral keys are dropped after the ServerHello (the primitives' own `Drop` wipes them).
* Literal-IP `server_name` values are not rejected (RFC 6066 section 3 forbids them in `HostName`); that is the caller's
  name policy.
