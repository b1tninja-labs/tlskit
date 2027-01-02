# Changelog

The crates of this repository (`tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli` and, from 0.3.0, `tlskit-schannel`) share one version number.

**0.1.1 was published on 2026-12-19** (tag `v0.1.1`, built from the branch `release-0.1`; its changelog is on that branch).
It is 0.1.0 plus security fixes only, no API change, each a backport of a fix that 0.2.0 has. 0.1.1 already carries: the
`HelloRequest` fix, the `TcpDriver` write-deadline fix, the ticket-ledger and 0-RTT replay-store fixes, the TLS 1.3 client's
ALPN check, the escaping of the ALPN protocol in `tlskit connect`, the DTLS 1.2 unprotected-alert fix, and the hardening of
the TLS 1.2 and TLS 1.3 server engines. It does **not** carry the ALPN check of the TLS 1.2, DTLS 1.2 and TLS 1.0/1.1 clients
(it needs a new public field of `tls12::Offered`) nor the hardening of `tls::Server` and the DTLS 1.3 engines (0.1.0 has
neither); those are in 0.2.0 and later.

## 0.3.0 (not yet released)

Compared with 0.2.0 (published 2026-12-21). `ROADMAP.md` names the test behind each behaviour; `docs/sources.md` cites the
specifications.

### Security

These are defects of the published 0.2.0, fixed here: each is in the source 0.2.0 was published from.
A bullet that names 0.1.1 as well says so. MD5 and SHA-1 also leave the TLS 1.2 server's handshake signatures (under Breaking changes).

* A session made without client authentication resumed on a server that requires a client certificate. A ticket (TLS 1.3,
  DTLS 1.3, TLS 1.2) or cached session id held nothing about it, so one issued by any server sharing the ticket key or
  cache that asked for no certificate was accepted, and the connection completed with no client certificate ever checked.
  A session now records the server's client-authentication mode and the SHA-256 of the client's leaf certificate; a
  server takes it only under the same mode, and one that requires a certificate only with that hash. Anything else is a
  full handshake (`ROADMAP.md` D29; see Breaking changes).
* The drawn key-share secrets of the TLS 1.3 and DTLS 1.3 engines (ECDHE scalars, finite-field exponents, ML-KEM
  seeds) were not all overwritten: the value they are drawn into had no wipe, the constructors moved them out of
  `ClientInputs`, `ServerInputs` and `ExtraSecrets` in a way that left the octets behind, and an early return could
  drop the remaining `ExtraSecrets` lists unwiped. They are now wiped where they lie (best effort, as `ct::zeroize`
  is). No API change.
* The DTLS 1.3 client accepted a `use_srtp` in EncryptedExtensions that it had not offered, and ignored it. It now ends
  the handshake with `unsupported_extension` (RFC 9846 section 4.3).
* The DTLS 1.2 client ended the handshake on an unprotected `HelloVerifyRequest` that does not decode, which anyone
  can forge. It is now discarded (RFC 6347 section 4.1.2.7).
* The same for a well-formed one that arrives after the server has sent something else, or numbered ahead of the next
  message: forged, it ended the handshake with `unexpected_message` (RFC 6347 sections 4.1.2.7, 4.2.1 and 4.2.2).
* A well-formed forged `HelloVerifyRequest` that arrived first committed the dual-stack DTLS client to DTLS 1.2, and a
  DTLS 1.3 handshake then failed. It is now answered and decides nothing: only a ServerHello or HelloRetryRequest
  chooses the version. A DTLS 1.3 server that aborts on the ClientHello with a cookie (RFC 9147 section 5.3) is the limit.
* The DTLS 1.2 server ignored a handshake message under the client's keys that is out of order: a `ClientHello` before
  the `Finished`, and any other message at the next `message_seq` of an established connection. Both are now
  `unexpected_message` (RFC 5246 sections 7.4 and 7.4.9). It also ignored a renegotiation `ClientHello` numbered like
  its first one; it now answers `no_renegotiation`.
* The dual-stack DTLS client took an undecodable unprotected `HelloVerifyRequest`, which anyone can forge, as the
  answer of a DTLS 1.2 server, and a DTLS 1.3 handshake then failed. It is now discarded.
* Other forged datagrams that arrived before the server's answer also ended the dual-stack DTLS client's handshake or
  chose its version: a protected-looking record (taken as DTLS 1.3), a piece of a DTLS 1.2 flight, a fragment of a
  message, a `ServerHello` that does not decode, or a plaintext alert or stray message held and replayed to the engine.
  Only a `ServerHello` or `HelloVerifyRequest` at `message_seq` 0 that decodes chooses now; what no server sends first
  is discarded (RFC 6347 section 4.1.2.7). A well-formed forged one still chooses.
* The DTLS 1.3 server answered a post-handshake `Certificate` that no request asked for with `decode_error` when its
  body did not parse; it is now `unexpected_message` (RFC 9846 section 4).
* An established DTLS 1.2 client ignored a handshake message under the server's keys that is not a `HelloRequest`.
  The next one in order now ends the connection with `unexpected_message` (RFC 5246 section 7.4).
* The DTLS 1.3 client accepted extensions in `EncryptedExtensions` that it had not offered. They, and an unoffered
  `pre_shared_key`, `tls_cert_with_extern_psk` or `early_data`, are now `unsupported_extension` (RFC 9846
  section 4.3).
* The TLS 1.0/1.1 server answered an empty `cipher_suites` with `handshake_failure`; it is now `decode_error`.
  `tlskit inspect` no longer reads a `ClientHello` whose `session_id`, `cipher_suites` or `compression_methods` are
  outside their bounds.
* The dual-stack DTLS client (`dtls_dual::Client`) did not check the ALPN answer of a DTLS 1.2 server against what it
  had offered. An answer outside the list now ends the handshake with `illegal_parameter`, as on the other clients
  (RFC 7301 section 3.1, RFC 9325 section 3.8).
* `tls13::Secret` had a derived `==` that stopped at the first octet that differed. It now compares through `ct::eq`
  (`PartialEq` and `Eq` are still implemented). No engine used the derived comparison.
* The client half of an ML-KEM group left copies of its seed (`d`, `z`) on the stack. It now makes none: the seed is
  written to the heap, read there, and wiped there when the key pair is made and when the half is dropped. What key
  generation itself leaves on the stack is `cryptokit`'s and is not changed here.
* The opt-in TLS 1.0/1.1 server (`tls10_server`, a test peer) compared the version octets of the decrypted RSA premaster
  secret and branched on the result. It now overwrites them with the hello's version without looking (RFC 5246 section
  7.4.7.1, first construction), as the TLS 1.2 server does. Reachable only with `allow_rsa_key_transport`.
* The same server now makes the TLS 1.2 server's checks on a `ClientHello`: a duplicate extension, a `renegotiation_info`
  that is not empty, an `extended_master_secret` with data and `TLS_FALLBACK_SCSV` below its ceiling end the handshake; a
  second renegotiation attempt ends the connection instead of being answered with one more alert; many small records in
  one `handle_input` call cost linear work. Its `ServerHello` carries `ec_point_formats` only when the client sent it,
  and no extensions field when it has nothing to answer. An `ec_point_formats` that is empty or lacks `uncompressed`,
  and an `extended_master_secret` or `renegotiation_info` that does not parse, end the handshake too. No API change.
* The TLS 1.2 server (`tls12_server::Server`, and `tls::Server` when it serves TLS 1.2) answered application data that
  arrived after its own `close_notify` with a fatal `unexpected_message` and returned an error, although the client may
  well have sent it before it saw the `close_notify`. Such data is now dropped and the close completes cleanly. A
  handshake message in flight (a ClientHello that asks to renegotiate) is dropped the same way.
* A renewed TLS 1.2 session ticket (`Resumption12::renew_tickets`, off by default) was stamped with the time of the
  renewal, so a client that resumed often enough kept one main secret resumable for ever. A renewed ticket now keeps the
  creation time of its session, and `Resumption12::max_age_secs` counts from the full handshake. Its
  `ticket_lifetime_hint` is at most what is left of that limit, where it used to repeat the configured hint.
* The TLS 1.2 client and the TLS 1.0/1.1 client (`tls12::Client`, `tls10::Client`, and `tls::Client` when it speaks those
  versions) answered application data that arrived after their own `close_notify` with a fatal `unexpected_message` and an
  error, although the server had sent it before it could have read the closure. Such data is now read, checked and
  dropped, and the server's `close_notify` ends the connection cleanly (also a defect of 0.1.1).
* The same clients looped for ever in the RSA key transport padding when the random source only gave zeros (which the
  fail-closed wrapper of `tls::Client` does after one failure). The redraw is bounded and the handshake ends with
  `internal_error`.
* `tls12::Config::require_extended_master_secret` was not applied to a resumed handshake: with
  `Policy12::allow_legacy_without_ems` and a stored session made without the extension, a client that required the
  extension resumed without it. Such a session is no longer offered by `tls12::Handshake`, `tls12::Client` and
  `tls::Client` (the connection is an ordinary full handshake with the extension), and a resumed `ServerHello` without
  the extension is refused (`handshake_failure`). A session refused at the resumed `ServerHello` is now removed from
  the store, as one whose connection failed later already was.
  **Behaviour change:** a caller who wants legacy resumption has to set `require_extended_master_secret: false`
  (`ExtendedMainSecret::OfferedAndTolerated` on the facade) as well as the policy.
* The TLS 1.2 and TLS 1.0/1.1 clients moved the whole input buffer once per record, and `record::HandshakeBuffer` moved the
  rest of its buffer once per message: quadratic work in the size of one `handle_input` call or of one record full of
  short messages. Both are linear now. No API change.
* `tls::Client` kept every octet a server sent before the ServerHello and read all of them again at each delivery; empty
  handshake records never completed the message, so a server that had proved nothing could make it buffer without end, in
  quadratic time. Each record is now read once, and an empty or oversize record ends the connection.
* `tls::Client` with a TLS 1.2 ceiling and TLS 1.0/1.1 allowed returned an error for a first server message that was not
  a plain ServerHello without sending an alert. The TLS 1.2 engine now takes it and sends the alert.
* The TLS 1.3 client (`tls13::Client`) still wrote after its own `close_notify`: a `KeyUpdate` answer, the answer to a
  post-handshake `CertificateRequest` (with a signature made by the caller's key) or an error alert. Nothing is written
  after `close_notify` now, and no signature is made. A `close` before the handshake has completed ends the handshake:
  the client used to go on to read the server's flight, sign a CertificateVerify when asked for a certificate, install
  the application keys and report `HandshakeComplete`, although its Finished was never sent.
* The TLS 1.3 client that found handshake octets after the server's Finished in the same record sent its whole flight
  (with a client certificate: Certificate and a CertificateVerify signed with the caller's key) before the
  `unexpected_message` alert. It now sends the alert alone, and signs nothing.
* The TLS 1.3 client queued one `KeyUpdate` record for every `KeyUpdate` request, so a server could make a client that
  did not write hold output without end; and it moved its whole input buffer once per record. Requests received while
  the client writes nothing get one answer, and the input is compacted once per `handle_input`.
* The TLS 1.2 client, the TLS 1.0/1.1 client and the DTLS 1.2 client queued a `no_renegotiation` alert for every
  `HelloRequest` on an established connection, so a server could make a client that did not write hold output without
  end. One refusal is queued until the output is taken (also a defect of 0.1.1).
* The TLS 1.3 client that offered `post_handshake_auth` queued a certificate chain, a signature and a `Finished` for
  every `CertificateRequest`, without limit (also a defect of 0.1.1). `tls13::Client` now ends the connection with
  `general_error` at a ninth request while the answers to eight have not been taken, and the DTLS 1.3 client at a
  seventeenth while the responses to sixteen are unacknowledged; no signature is made for the refused request.
* A `record_size_limit` (RFC 8449) offered through `tls13::ClientExtension::Raw` was answered by servers and then
  ignored: the client sent records larger than the server's limit. `tls13::Client` now keeps to the limit.
* The TLS 1.3 server engine (`tls13::ServerHandshake`, a test peer) reported a client's chain as soon as its Certificate
  parsed. A client already authenticated as A, with a post-handshake request outstanding, could send only a Certificate
  naming B and have `client_certificates()` return B while `client_authenticated()` stayed true, without a
  CertificateVerify. The chain is now reported only after the CertificateVerify was accepted and the Finished verified,
  in the main handshake too, and a connection that failed reports no authenticated client.
* A DTLS 1.2 flight sent again because of a peer duplicate started a full retransmit interval each time, so one forged
  datagram per interval kept an unanswered handshake from ever reaching its retransmission budget. A duplicate no longer
  moves the deadline: after it, `dtls_timer::Retransmitter::next_deadline` is the deadline that was running, not a
  later one. (The DTLS 1.3 engines had the same defect: they now follow the
  same rule for a repeated hello and for an `ACK` that names nothing new, take a plaintext `ACK` of a ClientHello as a hint
  that does not stop its timer (a declared departure from RFC 9147 section 7.2 paragraph 1, owner decision D28),
  accept a `KeyUpdate`
  only under the newest receive keys, and count `RequestConnectionId` messages since their last answer instead of for
  the life of the association.)
* `tlskit-cli` printed the bidirectional formatting characters of a certificate's names unescaped, and left those and the
  C1 controls raw in JSON strings, so a name in a certificate could reorder or drive a terminal. Both are escaped now, in
  JSON strings (losslessly, as `\u202e`) and in every certificate line of the reports.
* `tlskit connect --session-file` offered a stored session whatever the run asked of the server. A resumed handshake
  checks no certificate, so a session made under `--insecure` was resumed by a later run with a `--pin` of another key,
  or with no flag at all, and exited 0. The file now records the trust setting (a `trust` line) and a session is resumed
  only under the same one. A file written by an earlier version has no such line and is not resumed once. A 0.2.0 tool
  refuses a file that has the line.
* The `--session-file` and `--keylog` files kept the permissions of a file that already existed. The session file is now
  written as a new file (mode 0600 where the platform has modes) and renamed over the old one; a key-log file with
  access for group or others is narrowed to 0600 before anything is appended.
* `tlskit listen` and `tlskit dtls listen` ignored a failure of the operating-system random source, after which the
  engines work from zero octets (a ticket nonce, an ephemeral key, a CBC IV). A connection during which the source
  failed is answered with `internal_error` at most and is dropped.
* In the library a failed random source did not reach the TLS 1.2, TLS 1.0/1.1 and DTLS 1.2 engines or the ticket
  issuers except as zero octets and a flag the caller had to watch (`tls::FailClosedRandom`), and a caller that did not
  watch it sent a zero random, ephemeral key, CBC IV or ticket nonce. Every draw now returns its failure and the engine
  ends (see Breaking changes).
* The CLI wipes the secrets of a stored session when it drops them, and the listener holds its ticket key in one place
  that is wiped.

The DTLS 1.3 server engines and the association table (found by the audit of 2026-12):

* `dtls13_server::Server`: one forged ClientHello fragment sent with a client's source address (another length, or other
  octets) stayed in the pre-cookie scratch buffer for the life of the engine and kept that client's genuine ClientHello
  out. A fragment the buffer cannot take now replaces it.
* `dtls13_server::Server`: a ClientHello without a valid cookie that did not parse or shared no parameter with the server
  ended the engine with a fatal alert, so anyone who could send from a client's address could end a server waiting for
  that client. A server that asks for cookies now drops such a ClientHello (no alert, no error) and answers a cookie that
  does not verify with `illegal_parameter` without ending. **Behaviour change:** `handle_datagram` returns `Ok(())` in
  both cases, where it returned the error; a client that shares no parameter with a server that asks for cookies sees
  silence, not `handshake_failure`. A server with `require_cookie` off behaves as before.
* `dtls13_assoc::AssociationTable` kept an engine for every source address that sent anything, never gave one up and had
  no `remove`: `max_addresses` spoofed datagrams locked every new client out. It now keeps a place only from the
  ClientHello whose cookie verifies (or while a fragmented ClientHello gathers, which a full table gives up first).
  A table that is full and can give no place up refuses every ClientHello but a whole first one without a cookie before
  it makes an engine.
* `dtls_dual::Server`: a forged ClientHello fragment kept the genuine ClientHello out of a server that had not chosen
  its version (the buffer now starts again, as in `dtls13_server`), and in an `AssociationTable` every ClientHello held
  a place for good (it now implements `Peer::is_stateless` and `Peer::holds_partial_hello`). Still open: without a
  table, the first whole ClientHello fixes the version, proven address or not.
* The TLS 1.2 server (`tls12_server`, and so `dtls_server`) reported the client's chain from
  `client_certificates()` as soon as its Certificate message arrived, before the Authenticator, the CertificateVerify or
  the Finished had accepted it, and kept it after the handshake failed; `client_authenticated()` and
  `client_signature_scheme()` answered at the CertificateVerify, before the Finished. All three now report the client only
  once its Finished verified, and nothing after a failure (also a defect of 0.1.1). The TLS 1.0/1.1 server's
  `peer_certificates()` did the same and now follows the same rule. `dtls13_server::Server` kept reporting an
  authenticated client after the association failed, and no longer does.

### Breaking changes

**Public types are closed to struct literals and exhaustive matches (`ROADMAP.md` D33).** This is meant to be the last
breaking change of this kind: from here a new setting, report field, event or error reason is an addition. Every public
configuration type, every structure an engine hands to a caller and every enum that may grow is now
`#[non_exhaustive]`. Where the entries below say that a struct literal must add a field, it can no longer be written
at all.

| Was | Is | What a caller does |
|---|---|---|
| `Config { a, ..Config::default() }` | does not compile | `Config::default().with_a(a)`, or assign the field of a `let mut` |
| `Config { a, b, c }`, every field named | does not compile | the constructor (`new`, `default`, `off`, `required`, ...), then setters |
| an exhaustive `match` on an event, error or other growing enum | does not compile | add a `_` arm |
| `resume::Session12 { .. }` | `Session12::new(..)`, then assign `ticket` and `max_fragment_length` | `new` checks the two lengths |
| `sigverify::Policy` in a `const` with `..` | `Policy::new()` and the `const` setters | also `resume::Policy12`, `dtls_frag::Limits`, `dtls_timer::Config`, `dtls13::SealOptions` |

```rust
// Before
let builder = ConfigBuilder {
    server_name: Some("example.test".to_owned()),
    alpn: vec![b"h2".to_vec()],
    ..tls::Config::builder()
};
// After
let builder = tls::Config::builder()
    .with_server_name(Some("example.test".to_owned()))
    .with_alpn(vec![b"h2".to_vec()]);
```

A setter is `with_` and the field's name and takes the field's type. The exceptions: `with_legacy_tls_policy` for
`tls::ConfigBuilder::legacy_tls` (`with_legacy_tls` opts in as before), `with_certificate_mode` for
`ExternalPskConfig::certificate`, `with_certificate` for the field `with_certificate` of `PskConfig` and `PskOffer`,
and the `with_` methods that existed already keep their signatures (a value where the field is an `Option`, a slice
of names). The fields stay public.

* Configuration, with setters: `auth::{ClientAuthConfig, ClientCredential}`, `tls::ConfigBuilder` (and
  `Cnsa2Builder`, the `Cnsa2Config`s), `tls10::Config`, `tls10_server::{Credential, ServerConfig}`, `tls12::Config`,
  `tls12_server::{Credential, ServerConfig}`, `tls13::{Config, LegacyOffer, ClientInputs, ExtraSecrets}`,
  `tls13_server::{ServerConfig, ServerCredential, ServerInputs}`, `tls13_resume::{ResumeConfig, PskConfig}`,
  `tls13_server_resume::{Resumption13, ExternalPskConfig, EarlyDataPolicy}`, `tls12_server_resume::Resumption12`,
  `dtls::Config`, `dtls_server::Config`, `dtls13_client::{Config, V12Offer}`, `dtls13_server::Config`,
  `dtls13_psk::{PskOffer, ServerPsk}`, `dtls_dual::Config`, `dtls_frag::Limits`, `dtls_timer::Config`,
  `dtls13::SealOptions`, `resume::{Policy12, EarlyDataParams}`, `sigverify::Policy`, `srtp::{Offer, Policy}`,
  `tls12_msg::ClientHelloParams`.
* Structures an engine or a platform hands over: what an `Authenticator` and a `CredentialSelector` are given
  (`ServerAuth`, `ClientAuth`, `RawPublicKeyAuth`, `CertificateStatus`, `CertificateRequestInfo`,
  `CredentialRequest`, `CredentialInfo`, `ReplayQuery`), `CredentialChoice`, the received records, `TrafficKeys`,
  `Offered`, `tls10::Session`, `Session12`, `Offer12`, `TicketInfo`, `EarlyDataSecrets`, `SuiteParams`,
  `srtp::Negotiated`, `tlskit_pki`'s `Names`, `Summary` and `BasicConstraints`, and the result types of
  `tlskit_pki::trust`. The ones a test of a caller's own code needs to make have a `new`; the others are only read.
* Enums: every `Event`, `tls::ConfigError`, `tls13::ClientExtension`, `tls13_server::{ServerExtension,
  UnrecognizedNamePolicy}`, `auth::{ClientAuthMode, CertificateRequestPolicy}`, `tls12_events::HelloRequestPolicy`,
  `tls13_server_resume::{CertificatePsk, ReplayDefence}`, `resume::PskKind`, `dtls13_handshake::PathOutcome`,
  `dtls13::ContentType13`, `tls12_msg::{Bulk, KeyExchange, PrfHash}`, `sigverify::PublicKeyMaterial`,
  `spki::PublicKey`, `tlskit_io::DriveError`, `tlskit_pki`'s `PrivateKey` and `SanEntry`, `tlskit_schannel::{Trust,
  Versions}` and `tlskit_pki::trust`'s `Reason`, `Origin`, `Os`, `Purpose` and `Usage`.
* Left exhaustive on purpose: `auth::Verdict` and `dtls_cookie::Verdict` and the other enums that carry a security
  decision or an instruction the caller must carry out (`tls13::Action`, `tls12::Output`, `dtls_timer::Action`,
  `ReplayCheck`, `ForgeryStatus`, the `Delivery`s, the early data states, `DatagramEvent`); closed sets such as
  `ProtocolVersion`; code points; and structures whose members are fixed by a wire format. `tests/api_freeze.rs` lists
  each with its reason and fails when a public struct or enum is added with neither the attribute nor an entry.

`tlskit`, the key log hook (D40):

* The configurations of the engines (`tls13::Config`, `tls13_server::ServerConfig`, `tls12::Config`,
  `tls12_server::ServerConfig`, `dtls13_client::Config`, `dtls13_server::Config`), the CNSA preset builders and
  `tls::ConfigBuilder` have a new public field `key_log`. A full struct literal must add it.
`tlskit`, server session tickets (D29):

| Was (0.2.0) | Is | What a caller does |
|---|---|---|
| `tls13_server_resume::Resumption13::key: TicketKey` | `keys: TicketKeys` | keep a `TicketKeys`, `rotate` it, and clone it into each connection |
| `Resumption13::new(key: TicketKey, rng)` | takes `impl Into<TicketKeys>` | nothing for a `TicketKey` |
| `tls12_server_resume::Resumption12::ticket_key: Option<TicketKey>` | `ticket_keys: Option<TicketKeys>` | `ticket_keys: Some(key.into())` |
| tickets sealed by 0.2.0 | do not open (new format: key id, salt, mode, client hash) | nothing: each client gets one full handshake |
| a session resumed whatever the client-authentication setting | resumed only under the mode it was made under (required, optional, not asked); `SessionCache12::insert` adds an entry for a server that asks for no certificate | do not expect resumption across servers with different modes |

New: `TicketKeys`, `TicketKey: Clone`, and `resumed_client_certificate_sha256()` on `tls13_server::ServerHandshake`,
`tls12_server::ServerHandshake` and `dtls13_server::Server`. A resumed connection still reports
`client_authenticated()` false and no chain.

Each ticket (TLS 1.3, DTLS 1.3, TLS 1.2) is sealed with ChaCha20-Poly1305 under its own key, derived with HKDF-SHA-256
from the ticket key, a 32-octet random salt carried in the ticket and the key id. A ticket is 20 octets longer than one
with a 12-octet nonce, and a ticket key needs no seal count: a key and nonce repeat only if the random source repeats or
two salts collide (about `n^2 / 2^257` for `n` tickets).

`tlskit`, DTLS handshake lifetime (D36):

* `dtls_timer::Config` has a new public field `handshake_lifetime_ms` (default `None`). Code that builds one with a full
  struct literal, without `..Default::default()`, must add it.
Randomness is fallible everywhere (`ROADMAP.md` D30):

| Was (0.2.0) | Is | What a caller does |
|---|---|---|
| `tls12::Random` (also `tls10::Random`), its own trait, `fn fill(&mut self, out)` | a re-export of `tls::Random`: `fn fill(&mut self, out) -> Result<(), RandomError>` | return the failure; a type that implemented both traits keeps one impl |
| `record::Entropy::fill(&mut self, out)`, implemented for `FnMut(&mut [u8])` | returns `Result<(), RandomError>`; implemented for `FnMut(&mut [u8]) -> Result<(), RandomError>` | end a closure with `Ok(())` |
| `tls::FailClosedRandom`, `tls::RandomFailure` | removed | pass the source to the engine; stop polling |
| `tlskit_io::random::fail_closed()` | removed | `tlskit_io::random::boxed()` |
| `tlskit_cli::secrets::Guarded` | removed | use the engine itself |

A failed draw makes the call return `Error::Invalid("random source failed")` (`Error::Alert(InternalError)` from the
TLS 1.3 record engines), queues a fatal `internal_error` where one can still be protected, and ends the connection;
nothing computed from the draw is sent. A TLS 1.3 or DTLS 1.3 handshake that failed this way reported `decode_error`
before. A CBC connection whose source fails cannot write even the alert.

`tlskit`, DTLS-SRTP:

* `dtls::Config`, `dtls_server::Config`, `dtls13_client::Config` and `dtls13_server::Config` have a new public field
  `use_srtp` (default `None`). Code that builds one with a full struct literal must add it.

`tlskit-io`:

* `DatagramEngine::send_application_data` takes the time first, `(now_ms, data)`, as the DTLS 1.3 engines do.
* `DatagramEngine::poll_event` returns `engine::DatagramEvent` (an event, or 0-RTT early data).
* `DriveError` has the variant `EarlyData`.
* `UdpDriver` receives datagrams of up to 18 445 octets (the longest DTLS 1.2 record) where it took 65 535, and drops a
  longer one; `UdpDriver::set_max_datagram` raises the limit.
* `DriveError` displays a TLS error with `Display` (`TLS error: alert BadCertificate (42)`) where it used `Debug`, and has
  a `source`.

`cryptokit` 0.2.0:

* The core depends on `cryptokit` 0.2.0, whose types are in the public API under `tlskit::rsa`, `tlskit::p256` and the
  rest, so they are not the 0.1.0 types. `rsa::HashAlg` and `cryptokit`'s `Error` are `non_exhaustive`, and `HashAlg` has
  more variants: an exhaustive `match` needs a `_` arm.
* New variants of enums that are not `non_exhaustive`: `sigverify::PublicKeyMaterial` and `spki::PublicKey` (`Ed25519`,
  `Ed448`), `tls12_msg::Bulk` (four CCM ciphers), `tlskit_pki::key::PrivateKey` (`Ed25519`, `Ed448`). `tls13::ExtraSecrets`
  has the field `x448_secret`.
* `sigverify` answers `ed25519` and `ed448` with a key of another kind with `illegal_parameter` where it said
  `Unsupported`. `tlskit-pki` loads Ed25519 and Ed448 keys it refused, `spki` reads their public keys (so the pin
  authenticator judges such a leaf), and an RSA key whose `dp`, `dq` or `qinv` disagree with the rest is refused.
* The re-exported primitives take more than they did. `rsa::RsaPublicKey` and `RsaPrivateKey` have no 1024-bit floor
  and no 256-bit exponent cap (the library's own limits still hold for a peer's key in `sigverify` and in RSA key
  transport, and for a key `tlskit-pki` loads; a server's key has the 2048-bit floor below). The
  GCM types accept any non-empty nonce, and their `seal_detached` and `open_detached` accept tags of 4, 8 and 12 to 16
  octets: a caller of `open_detached` must fix the tag length itself. `hkdf::expand` accepts a PRK shorter than the hash.

New public fields on structs that are not `non_exhaustive` (a struct literal that lists every field no longer compiles):

| Crate | Struct | Fields |
|---|---|---|
| `tlskit` | `dtls::Config` | `connection_id` |
| `tlskit` | `dtls_server::Config` | `connection_id` |
| `tlskit` | `tls::ConfigBuilder` | `certificate_authorities` |
| `tlskit` | `tls12_server::Credential` | `sct_list`, `server_names` |
| `tlskit` | `tls12_server::ServerConfig` | `alpn`, `unrecognized_name` |
| `tlskit` | `tls13_server::CredentialInfo` | `issuers` |
| `tlskit` | `tls13_server::CredentialRequest` | `certificate_authorities` |
| `tlskit` | `tls13_server::ServerCredential` | `issuers`, `sct_list` |

New variants of enums that are not `non_exhaustive` (an exhaustive `match` needs new arms):

| Crate | Enum | Variants |
|---|---|---|
| `tlskit` | `dtls13_assoc::Delivery` | `Ignored`, `Stateless` |
| `tlskit` | `tls13::ClientExtension` | `CertificateAuthorities` |
| `tlskit` | `tls13_server::ServerExtension` | `SupportedGroups` |

The library of `tlskit-cli` is not a supported API (it is hidden from the documentation), so its changes are not listed
here.

**A server's RSA key needs a 2048-bit modulus** (RFC 9325 section 4.5; 0.2.0 took 1024). `tls13_server`, `tls12_server`,
the DTLS servers and the facade built on them answer a smaller one with `Error::Invalid` when the server is built, the RSA
key transport key of a `tls12_server::Credential` included; `tlskit_pki::credential::Credential::server`, `tlskit listen`
and `tlskit dtls listen` refuse it too. The signer traits `tls13_server::Signer` and `tls12_server::Signer` have a new
method `rsa_modulus_bits` with a default of `None`: a signer of your own over an RSA key is checked only if it says the
size. New: `signer::MIN_SERVER_RSA_BITS` and `Credential::check_server_key`. Unchanged: client keys, CA keys, what a
client accepts from a server (1024 bits still; the RFC puts its requirement on the server) and the TLS 1.0/1.1 test
peer `tls10_server`, which serves a protocol the RFC forbids altogether.

**MD5 and SHA-1 are out of the TLS 1.2 server's handshake signatures** (RFC 9155; no signature of a public item changes,
the behaviour does). A caller's `tls12_server::Signer` that lists `rsa_pkcs1_sha1` (0x0201), `ecdsa_sha1` (0x0203) or an MD5
pair is never asked for one, and a ClientHello without `signature_algorithms` no longer gets an ECDHE suite from such a
signer: it ends with `handshake_failure` (as it always did with the signers of `tlskit::signer`, which list no such pair).
MD5 and SHA-1 pairs in `ClientAuthConfig::signature_algorithms` are left out of a TLS 1.2 `CertificateRequest`, a
`CertificateVerify` that carries one is `illegal_parameter` before the `Authenticator` is asked, and
`tls12_server::ServerHandshake::new` refuses a list that holds nothing else. There is no switch to bring them back.

**Wire change of `dtls13_server::Server`:** a HelloRetryRequest and the alert for a cookie that does not verify now carry
the record sequence number of the ClientHello record they answer, and the flight after a verified cookie starts at the
number of the second ClientHello's record (HelloRetryRequest in record 0 and ServerHello in record 1 for a client that
numbers from 0, as before for one engine without retransmissions). `dtls13_assoc::AssociationTable` now drops the engine
that sent a HelloRetryRequest, and the engine that follows it must not repeat its record number.

`dtls13_assoc::AssociationTable::handle_datagram` reports differently, with the same signature: a first ClientHello is
`Delivery::Stateless` and leaves no engine (`active` is `None` until the ClientHello whose cookie verifies, which is
`Delivery::Existing` for a new address and `Delivery::Challenger` beside an association), a datagram without a
ClientHello from an unknown address is `Delivery::Ignored` (it was `Existing`, with an engine made for it), and `make`
now runs once per ClientHello of a cookie exchange, so every engine of an address needs the same cookie secret.

Behaviour of the TLS 1.3 server engine (`tls13::ServerHandshake`, a test peer):

* A ClientHello whose `certificate_authorities` does not parse (a list under 3 octets, an empty name, octets left over)
  is now refused with `decode_error`; 0.2.0 ignored the extension.

* `tls13::ServerHandshake::client_certificates()` is empty until the client's Finished verified (it used to return the
  chain from the Certificate message on), and `client_certificates()`, `client_authenticated()` and
  `client_signature_scheme()` are cleared when the connection fails, a fatal alert from the peer
  (`receive_alert`) included.
* `record_size_limit` (RFC 8449) is built in every TLS 1.2, TLS 1.3 and DTLS engine, opt-in: nothing is advertised or
  answered unless a limit is set (`ROADMAP.md` D35). The setting is `record_size_limit` of `tls::ConfigBuilder`,
  `tls12::Config`, `tls13::Config`, `tls12_server::ServerConfig`, `tls13_server::ServerConfig`, the DTLS 1.3 `Config`s
  and `Cnsa2Config`s (the DTLS 1.2 engines read it from the TLS 1.2 configurations). A new public field of each, and the
  new variant `tls::ConfigError::RecordSizeLimit`. The peer's limit bounds what is sent and the own one is enforced on
  what is received: TLS ends with `record_overflow`, DTLS discards the record. A received value below 64 is
  `illegal_parameter`. With it negotiated `max_fragment_length` is ignored (RFC 8449 section 5). The TLS 1.0 and 1.1
  engines do not speak it, so the facade refuses it with a floor below TLS 1.2.
* The TLS 1.3 record layer refuses a protected record whose inner plaintext, padding included, is over 2^14 + 1 octets
  (`record_overflow`); 0.2.0 accepted up to the ciphertext bound.
* `tls13::ServerExtension::Raw` with type 28 (`record_size_limit`) must be a `uint16` from 64 to 2^14 + 1
  (`Error::Invalid`); it is the same as `ServerConfig::record_size_limit`. With either set, a ClientHello whose
  `record_size_limit` is below 64 is refused with `illegal_parameter` and one whose body is not two octets with
  `decode_error` (RFC 8449 section 4).

Behaviour of `tls13::Client` and `tls13::Handshake` (the hardening of the TLS 1.3 client, `tests/client_hardening13.rs`):

* `supported_groups` in a server's EncryptedExtensions is now read: a list that does not parse ends the handshake with
  `decode_error` and one that names a group twice with `illegal_parameter`. 0.2.0 ignored the body.

* `tls13::ClientExtension::Raw` with type 28 (`record_size_limit`) is `Error::Invalid` unless its body is a `uint16`
  from 64 to 2^14 + 1. A server's answer below 64 or above 2^14 + 1 ends the handshake with `illegal_parameter`. So
  does an answer that holds both `record_size_limit` and `max_fragment_length` (RFC 8449 section 5).
* `tls13::Handshake::close` (and `tls13::Client::close`) before the handshake has completed ends it: every later
  `handle_message` is `unexpected_message` with nothing queued, and the secrets are dropped.
* `tls13::Client` no longer queues the answer to a server's `KeyUpdate` request inside `handle_input`: it is written
  by the next `send_application_data` or `key_update`, or by `take_output`, or by `take_flight` when no other flight
  is queued. A caller that reads the output only through those calls sees the same octets, once per run of requests.
* After `Client::close`, `Client::abort_with_alert` and locally detected errors end the connection without writing an
  alert and without `Event::AlertSent`.
* `dtls13::Dtls13Receiver` keeps keys for the `dtls13::MAX_RECEIVE_EPOCHS` (four) newest epochs only: `install_epoch`
  drops an epoch four or more below the one installed, which no record could name any more.
  `Dtls13Receiver::installed_epochs` counts them. A caller that installed epochs further apart and read `window` or
  `forgery_count` of the old one now gets `None`.

Behaviour of the command line (`tlskit-cli`), for scripts that read its arguments or its output:

* `tlskit cert ARG` now connects to a server when `ARG` reads as `HOST:PORT` (0.2.0 read every argument as a file).
  `--file` forces a file.
* `tlskit cert FILE` prints more: the text report on stdout ends with a `chain facts` block (chain order by name,
  embedded SCTs), the `--json` `cert` line has the members `chain_order` and `embedded_scts`, and a `result` line now
  follows it, on failure too.
* `tlskit probe` prints its table on stdout (it was stderr).
* `tlskit probe` makes 65 attempts against a TLS 1.3 and 1.2 server (it made 53): it also asks about `ed25519`, `ed448`,
  `x448` and the CCM suites. Each attempt offers its candidate alone in its own category and every probed value of the
  other two, so the answer for one suite no longer depends on the server taking a default group or scheme.
* `tlskit connect --cert` with a `--key` that is not the key of the first certificate, or a leaf whose public key cannot
  be read, is a usage error (exit 2) before any connection; before, the handshake started and failed at the server.
* `tlskit versions` lists DTLS 1.3 as `opt-in` for `dtls connect` (it was `library`).
* The `--json` stream of `connect` has two new events, `detail` and `tickets`; that of `probe` has a `connected` event.
  A reader has to skip events it does not know.
* Every `result` line now starts with `event`, `outcome`, `exit_code`, `error`, `alert`: `inspect`, `listen`,
  `dtls listen`, the failure lines of `probe` and a usage error of the argument parser gained `alert`. `inspect` and
  `dtls listen` report `outcome` `usage`, not `error`, when they exit 2.
* `connect` and `probe` try the addresses of a name in turn (at most 8) instead of only the first, all within the one
  `--timeout`: an address that neither answers nor refuses still uses it up. `dtls connect` takes the first, as before.

### Added

* `dtls_dual::Client` and `Server` have the Connection ID and return routability calls of the single-version engines, in
  both versions; `dtls13_assoc::PeerAddress` drives them and `AssociationTable` moves a dual server that chose DTLS 1.3.
  The one ClientHello offers `connection_id` and `rrc` for both versions (the DTLS 1.2 `Config` fields count too).
* `tlskit cert` and `tlskit connect` decode a stapled OCSP response (responder, times, certificate status) and say
  whether its signature and its binding to the certificate verify; a status is given only when both do and it is
  current. The issuer is not validated and nothing changes in what is trusted.
* `--sct-log-keys FILE` (on `cert` and `connect`) verifies Signed Certificate Timestamps under log keys the caller names,
  for `x509_entry` and `precert_entry`; `--leaf-issuer FILE` names the issuer of the leaf.
* `tlskit_pki`: the modules `ct`, `ocsp` and `issuer`.
* `max_handshake_size` on `tls13_server::ServerConfig` and `tls12_server::ServerConfig`, and
  `ServerTls13::with_max_handshake_size`: lowers the handshake data a server buffers from a client that has proved
  nothing, in `tls::Server` too. The default (256 KiB, 128 KiB for the first ClientHello of `tls::Server`) is unchanged
  and is also the ceiling. Not a break: the types are `#[non_exhaustive]`.
* `tls13_server::Server`, `tls12_server::Server` and `tls::Server` give back the capacity of their receive buffers
  once read; before, one large flight stayed allocated for the life of the connection.
* `docs/usage.md` section 11, what a caller must do to expose a TLS server to an untrusted network, and
  `tlskit-io/examples/tls_server.rs`, a server that does it, run by `tlskit-io/tests/server_example.rs`, and
  `tlskit-io/examples/tls_duplex.rs`, one connection read and written by two threads, run by
  `tlskit-io/tests/duplex_example.rs`.
* `tls::Server` has `alpn_protocol`, `named_group`, `resumed`, `extended_main_secret`, the exporter and
  `tls_exporter_channel_binding`, `key_update`, `peer_certificates`, `client_authenticated`, `client_signature_scheme`,
  `resumed_client_certificate_sha256`, `request_client_authentication`, `post_handshake_auth_outcome`, and resumption
  through `with_resumption` and `set_time`. `tls13_server::ServerHandshake::export_keying_material` is new.
* `tls::Client` passes through external PSKs (`ConfigBuilder::external_psks`, `Client::accepted_psk`), 0-RTT
  (`ConfigBuilder::early_data`, off by default, with `send_early_data` and `early_data_status`) and, on TLS 1.2 only
  configurations, `max_fragment_length`. `ConfigBuilder` has three new fields and `ConfigError` two new variants
  (`EarlyData`, `MaxFragmentLength`): a struct literal without `..` or an exhaustive match needs updating.

* `tlskit-schannel`, a new crate (`ROADMAP.md` M15, D37): a TLS 1.2 and 1.3 client that Windows Schannel runs, sans-I/O,
  with trust chosen by the caller (the platform's validation, or a verifier of its own). No server, DTLS, client
  certificate or ALPN. No dependency; nothing uses it unless named.
* `tlskit_pki::trust`, behind the new feature `system-trust` of `tlskit-pki`, off by default (`ROADMAP.md` M15, D37,
  D42): the operating system's trust anchors as `tlskit_pki::chain::TrustAnchors`, only when asked for: the Windows
  `Root` stores (read only; distrusted, restricted and other-purpose roots left out and counted), the macOS system
  anchors (never compiled or run on macOS), and the Linux and BSD bundle files, moved there from `tlskit-cli`, which
  enables the feature. With the feature off `tlskit-pki` forbids `unsafe`. The command line behaves as before:
  `--system-roots` is still refused by `connect` and unavailable on Windows and macOS.
* An opt-in key log hook for decrypting captures of test traffic (`tlskit::keylog`, D40): a `KeyLogSink` set in a
  configuration (`key_log`, `None` by default) gets the RFC 9850 secrets of the TLS 1.3, TLS 1.2, DTLS 1.3 and DTLS 1.2
  connections made from it, client and server, including the early data secrets; `tls::ServerTls13::with_key_log`.
  Whoever holds them can read the traffic: RFC 9850 says not to use it in production.
* `tlskit dtls connect --keylog PATH`. `tlskit connect --keylog` now writes each secret as it is derived, so a
  handshake that fails leaves what it had.
* An absolute DTLS handshake lifetime, off by default (`dtls_timer::Config::handshake_lifetime_ms`, D36), for the DTLS
  1.2 and 1.3 clients and servers and the dual-stack ends, in the caller's `now_ms`. A client counts from its creation,
  a server from the first state it keeps. At the deadline the association ends with `Error::Invalid` and no alert.
  `dtls_timer::SUGGESTED_HANDSHAKE_LIFETIME_MS` (60 s) is a suggested value.
* The server roles `tls::Server`, `tls13_server` and `tls12_server` are a supported API (D32); what is still not
  hardened is listed in `docs/notes/server-hardening.md`. `tls10_server` and the DTLS servers remain test peers.
* `tlskit_pki::verifier` (`ROADMAP.md` D43): `TlskitVerifier`, `certpath`'s signature verifier over tlskit's primitives
  (RSA PKCS#1 v1.5 and PSS, ECDSA P-256, P-384 and P-521, Ed25519, Ed448, ML-DSA); `TlskitDigests` for OCSP; and
  `scheme_of`. `ChainAuthenticator` uses it. SHA-1, and an ECDSA hash weaker than the signing key's curve, are refused
  unless the caller asks (`with_allow_legacy`, or `with_allow_weak_ecdsa_hash` for the weak hash alone). It was the extra `certpath-tlskit` of the `certpath` repository.
* `tlskit_pki::chain`: `ChainAuthenticator`, an `Authenticator` that validates the peer's chain to the caller's
  `TrustAnchors` with the first-party `certpath` (path building, validity at the caller's time, key usage and extended
  key usage, name constraints), matches the server's name (refusing a connection without one unless told otherwise),
  checks the handshake signature and judges a stapled OCSP response (certificates signed with SHA-1, or with a hash
  weaker than the signing key's curve, are refused unless `with_verifier` says otherwise), with the alert for each refusal and the reason
  through `Rejections`. It also judges a client's chain for a server.
* `tlskit connect` and `dtls connect`: `--ca-file FILE`, and `--roots PATH`, which used to be refused, validate the chain
  and the name to those certificates. `--pin` beside them means both. `--allow-weak-ecdsa-hash` admits a certificate
  signed with SHA-256 under a P-384 or P-521 authority. `--system-roots` stays refused (`ROADMAP.md` D37).
* **`tlskit-pki` now depends on `certpath`** (a sibling checkout for a build from source). It cannot be published until
  a `certpath` it builds against is confirmed to be on crates.io (`docs/publishing.md`).

* `dtls13_assoc::AssociationTable::with_connection_id_len` (default off): the DTLS 1.3 table finds an association by the
  Connection ID of its records, including IDs issued later with `NewConnectionId`, so it survives an address change. Only
  an established association takes a datagram from another address, and the address it sends to (and is keyed by) changes
  only for an authenticated, newer datagram whose source answered the return routability check or, without `rrc`, was
  confirmed with `AssociationTable::confirm_address` (`candidates` lists those waiting). An address another association
  is held at is not taken over. `Peer` has two new methods with defaults, `receive_connection_ids` and `path`, and the
  `PeerAddress` methods accept `?Sized` engines. A `dtls13_server::Server` in the table now also answers the client's
  `path_challenge`.
* `tlskit dtls connect --dtls-version 1.3` (default 1.2), and `--show`, `--cert-index` and `--save-chain` on
  `dtls connect`. The fields the DTLS engines cannot answer (`group` and those of the server's handshake messages) are
  refused.
* `tlskit-pki`: the `credential` module. `PrivateKey::public_spki_matches` checks a key against a certificate (public key,
  algorithm and pinned PSS hash), `PrivateKey::into_signer` gives an `AnySigner` that is both a `tls13_server::Signer`
  and a `tls12_server::Signer`, and `Credential` (`new`, `from_pem`, `from_pem_files`, `signer`) holds a chain with the
  key that was checked against its leaf; `Credential::server` builds a `tls::Server` for both versions from it. New errors
  `Error::KeyMismatch`, `Error::Io` and `Error::Server`.
* `tlskit listen` and `tlskit dtls listen` refuse a `--key` that is not the key of the first certificate of `--cert` at
  start-up (exit 2), before a socket is opened; before, they started and every handshake failed at the client. A leaf
  certificate whose public key cannot be read is refused the same way. With an `rsaEncryption` key they now also serve a
  TLS 1.2 or DTLS 1.2 client that lists RSASSA-PSS and no PKCS#1 v1.5 scheme (also `certs::server_signer12`).
* DTLS-SRTP (module `srtp`): the DTLS 1.2 and DTLS 1.3 engines and `dtls_dual` negotiate `use_srtp` (RFC 5764, with
  the AEAD profiles of RFC 7714), opt-in, and give the SRTP master keys and salts (`srtp_keying_material`). SRTP packet
  protection is not included.
* Ed25519 and Ed448 signatures (RFC 8032): `sigverify`, `signer::EdDsaSigner`, `spki`, keys in `tlskit-pki`, and
  `--cert`/`--key`, `--sigalgs ed25519,ed448` on the command line. In no default list.
* The CCM suites: `TLS_AES_128_CCM_SHA256` and `TLS_AES_128_CCM_8_SHA256` (TLS 1.3; DTLS 1.3 takes the first only) and
  the four `TLS_ECDHE_ECDSA_WITH_AES_*_CCM[_8]` suites (TLS 1.2 and DTLS 1.2). In no default list.
* `x448` in TLS 1.3, TLS 1.2, DTLS 1.2 and DTLS 1.3, and `--groups x448`. In no default list.
* RSA private keys loaded by `tlskit-pki` use the Chinese-remainder path.
* `tlskit dtls connect` tries each resolved address in turn, with an equal share of `--timeout`, until one answers.
* The TLS 1.2 server (`tls12_server`, so also `tls::Server` and the DTLS 1.2 server) negotiates ALPN
  (`ServerConfig::alpn`, `alpn_protocol()`): its first preference that the client offers, `no_application_protocol` when
  there is none (RFC 7301). It chooses the credential by `server_name` (`Credential::with_server_names`,
  `ServerConfig::unrecognized_name`, the rule of `tls13_server::NameSelector`). `tlskit listen --alpn` is now enforced for
  TLS 1.2 clients too: one that offers only other protocols is refused.
* Keying material exporters (RFC 5705) on `tls12_server::ServerHandshake`, `dtls::Client` and `dtls_server::Server`,
  and `export_keying_material` and `alpn_protocol` on both `dtls_dual` types; `dtls_server::Server::alpn_protocol`.

* `tlskit-io`: `DatagramEngine` is implemented for the DTLS 1.3 client and server and for the dual-stack ones
  (`dtls_dual`), so `UdpDriver` runs them. 0-RTT data is never handed out as application data: while some is waiting the
  receiving calls fail with `DriveError::EarlyData` until `UdpDriver::take_early_data` reads it. Events that carry no data
  and have no `tls::Event` (session tickets, key updates, connection IDs, post-handshake authentication) are passed over.
* `tlskit-io`: `StreamEngine` is implemented for the combined server `tls::Server`.
* `tlskit-io`: `TcpDriver::connect` (the server name is the host unless the configuration names another), `Read` and
  `Write` for `TcpDriver` (a stream cut without `close_notify` is `UnexpectedEof`), `set_io_timeout`, `set_read_size` and
  `UdpDriver::set_max_datagram`.
* `tlskit`: `dtls_dual::Server::close`.
* `tlskit-io`: runnable examples (`tcp_echo`, `nonblocking`, `dtls_echo`), built in CI.
* `tlskit cert HOST:PORT` looks at a server without a trust decision: one handshake, no application data, then the chain
  (subject, issuer, validity, key, serial, names, the SHA-256 fingerprints of each certificate and of its public key, the
  `--pin` texts) with the version, suite, group and signature scheme, and a first line that says nothing was trusted. The
  handshake signature is still verified against the leaf key, and a failure is exit 1. The form of the argument decides
  between a file and a server, and `--file` forces a file. In the library, `tlskit_cli::inspect::cert_spec` and `run_cert`
  moved to `tlskit_cli::cert::spec` and `run`.
* `--show FIELD[,FIELD]` on `tlskit connect` and `tlskit cert` prints only those values on stdout, one per line, without
  labels: `fingerprint`, `spki-fingerprint`, `pin`, `spki-pin`, `subject`, `issuer`, `serial`, `not-before`, `not-after`,
  `expiry` (days left), `sans`, `key`, `version`, `suite`, `group`, `sigalg`, `alpn`, `chain-length`, `address`.
  `--cert-index N` picks the certificate; `--save-chain PATH` writes the presented chain as PEM (`-` for stdout on `cert`).
  `connect --show` decides trust first and exchanges no data.
* `tlskit connect` and `tlskit cert HOST:PORT` print the **handshake detail**: the server's extensions by name and code
  point (ServerHello, EncryptedExtensions, HelloRetryRequest), the key share group, the server's `supported_groups`, a
  request for a client certificate (schemes, TLS 1.2 certificate types, the names of the acceptable CAs), whether the chain
  is in issuing order and whether a root was sent (by name only: no certificate signature is checked), and the facts of the
  session tickets (how many, lifetime, early data limit) without the tickets. The stapled **OCSP response is shown as
  octets and is not decoded or verified**: no first-party OCSP decoder exists yet, and the report says so. **Signed
  certificate timestamps are decoded and not verified** (log id, timestamp, signature algorithm), from the TLS extension and
  from the certificate. No record size limit is negotiated: the tool does not offer the extension. `--json` carries all of
  it (`detail` and `tickets`), and `--show` gains `server-extensions`, `ocsp-staple`, `scts`, `sct-count`,
  `client-cert-requested`, `client-cert-sigalgs`, `client-cert-types`, `server-groups`, `tickets`, `ticket-lifetime`,
  `early-data-limit`, `hello-retry`, `record-size-limit`, `chain-order` and `root-sent`. `cert FILE` shows the chain order
  and the embedded timestamps of a file.
* `tlskit cert HOST:PORT` asks the server for the staple and the timestamps by default (`--no-ocsp`, `--no-sct`), and waits up
  to `--ticket-wait MS` (250) for the tickets of a TLS 1.3 server. `tlskit connect` gains `--sct` beside `--ocsp`.
* `tlskit::tls::Client` reports the server's handshake messages as received, read-only: `server_hello_extensions`,
  `encrypted_extensions`, `hello_retry_request_extensions`, `certificate_entry_extensions`, `certificate_request_info`
  (`auth::CertificateRequestInfo`), `ticket_info` and `tickets_received` (`resume::TicketInfo`, which holds no ticket). The
  engines have the same accessors (`tls13::Handshake`, `tls12::Handshake`, `tls10::Client::server_hello_extensions`).
* `certificate_request_info` reports a TLS 1.0 or 1.1 `CertificateRequest` too (certificate types and CA names; also
  `tls10::Client::certificate_request_info`), and the command line shows it.
* `tlskit::tls::Config::with_signed_certificate_timestamps` offers `signed_certificate_timestamp` (RFC 6962), off unless
  called; the crate hands the answer to the caller and parses none of it. The test-peer servers can send a list
  (`with_signed_certificate_timestamps` on `tls13_server::ServerCredential` and `tls12_server::Credential`).
* `tlskit_pki::facts`: the subject and issuer names of a certificate as octets, a DER name as text, and the SCT list a
  certificate embeds. Display only; nothing is verified.
* `tlskit expiry TARGET...` (and `--targets-file PATH`) says when the certificates of several servers expire, as a table or
  `--json` lines, with `--within DURATION` (default `30d`) and `--concurrency N`. Exit 6 when a certificate has expired,
  expires within the window or is not valid yet; exit 7 when a target could not be checked.
* `tlskit diff TARGET TARGET...` compares what two or more servers present (version, suite, group, signature scheme, ALPN,
  OCSP stapling, and the chain certificate by certificate) and shows the fields that differ, each value with the targets that
  presented it (`--all` for every field, `--chain-only` for the certificates alone, `--json`). `--all-addresses` compares
  every address of one name, IPv4 and IPv6, which finds the node that serves another certificate. `--against FILE` compares
  with a saved observation (the output of `tlskit cert HOST:PORT --json`) or a saved chain (PEM, DER, `cert FILE --json`).
  Exit 8 when a field differs, 7 when none does but a target could not be observed, 1 when the saved file is not one. Each
  target is observed with one handshake and nothing is trusted. New in the library: `tlskit_cli::diff`, `tlskit_cli::saved`
  (a bounded reader of the JSON the tool writes) and `out::exit::DIFFERENT`.
* The command-line features work together. `tlskit diff` takes `--starttls` and `--proxy` (every target alike;
  `--all-addresses` refuses `--proxy`) and makes the offer of `cert HOST:PORT`: the stapled OCSP response and the signed
  certificate timestamps are asked for unless `--no-ocsp` or `--no-sct`, so an observation `cert --json` saved is a fair
  baseline for `diff --against` (before, a stapling server differed from its own saved observation in `ocsp`). The result
  line of every command now starts with the same five members, `event`, `outcome`, `exit_code`, `error`, `alert`: `probe`,
  `inspect`, `listen`, `dtls listen`, the four lists and the usage error of the parser gained `alert`, and `inspect` says
  `usage`, not `error`, for exit 2. `--sni` has one help text. `docs/cli.md` opens with the common tasks, and a test parses
  every example of the reference and of `help` with the real parser. New in the library: `observe::looking`,
  `observe::looking_flags`, `common::Failure::of_code`.
* `tlskit cert HOST:PORT --save PATH` writes the observation for `tlskit diff --against PATH` (no shell redirect; a file
  in UTF-16, as a redirect in Windows PowerShell 5.1 writes it, is refused by name). `tlskit probe` prints its table on
  stdout. `tlskit expiry` prints a `NOT TRUSTED` line on stderr, names the target and the line of `--targets-file` in a
  usage error, skips a byte order mark, and has no `--ocsp` and no `--sct`. `cert FILE --json` ends with a result line.
  `--proxy-auth-file`: every command warns before it connects that the credentials go out in the clear, and the `pre_tls`
  event of the proxy says whether they did (`opened`, `auth`, `credentials_sent`), also when the proxy refuses. Through
  `--proxy`, `EHLO` says `[127.0.0.1]` and not the local address; an address in `--starttls-name` is sent as a literal;
  LDAP lengths are read in every long form up to four octets; an IMAP server with more than 64 capabilities is no longer
  refused. An IP literal of the family `--ipv4`/`--ipv6` excludes is exit 2 before any connection in `expiry` and `diff`
  too. New in the library: `pretls::Plan`, `pretls::warn`, `reach::Reach::from_plan` and the field `Reach::warnings`,
  `reach::address_json_or_null`, `starttls::helo_name`, `proxy::read_credentials`, `diff::run_with`.
* `--address IP[:PORT]`, `--ipv4` and `--ipv6` on every command that connects (`connect`, `cert`, `expiry`, `probe`,
  `dtls connect`): connect to that address, or only to that family, while the name stays for SNI and the report. The report
  and the JSON (`address`, `port`, `address_source`) say which address was used. Except over DTLS, a name's addresses
  are tried in turn (under Breaking changes).
* `--starttls PROTOCOL` on `tlskit connect`, `cert`, `expiry` and `probe` upgrades a cleartext connection before the
  handshake: `smtp`, `lmtp`, `imap`, `pop3`, `ftp`, `ldap`, `xmpp`, `xmpp-server`, `postgres`, `mysql`, `nntp`, `sieve`. A
  server that does not offer TLS is refused (exit 1, `starttls_refused`); cleartext behind the go-ahead (the STARTTLS
  injection) ends the run; the greeting and the capabilities are in the report and in a `pre_tls` JSON event, marked
  untrusted. `--starttls-name` sets the name inside the exchange.
* `--proxy URL` on the same commands tunnels through `http://` (CONNECT), `socks5://` or `socks5h://`, with
  `--proxy-auth-file` (one line `USER:PASSWORD`; Basic, or SOCKS5 username/password; never from the command line) and
  `--proxy-header`. A proxy that refuses is exit 4, `proxy_refused`. A tunnel and an upgrade compose. In the library:
  `tlskit_cli::pretls`, `tlskit_cli::starttls`, `tlskit_cli::proxy`, and the field `tlskit_cli::reach::Reach::notes`.
* `tlskit suites`, `tlskit groups`, `tlskit sigalgs` and `tlskit versions` list what the build supports, with the IANA code
  point, the protocol versions, whether the default offer includes it and why not (`legacy`, `post-quantum`, `opt-in`,
  `library`), as a table or `--json`. The lists are asked of the library, and a test offers every 16-bit value to the engines.
  It found `TLS_RSA_WITH_AES_128_GCM_SHA256` and `TLS_RSA_WITH_AES_256_GCM_SHA384` named as "not implemented" in the tool's
  table; they are implemented behind the library's RSA key transport flag, and are now listed as such.
* The return routability check of RFC 9853 for DTLS 1.2, opt-in: `rrc` and `rrc_timer_ms` on `dtls::Config` and
  `dtls_server::Config`; `rrc_negotiated`, `begin_path_validation`, `poll_path_probe`, `poll_path_response` and
  `set_current_path_preferred` on both DTLS 1.2 engines; `dtls::Event::PathValidation`; both engines implement
  `dtls13_assoc::PathPeer`. With it `dtls_assoc::AssociationTable` proves a peer's new address without
  `confirm_address`. `dtls_dual` does not answer it for DTLS 1.2.
* DTLS 1.2 Connection IDs (RFC 9146), opt-in: `dtls::Config::connection_id` and `dtls_server::Config::connection_id` (`None`
  by default, which changes nothing on the wire) offer and answer the `connection_id` extension; from epoch 1 on, in a direction
  whose CID is not empty, records are `tls12_cid` records with the CID in the header and in the AEAD additional data (the CBC MAC
  form of section 5.1 is built in the record layer, which the AEAD-only engines do not reach). `Client::connection_ids`,
  `Server::connection_ids`, `received_newest_record`, `DtlsSender::set_connection_id` and `set_cid_padding`,
  `DtlsReceiver::set_connection_id` and `received_newest_record`, the new `DiscardReason::WrongConnectionId` and
  `ConnectionIdMismatch`, and in `dtls_assoc` `AssociationTable::with_connection_id_len`, `candidates` and `confirm_address`: a
  record with a CID is looked up by it, and the address an association sends to changes only for an authentic, newer record and after
  the caller's proof. Not built: the encrypt-then-MAC form of the CID MAC
  (an open row of `ROADMAP.md`). There is no third-party peer to test against (`docs/notes/dtls12-cid.md`).
* `certificate_authorities` in the TLS 1.3 ClientHello (`ClientExtension::CertificateAuthorities`,
  `Config::with_certificate_authorities`, `ConfigBuilder::certificate_authorities`), read by the server and used by
  `NameSelector` through `ServerCredential::issuers`; and `supported_groups` in a TLS 1.3 server's EncryptedExtensions
  (`ServerExtension::SupportedGroups`, off by default) with `server_supported_groups` on the clients. Both are opt-in, so
  existing configurations send the same octets.
* `tlskit roots PATH... [--system-roots]` lists the trust anchors a source holds and checks that every entry is a
  certificate: a PEM bundle, one DER certificate, or a directory of such files; `--system-roots` reads the documented bundle
  or directory of Linux (the Debian locations), FreeBSD, OpenBSD and NetBSD, or what `SSL_CERT_FILE` and `SSL_CERT_DIR` name,
  and says which. Loading fails closed with a reason code (`roots_missing`, `roots_unreadable`, `roots_empty`,
  `roots_not_a_certificate`, `roots_too_large`, `roots_unavailable`, `roots_no_system_source`). **It validates nothing.**
  `connect --roots PATH` and `connect --system-roots` exist only to be refused (exit 2, no connection): validating a chain
  waits for the owner's decision D26 about depending on `certpath`. `docs/notes/cli-trust-roots.md`.
* `tls13_server::PostHandshakeAuthOutcome` (`Pending`, `Authenticated`, `Declined`, non-exhaustive) and
  `ServerHandshake::post_handshake_auth_outcome(context)`: how one post-handshake CertificateRequest was answered.
  The enum is re-exported as `tls13::PostHandshakeAuthOutcome`, beside `tls13::ServerHandshake`.
* `tls13::Handshake::peer_record_size_limit`: the `record_size_limit` (RFC 8449) the server answered, checked. `tls13::Client`
  applies it to what it sends; a caller with its own record layer passes it to `Tls13Sender::set_record_size_limit`.
* A TLS 1.3 client generates an ML-KEM key pair when the group's share is first needed, not for every configured ML-KEM
  group at construction: a group whose share is not sent costs nothing unless a HelloRetryRequest selects it. The
  secrets the caller supplies and the octets on the wire are unchanged.
* `dtls13_assoc`: `AssociationTable::remove`, `UNSENT_LIMIT`, and `Peer::is_stateless` and `Peer::holds_partial_hello`
  (both with a default, so an existing `Peer` implementation still compiles and is kept by the table as before).
* Certificate entry extensions reach the Authenticator (TLS 1.3 and DTLS 1.3), with no typed SCT or delegated
  credential support. Three new `Authenticator` methods, each with a default, so an existing implementation still
  compiles and behaves as before: `on_server_certificate_extensions`, `certificate_request_extensions` (what a server
  adds to its `CertificateRequest`, none by default) and `on_client_certificate_extensions`; the new struct
  `auth::CertificateEntryExtensions`; and `client_certificate_entry_extensions` on `tls13_server::ServerHandshake` and
  `dtls13_server::Server` (the client's `certificate_entry_extensions` was already there). A TLS 1.3 server and a DTLS
  1.3 client now answer a listed extension that does not belong in a Certificate entry (`key_share`, say) with
  `illegal_parameter` instead of `unsupported_extension` (RFC 9846 section 4.3).

### Fixed

* `TcpDriver::into_engine` and `UdpDriver::into_engine` lost application data that arrived with the peer's last
  handshake flight: the driver had taken every event out of the engine and dropped those it had not delivered. A driver
  now takes an event only when it is about to hand it out, so the rest is still in the engine's `poll_event`. No API
  change. 0.1.1 and 0.2.0 have the defect.

### Performance

No API change and the same octets on the wire (`docs/notes/perf.md`, "The record paths"; `tests/perf_diff.rs`).

* The TLS 1.0 to 1.2 and DTLS 1.2 record writers seal straight into the output buffer, without a temporary buffer per
  record and per write; the TLS 1.3 writer reserves a write's space once instead of growing the buffer record by record.
* `tls::Client::take_output` and `tls::Server::take_output` hand over the engine's buffer instead of copying it, and
  `take_flight` does so when one flight is queued.
* Many writes before the output is taken are no longer quadratic in the number of writes (TLS 1.0 to 1.3 clients).
* A TLS 1.2 client drops its copy of the handshake messages, certificates included, once established (the server
  already did; so for DTLS 1.2, which drives these engines).

### Tooling

* The library code of every crate, and the command line's binary, warns on Clippy's `unwrap_used`, `expect_used` and
  `panic` (CI denies warnings). It held none of them, so no code changed. Tests and examples are not covered.
* `ci.yml` has an `interop` job that runs `tlskit-cli/tests/interop.rs` against the runner's `openssl` over loopback
  (`ROADMAP.md` D39). The library's `tls::Server` was also run once by hand against `openssl s_client`, TLS 1.3 and
  1.2, with an ECDSA P-256 key and resumption off (`docs/notes/interop.md`).

### Documentation

* `tlskit::guide`, a public module that holds no item: the usage guide (`docs/usage.md`) as rendered documentation, so
  that docs.rs shows it. Its code blocks are doctests, as before. Not a break. The crate documentation gains a quick
  start, and its references to files of the repository are links.
* docs.rs builds `tlskit` with the feature `pki` (`[package.metadata.docs.rs]`, `all-features`), and `spki` and `pin` say there which
  feature they need. Nothing changes for a build.
* The example of `tlskit::auth` verifies the handshake signature; the one in 0.1.0 and 0.2.0 pinned a certificate by its octets
  and returned `Accept` without that check, which a caller must not copy.
* The examples of `tlskit::auth` and of the guide sign through `signer::EcdsaSigner` (RFC 6979 nonces); they no longer
  show a hand-written signer with a constant ECDSA nonce. The guide's section on non-blocking code says what a DTLS
  caller does where a stream caller calls `transport_closed()` (the DTLS engines have no such call).

## 0.2.0 (2026-12-21)

Compared with 0.1.0 (published 2026-12-05). `ROADMAP.md` names the test behind each behaviour; `docs/sources.md` cites the
specifications. Several of them are Internet-Drafts (the ML-KEM and ML-DSA uses in TLS, the CNSA 2.0 profile) and may change.

### Security

These are defects of 0.1.0, fixed here.

* A TLS 1.2 (and opt-in TLS 1.0/1.1) client queued a `no_renegotiation` alert for every `HelloRequest` of a handshake,
  so a server that had not authenticated could make it queue output without end. Only the first one of a handshake is
  answered now.
* `tlskit_io::tcp::TcpDriver` wrote with a fixed 30 s timeout whatever `timeout` the caller gave `handshake`, `recv` or
  `next_event`. Writes now end by the same deadline.
* A full single-use ticket ledger forgot its oldest entry, so a recorded 0-RTT ClientHello could be accepted a second time. A
  full ledger now refuses.
* The 0-RTT replay store dropped an entry one tick before the last instant a replay could still look fresh.
* The clients accepted an ALPN answer naming a protocol they had not offered. They now abort.
* `tlskit connect` printed the peer's ALPN protocol without escaping control characters.
* The DTLS 1.2 server took an unprotected fatal alert after the handshake, during the hold after its last flight, and
  ended the association: anyone who could send from the client's address could close it. Unprotected alerts are now
  dropped once the peer's Finished has verified.

### Breaking changes

`tlskit`, accepting a peer needs proof of its signature (D34):

| Was (0.2.0) | Is | What a caller does |
|---|---|---|
| `Verdict::Accept` | `Verdict::Accept(Proof)` | keep what `sigverify::verify` returns and accept with it; code that verifies elsewhere says so with `Proof::dangerously_assume_signature_verified()` |
| `sigverify::verify`, `verify_with_policy` return `Result<(), Error>` | return `Result<Proof, Error>` | `.map(drop)` where only success matters |
| `Verdict: Copy` | `Verdict: Clone` only | clone it |
| `Authenticator::on_certificate_status`, `on_server_certificate_extensions`, `on_client_certificate_extensions` return `Verdict` | return `Result<(), Alert>` | `Ok(())` for `Accept`, `Err(alert)` for `Reject(alert)`; `Defer` (which was `internal_error`) is gone |
| `resolve_authentication(Verdict::Accept)` | takes `Accept(proof)` for the deferred signature | keep the proof of the call that deferred |
| an `Accept` for any signature | the engine refuses (`internal_error`) a proof for other content, or for a key that is not in the leaf (or `SubjectPublicKeyInfo`) | take the key from the peer's certificate; a delegated credential's key is not in it and needs the opt-out |

`tlskit-cli`: `certs::LeafCheck::Verified` is `Verified(Proof)`.

**The primitives are now `cryptokit`'s**, the first-party crate `tlskit` depends on. Every module path of 0.1.0 still
resolves (`tlskit::aes`, `tlskit::hkdf::expand`, `tlskit::tls::Random` and the rest), but the error type does not:

* The public functions of `aead`, `bignum`, `cbc`, `chacha`, `ecdsa`, `ffdhe`, `gcm`, `hkdf` (`extract`, `expand`),
  `lms`, `p256`, `p384`, `p521`, `rsa`, `x25519` and `xmss`, and the `Aead` trait, return `cryptokit::Error`, not
  `tlskit::Error`. `?` still converts it (`From<cryptokit::Error> for tlskit::Error`); code that names the type, such
  as a `match` on the result, an `Aead` implementation or a callback's return type, has to change.
* The closure `mldsa`'s signing takes for randomness returns `cryptokit::Result`.

New public fields on structs that are not `non_exhaustive` (a struct literal that lists every field no longer compiles):

| Crate | Struct | Fields |
|---|---|---|
| `tlskit` | `auth::ClientCredential` | `chain_signature_schemes`, `raw_public_key` |
| `tlskit` | `dtls_server::Config` | `min_pmtu` |
| `tlskit` | `tls::ConfigBuilder` | `certificate_signature_schemes`, `client_certificate_types`, `external_psks_with_certificate`, `request_certificate_status`, `server_certificate_types` |
| `tlskit` | `tls10::Offered` | `alpn` |
| `tlskit` | `tls12::Config` | `alpn`, `request_certificate_status` |
| `tlskit` | `tls12::Offered` | `alpn`, `status_request` |
| `tlskit` | `tls12_server::Credential` | `ocsp_response` |
| `tlskit` | `tls12_server::ServerConfig` | `require_server_name` |
| `tlskit` | `tls13::Config` | `client_certificate_types`, `server_certificate_types`, `signature_algorithms_cert` |
| `tlskit` | `tls13::ExtraSecrets` | `kem_secrets` |
| `tlskit` | `tls13_resume::PskConfig` | `with_certificate` |
| `tlskit` | `tls13_server::ServerConfig` | `client_certificate_types`, `unrecognized_name` |

New variants of enums that are not `non_exhaustive` (an exhaustive `match` needs new arms):

| Crate | Enum | Variants |
|---|---|---|
| `tlskit` | `dtls13::ContentType13` | `ReturnRoutabilityCheck` |
| `tlskit` | `sigverify::PublicKeyMaterial` | `MlDsa` |
| `tlskit` | `tls::ConfigError` | `ExternalPsk` |
| `tlskit` | `tls::Event`, `tls12::Event`, `tls13_client::Event` | `CertificateStatus` |
| `tlskit` | `tls13::ClientExtension` | `ClientCertificateType`, `ServerCertificateType`, `SignatureAlgorithmsCert`, `StatusRequest` |
| `tlskit-pki` | `key::Curve` | `P521` |
| `tlskit-pki` | `key::PrivateKey` | `MlDsa`, `P521`, `RsaPss` |
| `tlskit-pki` | `spki::PublicKey` | `MlDsa`, `RsaPss` |

### Added

* An interoperability test with the system's `openssl` over loopback, both ways, TLS 1.2 and 1.3
  (`tlskit-cli/tests/interop.rs`); it runs only when `TLSKIT_INTEROP` is set.
* A weekly scheduled workflow (`platforms.yml`) runs `cargo test --workspace` on Windows and macOS.
* `tlskit` has a feature `pki`, off by default: the modules `tlskit::spki` (a certificate's public key, SHA-256
  fingerprints and pins) and `tlskit::pin`, and the optional first-party dependency `x509kit`. `tlskit-pki` turns it on
  and re-exports both; its `spki` functions keep their signatures and error type. **Releasing it needs an `x509kit`
  newer than 0.1.0 on crates.io** (`docs/notes/packaging.md`).
* `tlskit::pin` (also `tlskit_pki::pin`): `SpkiPin` (read from `spki-sha256:<hex>` or base64) and `SpkiPinAuthenticator`, a ready-made
  `Authenticator` that accepts a server (or, on a server, a client) only when the SHA-256 of the leaf's
  `SubjectPublicKeyInfo` is a configured pin and the handshake signature verifies under that key. It checks no name,
  validity date, revocation or chain. `tlskit connect --pin spki-sha256:` reads and matches pins through it.
* Legacy TLS 1.0 and 1.1 (still opt-in): resumption by session id, client certificates and keying material exporters.
  `tls10::Config` gains `certificate_request` and `tls10_server::ServerConfig` gains `client_auth` and
  `resume_without_extended_master_secret`, so struct literals of either need the new fields.
* DTLS 1.2: `set_pmtu` on the running client and server, the server's record-size back-off, and `dtls_assoc`, the
  association table of RFC 6347 section 4.2.8.
* DTLS 1.3 handshake engines, client and server (0.1.0 had the record layer only): cookie exchange, `KeyUpdate`, PSKs,
  resumption, 0-RTT, client certificates, Connection IDs, the return routability check, and the dual-stack DTLS 1.2 / 1.3 pair.
* DTLS 1.3: the keying material exporter (and `exporter::Tls13Exporter::new_dtls13`), the loss shortcut and idle timer
  reset of RFC 9147 section 5.8, and `dtls13_assoc::PeerAddress`, the peer address update rule of RFC 9146 section 6.
* ML-KEM (FIPS 203) and ML-DSA (FIPS 204), and their use in TLS 1.3 and DTLS 1.3, including the hybrid groups of RFC 10024.
* CNSA 2.0 presets for TLS and DTLS 1.3, client and server; `--cnsa2` on `connect` and `listen`.
* External PSKs together with certificates (RFC 9973); `--external-psk-file`.
* SHA-3 and SHAKE (FIPS 202); LMS, HSS, XMSS and XMSS^MT, verification and signing behind a `StateStore`.
* Raw public keys (RFC 7250), OCSP stapling, `signature_algorithms_cert`, several server credentials chosen by
  `server_name`, ALPN offering in the TLS 1.2 and DTLS 1.2 clients, a test-peer server for TLS 1.3 and TLS 1.2 together.
* P-521 and RSASSA-PSS keys in `tlskit-pki` and `tlskit-cli`, and ML-DSA keys.
