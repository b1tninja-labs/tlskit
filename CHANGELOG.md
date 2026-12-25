# Changelog

The four crates of this repository (`tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli`) share one version number.

**0.1.1 was published on 2026-12-19** (tag `v0.1.1`, built from the branch `release-0.1`; its changelog is on that branch).
It is 0.1.0 plus security fixes only, no API change, each a backport of a fix listed under Security of 0.2.0 below. 0.1.1
already carries: the `HelloRequest` fix, the `TcpDriver` write-deadline fix, the ticket-ledger and 0-RTT replay-store fixes,
the TLS 1.3 client's ALPN check, the escaping of the ALPN protocol in `tlskit connect`, the DTLS 1.2 unprotected-alert fix, and
the hardening of the TLS 1.2 and TLS 1.3 server engines. It does **not** carry the ALPN check of the TLS 1.2, DTLS 1.2 and
TLS 1.0/1.1 clients (it needs a new public field of `tls12::Offered`) nor the hardening of `tls::Server` and the DTLS 1.3
engines (0.1.0 has neither); those are in 0.2.0 only. `main` is still 0.2.0, unreleased.

## 0.2.0 (not yet released)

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
* `tls13::Secret` had a derived `==` that stopped at the first octet that differed. It now compares through `ct::eq`
  (the trait impls are the same: `PartialEq` and `Eq`). No engine used the derived comparison.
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
  and no extensions field when it has nothing to answer. No API change.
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
  later one. (The DTLS 1.3 engines, new in 0.2.0, follow the same rule for a repeated hello and for an `ACK` that names
  nothing new, take a plaintext `ACK` of a ClientHello as a hint that does not stop its timer (a declared departure from RFC 9147 section 7.2 paragraph 1, open owner decision D28), accept a `KeyUpdate`
  only under the newest receive keys, and count `RequestConnectionId` messages since their last answer instead of for
  the life of the association.)

The DTLS 1.3 server engines are not in 0.1.x; these are defects of `main` found by the audit of 2026-12, fixed before 0.2.0.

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
* `dtls13_server::Server` behind an `AssociationTable`: since the table drops the engine that sent a HelloRetryRequest,
  the ServerHello of the next engine reused its record number (epoch 0, sequence 0). A client that refuses a repeated
  record number dropped the first ServerHello, and an ACK for the HelloRetryRequest's record counted for the
  ServerHello. **Wire change:** a HelloRetryRequest and the alert for a cookie that does not verify now carry the record
  sequence number of the ClientHello record they answer, and the flight after a verified cookie starts at the number
  of the second ClientHello's record (HelloRetryRequest in record 0 and ServerHello in record 1 for a client that
  numbers from 0, as before for one engine without retransmissions).
* `dtls13_assoc::AssociationTable`, full: a ClientHello with a valid cookie was processed to the end (key exchange,
  signature, a single-use ticket spent) and then thrown away for want of a place. A full table that can give no place
  up now refuses every ClientHello but a whole first one without a cookie before it makes an engine.
* `dtls_dual::Server`: a forged ClientHello fragment kept the genuine ClientHello out of a server that had not chosen
  its version (the buffer now starts again, as in `dtls13_server`), and in an `AssociationTable` every ClientHello held
  a place for good (it now implements `Peer::is_stateless` and `Peer::holds_partial_hello`). Still open: without a
  table, the first whole ClientHello fixes the version, proven address or not.

### Breaking changes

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
| `tlskit` | `dtls::Config` | `connection_id` |
| `tlskit` | `dtls_server::Config` | `connection_id`, `min_pmtu` |
| `tlskit` | `tls::ConfigBuilder` | `certificate_authorities`, `certificate_signature_schemes`, `client_certificate_types`, `external_psks_with_certificate`, `request_certificate_status`, `server_certificate_types` |
| `tlskit` | `tls10::Offered` | `alpn` |
| `tlskit` | `tls12::Config` | `alpn`, `request_certificate_status` |
| `tlskit` | `tls12::Offered` | `alpn`, `status_request` |
| `tlskit` | `tls12_server::Credential` | `ocsp_response` |
| `tlskit` | `tls12_server::ServerConfig` | `require_server_name` |
| `tlskit` | `tls13::Config` | `client_certificate_types`, `server_certificate_types`, `signature_algorithms_cert` |
| `tlskit` | `tls13::ExtraSecrets` | `kem_secrets` |
| `tlskit` | `tls13_resume::PskConfig` | `with_certificate` |
| `tlskit` | `tls13_server::CredentialInfo` | `issuers` |
| `tlskit` | `tls13_server::CredentialRequest` | `certificate_authorities` |
| `tlskit` | `tls13_server::ServerConfig` | `client_certificate_types`, `unrecognized_name` |
| `tlskit` | `tls13_server::ServerCredential` | `issuers` |
| `tlskit-cli` | `common::ClientSettings` | `cnsa2`, `external_psk`, `ocsp` |
| `tlskit-cli` | `trust::AuthRecord` | `ocsp` |

New variants of enums that are not `non_exhaustive` (an exhaustive `match` needs new arms):

| Crate | Enum | Variants |
|---|---|---|
| `tlskit` | `dtls13::ContentType13` | `ReturnRoutabilityCheck` |
| `tlskit` | `dtls13_assoc::Delivery` | `Ignored`, `Stateless` |
| `tlskit` | `sigverify::PublicKeyMaterial` | `MlDsa` |
| `tlskit` | `tls::ConfigError` | `ExternalPsk` |
| `tlskit` | `tls::Event`, `tls12::Event`, `tls13_client::Event` | `CertificateStatus` |
| `tlskit` | `tls13::ClientExtension` | `CertificateAuthorities`, `ClientCertificateType`, `ServerCertificateType`, `SignatureAlgorithmsCert`, `StatusRequest` |
| `tlskit` | `tls13_server::ServerExtension` | `SupportedGroups` |
| `tlskit-pki` | `key::Curve` | `P521` |
| `tlskit-pki` | `key::PrivateKey` | `MlDsa`, `P521`, `RsaPss` |
| `tlskit-pki` | `spki::PublicKey` | `MlDsa`, `RsaPss` |

Also: the trait `tlskit_cli::connect::View` has a new required method, `external_psk`.
* `tls13::ServerHandshake::client_certificates()` is empty until the client's Finished verified (it used to return the
  chain from the Certificate message on), and `client_certificates()`, `client_authenticated()` and
  `client_signature_scheme()` are cleared when the connection fails, a fatal alert from the peer
  (`receive_alert`) included.
* `tls13::ServerExtension::Raw` with type 28 (`record_size_limit`) is refused with `Error::Invalid` unless its body is
  `0x4001`, and is then sent only to a client whose own limit is at least 2^14 + 1: RFC 8449 is not built, and an answer
  would bind the server to a limit it does not apply.
  With that entry configured a ClientHello whose `record_size_limit` is below 64 is now refused with
  `illegal_parameter` and one whose body is not two octets with `decode_error` (RFC 8449 section 4). The limit `0x4001`
  announces is not enforced on the records read: a padded record whose inner plaintext is longer is still accepted
  (an open row of `ROADMAP.md`).

`dtls13_assoc::AssociationTable::handle_datagram` reports differently, with the same signature: a first ClientHello is
`Delivery::Stateless` and leaves no engine (`active` is `None` until the ClientHello whose cookie verifies, which is
`Delivery::Existing` for a new address and `Delivery::Challenger` beside an association), a datagram without a
ClientHello from an unknown address is `Delivery::Ignored` (it was `Existing`, with an engine made for it), and `make`
now runs once per ClientHello of a cookie exchange, so every engine of an address needs the same cookie secret.

Behaviour of `tls13::Client` and `tls13::Handshake` (the hardening of the TLS 1.3 client, `tests/client_hardening13.rs`):

* `tls13::ClientExtension::Raw` with type 28 (`record_size_limit`) is `Error::Unsupported` unless its body is
  `[0x40, 0x01]` (2^14 + 1). A server's answer below 64 or above 2^14 + 1 ends the handshake with `illegal_parameter`.
  So does an answer that holds both `record_size_limit` and `max_fragment_length` (RFC 8449 section 5). Not yet done:
  a received record is not held to 2^14 + 1 octets with its padding counted (`ROADMAP.md`, the open row).
* `tls13::Handshake::close` (and `tls13::Client::close`) before the handshake has completed ends it: every later
  `handle_message` is `unexpected_message` with nothing queued, and the secrets are dropped.
* `tls13::Client` no longer queues the answer to a server's `KeyUpdate` request inside `handle_input`: it is written
  by the next `send_application_data` or `key_update`, or by `take_output`, or by `take_flight` when no other flight
  is queued. A caller that reads the output only through those calls sees the same octets, once per run of requests.
* After `Client::close`, `Client::abort_with_alert` and locally detected errors end the connection without writing an
  alert and without `Event::AlertSent`.

**MD5 and SHA-1 are out of the TLS 1.2 server's handshake signatures** (RFC 9155; no signature of a public item changes,
the behaviour does). A caller's `tls12_server::Signer` that lists `rsa_pkcs1_sha1` (0x0201), `ecdsa_sha1` (0x0203) or an MD5
pair is never asked for one, and a ClientHello without `signature_algorithms` no longer gets an ECDHE suite from such a
signer: it ends with `handshake_failure` (as it always did with the signers of `tlskit::signer`, which list no such pair).
MD5 and SHA-1 pairs in `ClientAuthConfig::signature_algorithms` are left out of a TLS 1.2 `CertificateRequest`, a
`CertificateVerify` that carries one is `illegal_parameter` before the `Authenticator` is asked, and
`tls12_server::ServerHandshake::new` refuses a list that holds nothing else. There is no switch to bring them back.

### Added

* `dtls13_assoc`: `AssociationTable::remove`, `UNSENT_LIMIT`, and `Peer::is_stateless` and `Peer::holds_partial_hello`
  (both with a default, so an existing `Peer` implementation still compiles and is kept by the table as before).
* `dtls13::Dtls13Receiver` keeps keys for the `dtls13::MAX_RECEIVE_EPOCHS` (four) newest epochs only: `install_epoch`
  drops an epoch four or more below the one installed, which no record could name any more.
  `Dtls13Receiver::installed_epochs` counts them. A caller that installed epochs further apart and read `window` or
  `forgery_count` of the old one now gets `None`.
* `tlskit::guide`, a public module that holds no item: the usage guide (`docs/usage.md`) as rendered documentation, so
  that docs.rs shows it. Its code blocks are doctests, as before. Not a break. The crate documentation gains a quick
  start, and its references to files of the repository are links.
* docs.rs builds `tlskit` with the feature `pki` (`[package.metadata.docs.rs]`, `all-features`), and `spki` and `pin` say there which
  feature they need. Nothing changes for a build.
* The example of `tlskit::auth` verifies the handshake signature; the one in 0.1.0 pinned a certificate by its octets
  and returned `Accept` without that check, which a caller must not copy.
* The examples of `tlskit::auth` and of the guide sign through `signer::EcdsaSigner` (RFC 6979 nonces); they no longer
  show a hand-written signer with a constant ECDSA nonce. The guide's section on non-blocking code says what a DTLS
  caller does where a stream caller calls `transport_closed()` (the DTLS engines have no such call).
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
* DTLS 1.2 Connection IDs (RFC 9146), opt-in: `dtls::Config::connection_id` and `dtls_server::Config::connection_id` (`None`
  by default, which changes nothing on the wire) offer and answer the `connection_id` extension; from epoch 1 on, in a direction
  whose CID is not empty, records are `tls12_cid` records with the CID in the header and in the AEAD additional data (the CBC MAC
  form of section 5.1 is built in the record layer, which the AEAD-only engines do not reach). `Client::connection_ids`,
  `Server::connection_ids`, `received_newest_record`, `DtlsSender::set_connection_id` and `set_cid_padding`,
  `DtlsReceiver::set_connection_id` and `received_newest_record`, the new `DiscardReason::WrongConnectionId` and
  `ConnectionIdMismatch`, and in `dtls_assoc` `AssociationTable::with_connection_id_len`, `candidates` and `confirm_address`: a
  record with a CID is looked up by it, and the address an association sends to changes only for an authentic, newer record and after
  the caller's proof. Not built: the return routability check of RFC 9853 for DTLS 1.2 and the encrypt-then-MAC form of the CID MAC
  (open rows of `ROADMAP.md`). There is no third-party peer to test against (`docs/notes/dtls12-cid.md`).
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
* `certificate_authorities` in the TLS 1.3 ClientHello (`ClientExtension::CertificateAuthorities`,
  `Config::with_certificate_authorities`, `ConfigBuilder::certificate_authorities`), read by the server and used by
  `NameSelector` through `ServerCredential::issuers`; and `supported_groups` in a TLS 1.3 server's EncryptedExtensions
  (`ServerExtension::SupportedGroups`, off by default) with `server_supported_groups` on the clients. Both are opt-in, so
  existing configurations send the same octets.
* `tls13_server::PostHandshakeAuthOutcome` (`Pending`, `Authenticated`, `Declined`, non-exhaustive) and
  `ServerHandshake::post_handshake_auth_outcome(context)`: how one post-handshake CertificateRequest was answered.
* `tls13::Handshake::peer_record_size_limit`: the `record_size_limit` (RFC 8449) the server answered, checked. `tls13::Client`
  applies it to what it sends; a caller with its own record layer passes it, less one, to `Tls13Sender::set_max_fragment`.
* A TLS 1.3 client generates an ML-KEM key pair when the group's share is first needed, not for every configured ML-KEM
  group at construction: a group whose share is not sent costs nothing unless a HelloRetryRequest selects it. The
  secrets the caller supplies and the octets on the wire are unchanged.
