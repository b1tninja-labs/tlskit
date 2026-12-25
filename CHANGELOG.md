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
* The TLS 1.3 server engine (`tls13::ServerHandshake`, a test peer) reported a client's chain as soon as its Certificate
  parsed. A client already authenticated as A, with a post-handshake request outstanding, could send only a Certificate
  naming B and have `client_certificates()` return B while `client_authenticated()` stayed true, without a
  CertificateVerify. The chain is now reported only after the CertificateVerify was accepted and the Finished verified,
  in the main handshake too, and a connection that failed reports no authenticated client.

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
| `tlskit` | `dtls_server::Config` | `min_pmtu` |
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

### Added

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
* `certificate_authorities` in the TLS 1.3 ClientHello (`ClientExtension::CertificateAuthorities`,
  `Config::with_certificate_authorities`, `ConfigBuilder::certificate_authorities`), read by the server and used by
  `NameSelector` through `ServerCredential::issuers`; and `supported_groups` in a TLS 1.3 server's EncryptedExtensions
  (`ServerExtension::SupportedGroups`, off by default) with `server_supported_groups` on the clients. Both are opt-in, so
  existing configurations send the same octets.
* `tls13_server::PostHandshakeAuthOutcome` (`Pending`, `Authenticated`, `Declined`, non-exhaustive) and
  `ServerHandshake::post_handshake_auth_outcome(context)`: how one post-handshake CertificateRequest was answered.
