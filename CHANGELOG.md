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
* The TLS 1.2 server (`tls12_server::Server`, and `tls::Server` when it serves TLS 1.2) answered application data that
  arrived after its own `close_notify` with a fatal `unexpected_message` and returned an error, although the client may
  well have sent it before it saw the `close_notify`. Such data is now dropped and the close completes cleanly. A
  handshake message in flight (a ClientHello that asks to renegotiate) is dropped the same way.
* A renewed TLS 1.2 session ticket (`Resumption12::renew_tickets`, off by default) was stamped with the time of the
  renewal, so a client that resumed often enough kept one main secret resumable for ever. A renewed ticket now keeps the
  creation time of its session, and `Resumption12::max_age_secs` counts from the full handshake. Its
  `ticket_lifetime_hint` is at most what is left of that limit, where it used to repeat the configured hint.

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

**MD5 and SHA-1 are out of the TLS 1.2 server's handshake signatures** (RFC 9155; no signature of a public item changes,
the behaviour does). A caller's `tls12_server::Signer` that lists `rsa_pkcs1_sha1` (0x0201), `ecdsa_sha1` (0x0203) or an MD5
pair is never asked for one, and a ClientHello without `signature_algorithms` no longer gets an ECDHE suite from such a
signer: it ends with `handshake_failure` (as it always did with the signers of `tlskit::signer`, which list no such pair).
MD5 and SHA-1 pairs in `ClientAuthConfig::signature_algorithms` are left out of a TLS 1.2 `CertificateRequest`, a
`CertificateVerify` that carries one is `illegal_parameter` before the `Authenticator` is asked, and
`tls12_server::ServerHandshake::new` refuses a list that holds nothing else. There is no switch to bring them back.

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
