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
| `tlskit` | `tls12_server::Credential` | `ocsp_response`, `sct_list` |
| `tlskit` | `tls12_server::ServerConfig` | `require_server_name` |
| `tlskit` | `tls13::Config` | `client_certificate_types`, `server_certificate_types`, `signature_algorithms_cert` |
| `tlskit` | `tls13::ExtraSecrets` | `kem_secrets` |
| `tlskit` | `tls13_resume::PskConfig` | `with_certificate` |
| `tlskit` | `tls13_server::CredentialInfo` | `issuers` |
| `tlskit` | `tls13_server::CredentialRequest` | `certificate_authorities` |
| `tlskit` | `tls13_server::ServerConfig` | `client_certificate_types`, `unrecognized_name` |
| `tlskit` | `tls13_server::ServerCredential` | `issuers`, `sct_list` |
| `tlskit-cli` | `common::ClientSettings` | `cnsa2`, `external_psk`, `ocsp`, `sct` |
| `tlskit-cli` | `observe::Observation` | `detail` |
| `tlskit-cli` | `show::Connection` | `detail` |
| `tlskit-cli` | `trust::AuthRecord` | `ocsp`, `staples` |

New variants of enums that are not `non_exhaustive` (an exhaustive `match` needs new arms):

| Crate | Enum | Variants |
|---|---|---|
| `tlskit` | `dtls13::ContentType13` | `ReturnRoutabilityCheck` |
| `tlskit` | `sigverify::PublicKeyMaterial` | `MlDsa` |
| `tlskit` | `tls::ConfigError` | `ExternalPsk` |
| `tlskit-cli` | `json::Json` | `Int` |
| `tlskit-cli` | `show::Field` | `Detail` |
| `tlskit` | `tls::Event`, `tls12::Event`, `tls13_client::Event` | `CertificateStatus` |
| `tlskit` | `tls13::ClientExtension` | `CertificateAuthorities`, `ClientCertificateType`, `ServerCertificateType`, `SignatureAlgorithmsCert`, `StatusRequest` |
| `tlskit` | `tls13_server::ServerExtension` | `SupportedGroups` |
| `tlskit-pki` | `key::Curve` | `P521` |
| `tlskit-pki` | `key::PrivateKey` | `MlDsa`, `P521`, `RsaPss` |
| `tlskit-pki` | `spki::PublicKey` | `MlDsa`, `RsaPss` |

Also: the trait `tlskit_cli::connect::View` has two new required methods, `external_psk` and `handshake_detail`.

### Added

* `tlskit cert HOST:PORT` looks at a server without a trust decision: one handshake, no application data, then the chain
  (subject, issuer, validity, key, serial, names, the SHA-256 fingerprints of each certificate and of its public key, the
  `--pin` texts) with the version, suite, group and signature scheme, and a first line that says nothing was trusted. The
  handshake signature is still verified against the leaf key, and a failure is exit 1. `cert FILE` is unchanged; the form of
  the argument decides, and `--file` forces a file. In the library, `tlskit_cli::inspect::cert_spec` and `run_cert` moved to
  `tlskit_cli::cert::spec` and `run`.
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
  and the JSON (`address`, `port`, `address_source`) say which address was used. A name's addresses are now tried in turn
  (at most 8) instead of the first only.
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
* `tlskit-cli` escapes the bidirectional formatting characters and the C1 controls in JSON strings (losslessly, as
  `\u202e`) and in every certificate line of the reports, so a name in a certificate cannot reorder or drive a terminal.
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
* `tlskit roots PATH... [--system-roots]` lists the trust anchors a source holds and checks that every entry is a
  certificate: a PEM bundle, one DER certificate, or a directory of such files; `--system-roots` reads the documented bundle
  or directory of Linux (the Debian locations), FreeBSD, OpenBSD and NetBSD, or what `SSL_CERT_FILE` and `SSL_CERT_DIR` name,
  and says which. Loading fails closed with a reason code (`roots_missing`, `roots_unreadable`, `roots_empty`,
  `roots_not_a_certificate`, `roots_too_large`, `roots_unavailable`, `roots_no_system_source`). **It validates nothing.**
  `connect --roots PATH` and `connect --system-roots` exist only to be refused (exit 2, no connection): validating a chain
  waits for the owner's decision D26 about depending on `certpath`. `docs/notes/cli-trust-roots.md`.
