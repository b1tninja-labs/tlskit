# tlskit

A native, sans-I/O TLS and DTLS library in Rust: the caller moves octets, supplies the time and the randomness, and
decides trust through an `Authenticator` it implements. The core crate is `no_std` with `alloc`, forbids `unsafe`, and has no
dependency of any kind (a test checks the manifest). It sits in a Cargo workspace with first-party member crates for the operating
system entropy, a clock and blocking socket drivers (`tlskit-io`), the adapter over the first-party `pemkit` and `x509kit` (`tlskit-pki`: private keys, certificate keys, pins, a display summary) and a command line (`tlskit-cli`); none has a third-party dependency. The core parses no X.509. The member crates need sibling checkouts of `pemkit` and `x509kit` beside this repository, and `berkit` too because their manifests name it (`docs/notes/workspace.md`).

## Status

`ROADMAP.md` is the authority: every obligation with its test and whether it is `[ok]` or `[open]`. This section
summarises it; if they disagree, the matrix is right.

**Built and tested**

- Clients: TLS 1.3 (`tls13`), TLS 1.2 with ECDHE and AEAD suites, CBC-HMAC opt-in (`tls12`, `tls12_msg`), and one front
  end that offers both and continues as the server chooses (`tls`). Session resumption in both engines (`resume`), the
  keying material exporter and channel bindings (`exporter`), KeyUpdate, HelloRetryRequest, the extended main secret
  policy, deferred authentication verdicts, one-record-per-write, and the RFC 8448 traces byte for byte.
- Record layer for TLS 1.2, TLS 1.3 and DTLS 1.2 records with a replay window (`record`).
- Primitives: `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `ct`, `aes`, `cbc`, `gcm`, `chacha`, `aead`, `bignum`,
  `rsa` (verify; PKCS#1 v1.5 encryption and decryption only for the flagged RSA key exchange), `x25519`, `ffdhe`, `p256`, `p384`, `p521`,
  `ecdsa`, and `sigverify` (the signature check an `Authenticator` calls). Support: `wire`, `error`, `auth`.
- Server roles, as **test peers** and not hardened for internet exposure: `tls13_server`, `tls12_server`, with resumption (`tls13_server_resume`, `tls12_server_resume`).
- **Deprecated, opt-in only:** a TLS 1.0 and TLS 1.1 client (`tls10`, with `md5`; RFC 8996 says MUST NOT be used, decision D12) that no default path reaches: `tls::Config::legacy_tls` is `Refused` unless the caller opts in, and a connection that does negotiate one reports `Event::LegacyProtocol` first. Its test-peer server is `tls10_server`.
- DTLS 1.2 client (`dtls`): one datagram in, datagrams out, the caller's clock on every call, retransmission by
  deadline, over its parts `dtls_frag` (handshake framing and reassembly), `dtls_cookie` (the cookie exchange) and
  `dtls_timer` (the retransmission state machine, clock-free). AEAD ECDHE suites only; no resumption.

**Not built yet** (open rows)

- The DTLS 1.2 server, and the DTLS loopback of the crate's own client against it over a lossy channel.
- The DTLS loopback row in `tests/loopback.rs` (a stub); the TLS 1.3 and TLS 1.2 loopback rows, with server-side resumption, are built.
- M8 and M9 leftovers: the written side-channel review, the secret-operation timing evidence, mutation sweeps of the
  DTLS client and the server engines, the three M9 DTLS rows (a 1132-octet datagram limit, caller timer settings,
  datagram-shaped output), per-connection resumption switch-off in the `tls` front end, and the rejection row of
  `auth`.

**Not provided, by design:** X.509 (certificate parsing and validation belong to the caller's `Authenticator`), I/O,
randomness, a clock, renegotiation, TLS 1.0 and 1.1, DTLS 1.0 and 1.3 (0-RTT early data and externally provisioned PSKs are built and off unless the caller opts in, `docs/notes/psk-early.md`). Interoperability was checked once, by hand, on loopback against OpenSSL 3.5, Python's ssl, Windows Schannel (.NET `SslStream`) and curl (`docs/notes/interop.md`); that harness is not part of the test suite, which still tests against the specifications and against itself.

`docs/usage.md` shows how to drive a client, with examples that `cargo test` compiles and runs. `PLAN.md` holds the
design and the ladder, `docs/layout.md` the module map and the notes list, `docs/integration.md` what `rdpkit` asks of
the library.

The crate is not published (`publish = false`).

## Command line

`cargo build --workspace` builds `tlskit` (workspace member `tlskit-cli`): `connect`, `listen`, `dtls connect|listen`, `probe`,
`inspect` and `cert`, with a readable report, `--json`, pinned or `--insecure` trust (no trust store yet), `--keylog`,
`--session-file`, and fixed exit codes. See `docs/usage.md` section 10 and `docs/notes/cli.md`.

## Modules

| Layer | Modules |
|---|---|
| Hashes and MACs | `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `md5` (TLS 1.0 and 1.1 only) |
| Symmetric ciphers | `aes`, `cbc`, `gcm`, `chacha`, `aead` |
| Public key | `bignum`, `rsa`, `x25519`, `ffdhe`, `p256`, `p384`, `p521`, `ecdsa`, `sigverify` |
| Support | `ct`, `error`, `wire` |
| Record layer | `record` |
| Client front end | `tls` |
| Handshake engines | `tls13`, `tls12`, `tls12_msg`, `tls10` (deprecated TLS 1.0 and 1.1 client, opt-in) |
| Server test peers | `tls13_server`, `tls12_server`, `tls13_server_resume`, `tls12_server_resume`, `dtls_server`, `tls10_server`, `signer` |
| DTLS 1.2 | `dtls` (client), `dtls_server` (test peer), `dtls_frag`, `dtls_cookie`, `dtls_timer` |
| DTLS 1.3 | `dtls13` (record layer only) |
| Policy and extras | `auth`, `resume`, `exporter` |

## Develop

Run from this directory; all must pass:

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace                                 # includes the doctests of docs/usage.md
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo build --workspace

Also checked in CI:

    cargo +1.85 build --workspace && cargo +1.85 test --workspace   # minimum supported Rust version
    cargo build -p tlskit --lib --target thumbv7em-none-eabi        # the core, with no operating system, so no `std`
    cargo test --release --test ec_x25519 rfc7748_5_2_iterated_1000000   # skipped in debug builds

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing and the rules: `CONTRIBUTING.md` and
`AGENTS.md`.
