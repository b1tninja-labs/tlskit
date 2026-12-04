# tlskit

A native, sans-I/O TLS and DTLS library in Rust: the caller moves octets, supplies the time and the randomness, and
decides trust through an `Authenticator` it implements. The crate is `no_std` with `alloc`, forbids `unsafe`, and has no
dependency of any kind (a test checks the manifest). It parses no X.509.

## Status

Not usable as a TLS library yet. Built and tested: the primitives (`hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `ct`,
`aes`, `cbc`, `gcm`, `chacha`, `aead`, `bignum`, `rsa` verify, `x25519`, `p256`, `p384`, `ecdsa`) and the support
modules `wire` (bounds-checked reader and writer), `error` and `auth`. `record`, `tls12`, `tls13` and `dtls` are
placeholders. `ROADMAP.md` lists every obligation with its test and whether it is `[ok]` or `[open]`; `PLAN.md` holds
the design.

The crate is not published (`publish = false`).

## Develop

Run from this directory; all must pass:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

Also checked in CI:

    cargo +1.85 build && cargo +1.85 test                  # minimum supported Rust version
    cargo build --lib --target thumbv7em-none-eabi         # no operating system, so no `std`
    cargo test --release --test ec_x25519 rfc7748_5_2_iterated_1000000   # skipped in debug builds

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing and the rules: `CONTRIBUTING.md` and
`AGENTS.md`.
