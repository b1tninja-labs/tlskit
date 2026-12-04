# tlskit

A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no third-party dependency.

Status: spine only. `Error` and `Alert` exist; no cryptography or protocol is built. See `PLAN.md` and `ROADMAP.md`.

## Use

    cargo add tlskit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
