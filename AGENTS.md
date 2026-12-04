# Instructions for coding agents

`tlskit` is a Rust library crate (edition 2024, MSRV 1.85): a native, sans-I/O TLS and DTLS library built from the
published specifications with **no third-party dependency of any kind, dev-dependencies included**. `PLAN.md` is the
design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the
specification spine. This file takes precedence over `D:\code\AGENTS.md` for work in this project. Read
`docs/layout.md` before adding modules.

The crate is a no-I/O core. The caller moves octets, supplies the time and the randomness, and decides trust through
an `Authenticator` it implements. Sockets, timers, clocks, files and certificate parsing stay out of the core.

## Commands

Run from this directory, never from `D:\code`:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo build                  # the no_std build
    cargo +1.85 build            # the MSRV build

`python -m projecthub shells verify --rust D:/code/tlskit` runs the gate set in one pass.

## Invariants

1. **First-party only (owner, 2026-12-04).** `[dependencies]` and `[dev-dependencies]` stay empty. A primitive the crate
   needs is written here, from its specification, with the specification's vectors as tests. A test helper that needs
   `unsafe` has no home here; write the test without it.
2. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`. A row is `[ok]` only
   when the test it names exists and would fail if the behaviour regressed. Tests for unbuilt rows are
   `#[ignore = "not implemented: ..."]` stubs under `tests/`; fill them in, never delete them.
   `tests/roadmap_rows.rs` checks this.
3. **No code point, layout or section number from memory.** Read it through `primarysource` (`rfc_*`, `nist_*`, `itu_*`)
   and cite it in `docs/sources.md` in the same change. A claim you could not read is marked unverified. If a tool does
   not know a document, read the pinned PDF under `D:\reference` with `pdftotext` and say so.
4. **Specification text is not held here.** Cite by reference. Test vectors from a specification's own examples are
   cited by section.
5. **No secret in a log, a `Debug`, a `Display` or an error.** Key, secret, ticket and plaintext types have redacting
   `Debug`. `Error` payloads are `&'static str` and never carry input.
6. **`unsafe` is forbidden** by the lint table; the crate is `no_std` with `alloc`. Do not use `std`.
7. **Secret-dependent work is constant-time** (`ROADMAP.md` D6): no branch or table index on a secret, comparisons
   through `ct`, never `==` on a MAC, tag or Finished value.
8. **Fail closed.** Any decode or verify failure yields an `Error`, a fatal alert to send, and no usable keys.
9. **The name is not cleared to publish.** `publish = false` stays until `ROADMAP.md` D1 is decided.
10. **No third-party peer exists in the dev set.** The traces (RFC 8448), the published vectors and the crate's own
    client and server roles are the evidence. Say so in a note rather than claiming interoperability.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency. Not even for tests.
- `ROADMAP.md` carries the matrix; keep the owner decisions below it as prose, not as table rows.
- Other agents own the module files (`hash`, `hmac`, ...). Add a module with the procedure in `docs/layout.md`, and
  touch another module's file only to fix a failing gate.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
