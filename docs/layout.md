# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`, `docs/`. There is no helper crate and no dependency.

- Library code lives under `src/`, one flat module per file. `lib.rs` holds the crate documentation (the layering and
  the module map), the module declarations and the re-exports; no code beyond `name()`.
- Integration tests live in `tests/`, one file per module with the same name, and use only the public API. Unit tests
  sit beside the code in `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- `ROADMAP.md` is the obligation matrix, `docs/sources.md` the specification spine, `docs/notes/<module>.md` the
  per-module reading record.

## Modules

Today only `error` exists (private; `Error`, `Alert` and `Result` are re-exported). The rest are planned, and each
owner adds the `pub mod` line with the module.

| Layer | Modules |
|---|---|
| Hashes and MACs | `hash`, `hmac`, `hkdf`, `prf` |
| Symmetric ciphers | `aes`, `gcm`, `chacha` |
| Public key | `bignum`, `rsa` (verify), `x25519`, `p256`, `p384`, `ecdsa` (verify) |
| Support | `ct`, `error` |
| Record layer | `record` (TLS 1.2, TLS 1.3, DTLS 1.2) |
| Handshake engines | `tls12`, `tls13`, `dtls`, `dtls_timer` |
| Policy and extras | `auth`, `resume`, `exporter` |

Dependencies point down the table: an engine may use the record layer and the primitives; a primitive never uses an
engine. `ct` and `error` are used by everything.

## Tests

`tests/<module>.rs` for each module (same name). Cross-cutting files: `tests/traces.rs` (RFC 8448 byte-for-byte),
`tests/loopback.rs` (the crate's own client and server roles over in-memory queues), `tests/robustness.rs` (mutation
sweeps), `tests/roadmap_rows.rs` (`docs/notes/roadmap-rows.md`).

## Notes files

`docs/notes/` is the per-module reading record (what was read, what was not, decisions, open points). One line each,
kept in step with the directory:

- `error.md`: the alert code points and the error type (`error`).
- `tls13.md`: the TLS 1.3 client engine (`tls13`): sources read, decisions, mutation checks.
- `dtls-frag.md`: DTLS 1.2 handshake framing, fragmentation and reassembly (`dtls_frag`).
- `exporter.md`: keying material exporters and channel bindings (`exporter`).
- `dtls-timer.md`: the DTLS 1.2 retransmission state machine (`dtls_timer`).
- `roadmap-rows.md`: the matrix check `tests/roadmap_rows.rs` and the rules it enforces.
- `record.md`: the record layer (TLS 1.2, TLS 1.3, DTLS 1.2): sources read, vectors, the CBC side-channel statement and the API for the handshake engines (`record`).
- `audit-aead.md`: the mutation audit of `aes`, `cbc`, `gcm`, `chacha` and `aead`, mutant to test (`tests/audit_aead.rs`).
- `wycheproof.md`: the Project Wycheproof vectors (`tests/wycheproof.rs`, `tests/data/wycheproof/`): provenance, what was subset, the decision for each `acceptable` case, mutation checks.
- `c2sp-survey-measured.md`: companion to `c2sp-survey.md` with measured sizes and licences; what C2SP publishes (specifications, Wycheproof, CCTV, x509-limbo) and which of it suits a `primarysource` corpus.

## Adding a module

1. **Placeholder commit.** Add `src/<name>.rs` holding only a `//!` line saying it is a placeholder, and the
   `pub mod <name>;` line in `src/lib.rs` (alphabetical), in a commit of their own so parallel work does not collide
   on the declaration.
2. **Matrix row.** The row exists already if the module is in the table above; otherwise add one in the
   `Status | Obligation | Anchor | Test` grammar, `[open]` until the test it names exists and would fail if the
   behaviour regressed.
3. **Ignored stub tests.** Fill in the `#[ignore]` stubs in `tests/<name>.rs`; never delete them.
4. **Notes file.** Write `docs/notes/<name>.md` with a table of what was read and what was not (`Source | Status |
   Facts confirmed`, status `read` or `not read`), the decisions taken and the open points. Cite sections, do not copy
   specification text. Add its line to the list above.
5. **Sources entry.** Add the documents and sections to `docs/sources.md` in the same change.
6. **Crate docs.** Move the module from "planned" to built in `src/lib.rs` and the table above.
7. **Gates.** Run the commands in `AGENTS.md`; `cargo doc` with `-D warnings` and the no_std build must pass.

A `//!` comment at the top of the module names what it implements by section, what it refuses and where its vectors
come from. A module takes no dependency, and no `std`.
