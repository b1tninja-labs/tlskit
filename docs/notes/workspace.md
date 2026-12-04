# The Cargo workspace (branch `workspace`)

Owner decision 2026-12-04: `tlskit` becomes a Cargo workspace of first-party crates so that a command line can exist.
No protocol fact was needed; no `primarysource` document was read for this change.

## Decisions (owner, 2026-12-04)

- (a) The core crate `tlskit` stays `no_std` + `alloc`, `unsafe_code = "forbid"`, with **no dependency**. The workspace
  adds members around it.
- (b) One small isolated `unsafe` module is acceptable only in the sibling crate `tlskit-io`, for the operating-system
  entropy source: `tlskit-io/src/os.rs`.
- (c) No third-party dependency anywhere in the workspace. Path dependencies between our own members are fine.

## Layout, with the least disruption

The root package `tlskit` stays where it is (`src/`, `tests/`, `docs/`, `ROADMAP.md` unchanged), so every path in the
roadmap, the notes and the tests is still valid. The root `Cargo.toml` gains `[workspace]` with
`members = ["tlskit-io", "tlskit-cli", "tlskit-der"]`, `resolver = "2"`, `[workspace.package]` (edition 2024,
rust-version 1.85, license, `publish = false`) and `[workspace.lints]` (the `unsafe_code = "forbid"`, `missing_docs` and
clippy pedantic table). `tlskit-cli` and `tlskit-der` are placeholder crates (a `main.rs` that exits 2, a `lib.rs` with a
doc line) so the agents that build them add code without touching the workspace file.

| Member | Role | Lints |
|---|---|---|
| `tlskit` (root) | the sans-I/O core | `[lints] workspace = true`, `unsafe` forbidden |
| `tlskit-io` | entropy, clock, TCP and UDP drivers (`docs/notes/tlskit-io.md`) | its own copy of the table with `unsafe_code = "deny"`; `os.rs` carries `#![allow(unsafe_code)]` |
| `tlskit-der` | DER and PKCS codecs (placeholder) | inherits |
| `tlskit-cli` | the `tlskit` binary (placeholder) | inherits |

A package cannot both inherit the workspace lints and override one of them, so `tlskit-io` lists the tables itself;
`tests/smoke.rs::lints_are_shared_and_unsafe_stays_in_one_file` keeps the copy in step with the shared table and fails if
any other `.rs` file in the tree contains `unsafe {`, `unsafe fn`, `unsafe impl`, `unsafe extern` or `allow(unsafe_code)`.

## What the guards check (`tests/smoke.rs`)

- `manifest_declares_no_dependencies` (unchanged): the root manifest has no dependency table of any kind.
- `workspace_members_depend_only_on_members_by_path`: every member's dependency entry is a one-line inline table with a
  `path`, none of `version`, `git`, `registry`, `branch`, `tag`, `rev`, `package`, `workspace`, named as a workspace
  member (the core included) whose directory holds the package of that name. `[dependencies.foo]` tables, dotted keys and
  `[workspace.dependencies]` fail.
- `every_crate_directory_is_a_member`: a directory with a `Cargo.toml` that is not in `members` fails, so no crate
  escapes the checks.
- Mutations (2026-12-04, one at a time): `serde = "1"` under `[dependencies]` of `tlskit-cli`: fails;
  `[dev-dependencies] tlskit = { path = "..", version = "0.1" }` in `tlskit-cli`: fails; `[target.x.dependencies] libc`:
  fails; `serde` under the root manifest: fails; `unsafe { }` in `tlskit-cli/src/main.rs`: fails; a stray `tlskit-x/`
  directory with a `Cargo.toml`: fails. A plain `tlskit = { path = ".." }` in `tlskit-cli`: passes, as intended. A path
  to a non-member or a renamed package is also refused by `cargo` itself before the test runs.

## Roadmap checker (`tests/roadmap_rows.rs`)

A test cell may be written `<member>/tests/<module>::name` (for example `tlskit-io/tests/tcp::tls13_engine_client_echo`);
the plain `module::name` still means `tests/<module>.rs` of the core. `test_file` accepts exactly those two shapes (the
member must start with `tlskit-`; no `..`, no deeper path). The orphan-stub check also scans every `tlskit-*/tests/`
directory, and an Anchor path starting `tlskit-` is checked for existence. "Depends on:" may name a path-qualified test;
whether `projecthub sync` accepts that form was **not checked** (sync was not run).

Mutation checks (2026-12-04): the member shape refused (`nope-` for `tlskit-`) fails `test_cells_name_a_file_of_this_crate_or_of_a_member`
and the matrix check; an `#[ignore]`d test in `tlskit-cli/tests/policy.rs` that no open row names is reported as an
orphan stub (and the same orphan passes when the member scan is disabled, so the scan is what finds it); an Anchor
naming `tlskit-io/src/clockx.rs` is reported missing; a Test cell naming `tcp::tls13_engine_client_echoX` is reported as a
missing test.

## CI, MSRV, packaging

- `.github/workflows/ci.yml`: fmt (`--all`), clippy, test, doc, build with `--workspace`; the MSRV job builds and tests the
  workspace on 1.85; the `no_std` job builds the core only (`-p tlskit`, targets `thumbv7em-none-eabi` and
  `x86_64-unknown-none`) and still greps `src` (the core's) for `std::`.
- `Cargo.lock` stays committed (it now lists the four packages, no third-party entry).
- `cargo package --list -p tlskit` (checked with `--allow-dirty`): the member directories are not in the core's package
  (cargo leaves out subdirectories that hold their own `Cargo.toml`); `tests/`, `docs/` and the root files are.
- `cargo test` at the root without `--workspace` runs the core package's tests only (checked: 60-odd result lines, the
  member crates are not among them).
- `cargo fmt --check` without `--all` formats the root package only; the gates say `cargo fmt --all --check`.
- Stable 1.100 prints a `cargo::unused_dependencies` manifest warning for a member that lists a dependency it does not
  use; the placeholders list none.
