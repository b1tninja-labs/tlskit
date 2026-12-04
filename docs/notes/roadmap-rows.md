# The matrix check

`tests/roadmap_rows.rs` reads the table in `ROADMAP.md` and fails when a row and the test suite disagree. It is
modelled on `rdpkit`'s check of the same name.

Rules it enforces: every row has status `[ok]` or `[open]`; every test cell names `module::test_name` with a
`tests/<module>.rs` holding `fn test_name`; an `[open]` row's first test is `#[ignore = "not implemented ..."]`; an
`[ok]` row's tests are live; a test is named by one row; every `src/`, `docs/` or `tests/` path in backticks in an
Anchor cell exists; every ignored test under `tests/` is the first test of some open row (no orphan stubs).

Differences from `rdpkit`'s file: the row id is the first 80 normalised characters of the Obligation, without the
six-digit SHA-1 suffix `projecthub` appends, because this crate has no SHA-1 until its `hash` module lands (it must not
borrow one: no dependency). Once `hash` is built the check may adopt the full `projecthub` rule.

`KNOWN` lists accepted mismatches. It is empty; a stale entry fails the test too.
