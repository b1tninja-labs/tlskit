# Scheduled assurance workflows

Four workflows under `.github/workflows/assurance-*.yml` look for weaknesses the per-change gates in `ci.yml` do not.
They run on a `schedule` and on `workflow_dispatch` only, never on `push` or `pull_request`: each is slow, noisy or
both, and none of them should block a change. Three are report-only by design; the fourth (Miri) and the correctness
half of the release workflow fail when they find something. Every one fails on a tool or build error, so a green run
means the tool ran.

No Cargo dependency is added. The tools below are installed in the CI job with `cargo install --locked` at a pinned
version (or as a rustup component); they never appear in `Cargo.toml`, `smoke.rs` is unaffected, and `[dependencies]`
and `[dev-dependencies]` stay empty.

## Owner approval

Installing a third-party tool in CI is a decision the owner takes per tool. Miri is approved (`ROADMAP.md` D40), as a report:
its workflow is scheduled only and is never a required check, though a diagnostic still fails its own run. The others are open.

| Tool | Where | Pinned version | Approved |
|---|---|---|---|
| `cargo-mutants` | `assurance-mutation.yml` | 27.1.0 (latest stable on crates.io on 2026-12-04) | open |
| `cargo-llvm-cov` | `assurance-coverage.yml` | 0.9.3 (latest stable on crates.io on 2026-12-04, published the day before; the owner may prefer to wait for an older release) | open |
| `llvm-tools-preview` | `assurance-coverage.yml` | rustup component of the stable toolchain | open |
| Miri and the nightly toolchain | `assurance-miri.yml` | `nightly` channel, not pinned to a date | approved, report-only |

The GitHub actions used (`actions/checkout@v4`, `dtolnay/rust-toolchain`) are the ones
`ci.yml` already uses. Every scheduled workflow (these four and `wycheproof-drift.yml`) has `permissions: contents: read`, uses no
secret, uploads nothing (no `upload-artifact`) and sends nothing anywhere: results stay in the job log and the job
summary. The drift job only reads the public Wycheproof repository with `git clone`. The workflows are pinned by tag as `ci.yml` is, not by commit SHA; pinning by SHA
is a decision for `ci.yml` and these files together. The nightly channel moves, so a Miri failure after a nightly bump
may be the toolchain, not the crate: rerun with an earlier nightly before concluding anything.

`platforms.yml` (weekly, Saturday) runs `cargo test --workspace` on Windows and macOS with the same sibling checkouts
as `ci.yml`, which runs on Linux only (`ROADMAP.md` D40). It needs no tool beyond the stable toolchain.

`nightly.yml` is the one scheduled workflow that needs no tool beyond the stable toolchain: every night it runs the full key-usage-limit walks of `tests/audit_record.rs` (`TLSKIT_AUDIT_SLOW`) and the soak test of `tests/audit_tls13.rs` (`TLSKIT_SOAK`) from sequence number zero, in release mode. The default `cargo test` runs the same assertions from a sequence number a few records short of the limit, through the hidden `fast_forward_sequence` hooks of the record senders.

Its second job, `sweeps`, runs the three hostile-input sweeps (`tests/fuzz_sweep.rs`, `tests/robustness.rs`, `tests/robustness_servers.rs`) in release mode at full size (`TLSKIT_ROBUSTNESS=full`, `TLSKIT_FUZZ_CASES=100000`) with `TLSKIT_FUZZ_SEED` set to the time of the run. Every other run of `fuzz_sweep` makes the same inputs; this is the one run that makes new ones. The seed is in the log and the job summary, a failing case prints it with the input in hex, and the workflow's `fuzz_seed` input makes the same run again (`fuzz-sweep.md`, "The run seed"). Before this job the full-size sweeps ran once a week (inside `assurance-release.yml`) and no run ever used another seed.

## What each workflow does

### `assurance-mutation.yml` (weekly, Sunday)

`cargo mutants --in-place --file src/<module>.rs --minimum-test-timeout 300 --no-shuffle`, one matrix job per module: `cbc` (the TLS 1.2
padding), `hkdf` (the TLS labels) and, with `--features pki` (off by default), `spki`, `pin` and `base64` (the pin of a
certificate's public key). The job mutates the checkout in place (`--in-place`): in its default mode cargo-mutants builds in
a copy and rewrites the copy's root `Cargo.toml` to make `../x509kit` absolute, which reorders the whole manifest and fails the
manifest checks of `tests/smoke.rs` in the unmutated baseline. `--in-place` excludes `-j`, so one mutant runs at a time, and the
tests are built at `opt-level` 2 (`CARGO_PROFILE_TEST_OPT_LEVEL`; debug assertions and overflow checks stay on) to keep a run
of the suite short enough. The primitives moved to `cryptokit` on 2026-12-12, which has no mutation
workflow yet. Each mutant is a small change to the
code (an operator flipped, a body replaced); the whole test suite runs against it, and a mutant that the suite does not
fail is a "survivor". Survivors are listed in the job summary (nothing is uploaded).

- Exit status 0, 2 (missed mutants) and 3 (timeouts) do not fail the job. Status 1 (usage), 4 (the unmutated baseline
  failed) and anything else do.
- A survivor means either a test gap or an equivalent mutant (the change does not alter behaviour, for example a
  dead-code branch or a performance-only comparison). It is not a bug in itself. `audit-aead.md`, `audit-ec.md`,
  `audit-hash.md` and `audit-rsa.md` record the earlier hand-made mutation audits; a survivor those audits already
  explain is expected, one they do not is a prompt to add a test or write down why the mutant is equivalent.
- The module list is small on purpose. Handshake and record modules are not mutated: the suite is too slow per mutant
  and most of its mutants would be equivalent or time out.
- The job runs the full `cargo test` per mutant, so a module with many mutants takes hours; the job limit is 350
  minutes. A timed-out job leaves partial results only in the log. Narrow the cargo-mutants run (`--re`, `--file`)
  rather than raising the limit.

#### Survivors of the first run that tested mutants

Run 52094849715 (commit 110d060, 2026-12-27) is the first in which mutants were tested. `cbc` (55 caught, 3 unviable),
`hkdf` (33 caught, 3 unviable) and `base64` (32 caught, 3 unviable) had no survivor; `pin` had 5 and `spki` 37. The main
cause was that the run tests the core package only, and much of what asserts the behaviour of `spki` and `pin`
is in `tlskit-pki/tests`. `tests/pki.rs` now asserts it in the core; each of the 41 mutants was applied by hand on
2026-12-27 and failed that test.

One mutant is equivalent and stays:

- `src/spki.rs`, `key_error`: deleting the arm `K::WrongKeyAlgorithm`. x509kit returns that kind only from a key accessor
  called on another algorithm's `SubjectPublicKeyInfo`, and every caller of `key_error` has matched the algorithm first
  (`public_key` on `kind()`, `pss_public_key` on the object identifier), so the arm cannot be reached.

### `assurance-coverage.yml` (weekly, Monday)

`cargo llvm-cov` over the whole test suite (debug build, ignored tests not run). It writes a table of line coverage per `src/` file, lowest first, with the
total, to the job summary. There is no threshold. Use it to find files the tests barely reach, then ask whether a
survivor list or a `ROADMAP.md` row already covers them.

### `assurance-miri.yml` (weekly, Wednesday)

Two jobs, both with `MIRIFLAGS=-Zmiri-strict-provenance`. `integration`: the integration tests `ct`, `wire`, `error`,
`hkdf`, `hmac`, `hash`, `prf`, `aes`, `aead`, `gcm`, `chacha`, `dtls_frag` and `dtls_cookie`, with the test harness's
`--skip rfc6234_million_a`. `lib`: `cargo +nightly miri test --lib --features pki`, in which
`record_tls12::tests::cbc_work_does_not_depend_on_the_padding` is `#[cfg_attr(miri, ignore)]`.

Why two jobs and two exclusions: until 2026-12-25 this was one job that ran the unit tests first, and all three of its
scheduled runs were cancelled at the 120-minute limit inside that step, so the integration subset never started ("Run
history" below). One unit test was the cause: the CBC equal-work test takes 22.6 s natively (every other unit test
takes milliseconds), which is hours interpreted. The million-octet hash vector of `tests/hash.rs` is the same kind of
test (it ran over ten minutes under Miri here without finishing). Both run in every other job; Miri would add nothing
to them that the rest of `record_tls12` and `hash` under Miri does not. With separate jobs one limit cannot hide the
other job's result.

Measured on the development machine with the exclusions in place (2026-12-25, `miri 0.1.0 (fb83c26bd6 2026-12-12)`, a
loaded Windows host, no diagnostic, every test passing): the unit tests 518 s (44 run, 1 ignored); the integration
tests 2259 s in all (`aead` 952 s, `hash` 548 s, `dtls_frag` 361 s, `chacha` 89 s, `gcm` 77 s, `aes` 72 s,
`dtls_cookie` 70 s, `hkdf` 49 s, `hmac` 20 s, `prf` 18 s, `error` 2 s, `ct` and `wire` under a second). That is Miri
on Windows; the job runs on Linux and has not run in this shape yet, so the limits (120 and 90 minutes) are a guess
with a factor of three in hand.

Why this subset: Miri interprets the program about two orders of magnitude slower than native code. The chosen tests
are the small-primitive and codec tests, which run in seconds natively, read no file at run time (Miri's isolation
forbids it; `gcm` embeds its vector file with `include_str!`, which is fine) and use no clock. Skipped on purpose:
`pk_speed`, `hash_speed`, `aes_speed` and `timing` (they measure speed, and Miri measures nothing), the `ec_*`, `rsa`,
`bignum`, `audit_ec`, `audit_rsa` and `sigverify` tests (big-number loops that would run for hours), the handshake,
record, DTLS, resume, robustness and noleak tests (large, and they drive the big-number code), and the tests that read
files (`wycheproof`, `docs_sync`, `roadmap_rows`, `smoke`, `robustness*`).

The crate has `unsafe_code = "forbid"`, so Miri is not expected to find a memory error in the crate. What it does check
is that the tests and the code obey the language's rules under an interpreter (no out-of-range index that happens to be
benign, no use of uninitialised memory in the standard library paths used, no pointer-to-integer tricks, which
strict provenance forbids). A failure here is a failure of the job: it means a diagnostic or a failing test under Miri.

### `assurance-release.yml` (weekly, Friday)

Job `release-tests`: `cargo test --release --workspace`, then `cargo test --release -p tlskit`. Job
`release-overflow-checks`: the same two commands with `RUSTFLAGS="-C overflow-checks=on"`. The first job runs the
tests that are sized down in debug (the full sweeps of `robustness` and `fuzz_sweep`) and checks the optimised build
behaves like the debug one; the second keeps arithmetic overflow detection in an optimised build. Either fails when a
test fails.

Both feature states and every member: until 2026-12-25 both runs were `cargo test --release --features pki` at the
root, which is the core package only, so the members were never tested in release: `tlskit-io` (the only `unsafe` in
the workspace), and the hostile-input tests of `tlskit-pki` and `tlskit-cli`. `--workspace` turns `pki` on in the core
(`tlskit-pki` asks for it), so `-p tlskit` follows for the feature-off state. Cost: the three core-only runs on GitHub
took about seven minutes per command ("Run history"); the members' release tests took about six minutes here, build included. Each
job's limit is 120 minutes.

One thing to expect: `tlskit-io/tests/audit.rs` has two tests with a 600 ms wall-clock deadline over a real socket
(`handshake_step_reads_each_event_as_documented`, `recv_step_reads_each_event_as_documented`). On the loaded
development machine they failed with `Err(Timeout)` in seven runs of fourteen, in debug and in release alike, so it is
load and not optimisation; `ci.yml` already runs them in debug on every change. If they fail in this workflow, rerun
before reading it as a release-only finding.

Job `timing`: builds `tests/timing.rs` (a compile error fails the job), runs its three ignored tests with
`--ignored --nocapture --test-threads=1`, and writes the ratio lines to the
job summary. The step never fails the job on a test result: the tests assert only very loose bounds (0.5 to 2.0), and
a CI runner is a shared virtual machine whose clock and neighbours change from run to run.

## What a failure means

- Mutation: a failed job is a tool or baseline problem (the unmutated tree failed its tests, or `cargo install`
  failed). Survivors are in the summary and never fail the job.
- Coverage: a failed job means a test failed under instrumentation, or the tool failed.
- Miri: a Miri diagnostic or a test that fails under Miri. Reproduce locally with the commands below before changing
  code; check first that the nightly did not move.
- Release: a test failing only in release or only with overflow checks on is a real finding (optimisation-dependent
  behaviour, or arithmetic that wraps), whichever of the two runs fails.
- Timing: nothing fails the job. Look at the ratios; a ratio far from 1.0 that repeats on a quiet machine is worth an
  investigation.

## Run each one locally

PowerShell, from the crate directory. Tools install once.

    # mutation (installs cargo-mutants; one module, takes a long time)
    # --in-place edits the source file and puts it back (on Windows with LF line endings); check `git status` afterwards
    cargo install --locked cargo-mutants --version 27.1.0
    $env:CARGO_PROFILE_TEST_OPT_LEVEL = "2"
    cargo mutants --in-place --file src/cbc.rs --minimum-test-timeout 300 --no-shuffle
    Get-Content mutants.out\missed.txt
    Remove-Item Env:CARGO_PROFILE_TEST_OPT_LEVEL

    # coverage
    rustup component add llvm-tools-preview
    cargo install --locked cargo-llvm-cov --version 0.9.3
    cargo llvm-cov --no-report
    cargo llvm-cov report
    cargo llvm-cov report --lcov --output-path $env:TEMP\lcov.info

    # miri (needs the nightly toolchain with the miri component)
    rustup toolchain install nightly --component miri
    $env:MIRIFLAGS = "-Zmiri-strict-provenance"
    cargo +nightly miri setup
    cargo +nightly miri test --lib --features pki
    cargo +nightly miri test --test ct --test wire --test error --test hkdf --test hmac --test hash --test prf --test aes --test aead --test gcm --test chacha --test dtls_frag --test dtls_cookie -- --skip rfc6234_million_a
    Remove-Item Env:MIRIFLAGS

    # release and overflow checks
    cargo test --release --workspace
    cargo test --release -p tlskit
    $env:RUSTFLAGS = "-C overflow-checks=on"
    cargo test --release --workspace
    cargo test --release -p tlskit
    Remove-Item Env:RUSTFLAGS

    # the nightly sweeps (any u64 as the seed; a failure prints the one that replays it)
    $env:TLSKIT_FUZZ_SEED = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $env:TLSKIT_FUZZ_CASES = "100000"
    $env:TLSKIT_ROBUSTNESS = "full"
    cargo test --release --test fuzz_sweep --test robustness --test robustness_servers
    Remove-Item Env:TLSKIT_FUZZ_SEED, Env:TLSKIT_FUZZ_CASES, Env:TLSKIT_ROBUSTNESS

    # timing smoke tests (quiet machine, nothing else running)
    cargo test --release --test timing -- --ignored --nocapture --test-threads=1

`mutants.out`, `lcov.info` and `timing.txt` are scratch output: `mutants.out` is covered by `.gitignore` (`*.out`); write
the others outside the repository (`target` is also ignored, so `--output-path target\lcov.info` is safe). Set
`CARGO_TARGET_DIR` to a directory outside the tree to keep the instrumented and Miri builds apart from `target`.

## Honest limits

- None of these is a proof. Mutation testing measures whether the tests notice small code changes, not whether the code
  is correct, and equivalent mutants make a zero-survivor count unreachable. Line coverage says a line ran, not that a
  test would fail if it changed; the `ROADMAP.md` rule (a test that cannot fail is not a test) still applies.
- Constant time cannot be shown by timing on shared runners. The timing test sees a gross leak (the positive control,
  an early-exit comparison, is about a thousand times slower on a late mismatch) and nothing smaller than the noise,
  which on a CI virtual machine is far larger than the few cycles a real leak costs. It also measures one compiler,
  one optimisation level and one CPU. The evidence for the constant-time claims (`ROADMAP.md` D6, `secret-flow.md`) is
  the construction of the code (no secret-dependent branch or index), not this test.
- Miri does not model timing, caches or secret-dependent control flow at all, and with `unsafe` forbidden it has little
  to find; it is a cheap extra check of the interpreter-visible rules.
- The Miri subset leaves out the code that handles big numbers and curves, the parts with the most arithmetic, because
  they are too slow to interpret. Release builds with overflow checks cover that arithmetic natively.
- All results are for `x86_64` Linux on a GitHub-hosted runner. Nothing here exercises another target, and no
  third-party peer exists in the dev set (`AGENTS.md` invariant 10).
- When the workflows were written none of them had run on GitHub, and `cargo-mutants`, `cargo-llvm-cov` and Miri were
  not installed on the machine used to write them. They have run since, and two of the four did not work: see "Run
  history". A workflow file that has not run in its current shape is unverified, however carefully it was read.
- The sweeps explore with a rotating seed since 2026-12-25, but they keep no corpus of inputs that failed before and
  their mutations are octet-level, so a mutation inside a nested extension usually breaks an outer length and stops at
  the outer parser. Both are open work, not covered by any workflow here.

## Run history

What `gh run list --workflow <file>` showed on 2026-12-25, before the changes of that day (and, for the mutation
workflow, its run of 2026-12-27). A workflow that is green here was green in the shape it had then.

| Workflow | Runs | Result |
|---|---|---|
| `assurance-miri.yml` | 3 scheduled: 2026-12-09, 2026-12-16, 2026-12-23 | All three `cancelled` at the 120-minute limit in the step `library unit tests`; the integration step was skipped each time. Miri has completed no run of this crate on GitHub. |
| `assurance-release.yml` | 3 scheduled: 2026-12-11, 2026-12-18, 2026-12-25 | All `success`, 14 to 17 minutes. On 2026-12-25 `cargo test --release` took 6 min 47 s and the overflow-checked run 6 min 58 s. Core package only. |
| `assurance-coverage.yml` | 3 scheduled: 2026-12-07, 2026-12-14, 2026-12-21 | All `success`, 22 to 30 minutes. |
| `assurance-mutation.yml` | 3 scheduled (2026-12-06, 2026-12-13, 2026-12-20) and 1 by hand (2026-12-22) | All four `failure`; no mutant was tested. The repair (`--in-place`, above) was merged on 2026-12-25, and run 52094849715 on 2026-12-27 was the first to test mutants (survivors: above). |
| `nightly.yml` | 20 scheduled, every night from 2026-12-06 to 2026-12-25 | All `success`, 3 to 13 minutes (the job `full-walks`; `sweeps` did not exist). |

Changed on 2026-12-25 and not yet run on GitHub in the new shape: `assurance-miri.yml` (two jobs, two exclusions),
`assurance-release.yml` (two jobs, `--workspace` and `-p tlskit`), `nightly.yml` (the job `sweeps`). What was run
locally instead: the Miri commands of both jobs (figures above; on Windows, where the job is Linux); the three sweeps
in release with `TLSKIT_ROBUSTNESS=full` and a time-of-run seed (`fuzz-sweep.md`); the members' tests in release (green
but for the two deadline tests named above). What only a run on GitHub can show: that the workflow files parse and the
`fuzz_seed` input reaches the step; that the nightly toolchain of the day builds the crate under Miri on Linux; the
durations on a hosted runner against the limits; and whether the members pass in release and with overflow checks
there. Dispatch each of the three by hand once and add the result to this table.
