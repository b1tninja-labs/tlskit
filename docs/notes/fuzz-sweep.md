# Fuzz-style sweeps

File: `tests/fuzz_sweep.rs` (ROADMAP M8b). No dependency and no clock: one xorshift64* generator per target, seeded from
the target name (FNV-1a), so every run is the same run unless a run seed is given (below). Complements `tests/robustness.rs`, which mutates every position
systematically and drives the engines through state sweeps; this file adds a randomised generator, multi-step mutations
and the length-field overwrites (0, 1, 0xff, 0xffff, 0xffffff).

## What each target gets

For each seed message: the valid message, every truncation (strided past 400 octets), `cases()` mutations of 1 to 4
steps (bit flip, replace, insert, delete, length overwrite, duplicate a range, insert a run), `cases()/2` buffers of
random garbage behind a random prefix of the seed, `cases()/2` structure-aware mutations, and `cases()` pure random
buffers of 0 to 300 octets.
`cases()` is 1000 in a debug build, 12 000 in release, `TLSKIT_FUZZ_CASES=<n>` overrides it. Each call runs under
`catch_unwind` and a 5 s limit checked on return (a true hang cannot be interrupted from inside a test; the harness
timeout would then stop the run). A failure prints target, PRNG seed, case index, mutation kind and the input in hex.

## The run seed

`TLSKIT_FUZZ_SEED=<u64>` (decimal, or hexadecimal after `0x`) is a run seed: each target's seed becomes FNV-1a of its
name followed by the eight octets of the run seed, so every target is fed inputs the default run never makes. Unset,
nothing changes: the default `cargo test` is still the same run every time, which is what a per-change gate needs. A
value that is not a `u64` stops the run, because a sweep that fell back to the fixed seed would pass for the rotating
run it was asked to be. Every failure prints a `replay:` line with the run seed and the case count in effect; with the
same build profile those two reproduce the run, and the input in hex reproduces the one call without them.
Every target prints that line with its own seed before its first call, so a run that passes shows the seed it used when its output is not captured (`-- --nocapture`).
The test `a_run_seed_moves_every_target_and_a_failure_names_it` holds the path from the variable to the inputs: it runs one campaign in process under no run seed and under two, and compares what the target was fed; and it runs this test binary again as a child process for one real target with the variable set, removed and malformed, and reads the seed that target printed.

The job `sweeps` of `.github/workflows/nightly.yml` runs this file, `tests/robustness.rs` and
`tests/robustness_servers.rs` in release with `TLSKIT_FUZZ_SEED` set to the time of the run, `TLSKIT_FUZZ_CASES=100000`
and `TLSKIT_ROBUSTNESS=full`, and writes the seed to the log and the job summary before the tests start. `fuzz_sweep` runs first, uncaptured, and the two robustness files run after it whether it passed or not (`--no-fail-fast` between them), so a finding of the rotating seed does not hide that night's systematic results. The seed moves
this file only: the two robustness files are systematic (every position) with fixed generators, and the nightly run
gives them their full size, not new inputs. A nightly failure is a finding: add the printed input to the test that
covers the parser before fixing it. 
## Structure-aware mutations

`tests/common/tlsmut.rs` reads the input as TLS records or as one handshake message and changes one thing while keeping
every enclosing length right: drops, repeats, reorders, splits, joins or shortens records; removes, repeats or reorders
extensions; shortens or extends a length-prefixed vector, a key share, a PSK identity or a binder. Octet mutations
mostly stop at the first length check; these reach the code behind it. An input it cannot read is left out.
`structured_mutations_stay_well_framed` holds the framing.

## Corpus

`tests/data/corpus/<target>/*.hex` (hexadecimal, `#` comments) is replayed first, before any generated input. The files
are written by hand from findings: empty and one-octet handshake records and an oversize header for the `tls` facade,
a one-octet DTLS fragment with another message length, a partial message behind a complete one.
`every_corpus_directory_is_replayed` fails for a directory no target reads. A nightly failure belongs here or in the
test that covers the parser.

Measured on the development machine (2026-12-25, release, a loaded 32-thread Windows host): 40 000 cases in 29 s and
200 000 cases in 141 s to 266 s for the 19 tests of this file, under three run seeds, all green; the full
`robustness` in 219 s and `robustness_servers` in 271 s.

## Targets

`wire::Reader`/`Writer`; ECDSA `parse_der`/`encode_der`/`verify_der`/`verify` (P-256, P-384); `tls12_msg` decoders and
`split_handshake`; `HandshakeBuffer` and `tls13::MessageBuffer`; `Tls12Receiver` (all 14 suites, plus plaintext),
`Tls13Receiver` (3 suites, protected and plaintext), `DtlsReceiver`; `dtls_frag` (`Fragment`, `Reassembler`,
`fragment_message`); `dtls_cookie` (`HelloVerifyRequest`, `CookieExchange`, `ClientHelloFields`, `CookieGenerator`); RSA
`verify_pkcs1_v15`, `verify_pss`, `decrypt_pkcs1_v15(_fixed)`; `sigverify::verify` with hostile key material (RSA moduli
and exponents and EC points carved from the input); `resume` decoders (`NewSessionTicket`, `Ticket12`,
`decode_offered_psks`); the TLS 1.2 and TLS 1.3 server ClientHello paths, and the TLS 1.2 and TLS 1.3 client fed one
hostile server flight message behind the valid messages before it.

Asserted beyond "no panic": parsed DER re-encodes to the same octets; only the genuine signature verifies (DER, PKCS#1,
PSS, `sigverify`); a parsed DTLS fragment re-encodes to its octets and fragment/reassemble round-trips; receivers stay
failed after an error and respect the record size bounds; a replayed datagram is accepted once; reassembly buffers
respect their limits; an engine error leaves the TLS 1.3 engines failed and no connected handshake from a corrupted
Finished.

The legacy engines (`tls10`, `tls10_server`: each flight of a handshake, and the record receiver behind it) and the
`tls` facade (the server flight read by every client range, the ClientHello read by every server range) are targets too.
Their oracle ignores the framing nothing protects (record version, fragmentation of plaintext handshake records).

## Skipped

- `auth`: no public decode API (it holds the `Authenticator` trait and the scheme code points; `sigverify` is covered).
- `exporter`, `dtls_timer`, `tls13::Client`/`Server` record engines: no new parser of their own beyond what
  the covered receivers and handshake engines reach; `tests/robustness.rs` and `tests/robustness_servers.rs` sweep the
  record-driven engines.
- Certificates: the crate parses no X.509.

## Mutation checks (2026-12-04)

Each mutation was applied to the source, the sweep run in release (`cargo test --release --test fuzz_sweep`), then
reverted with `git checkout`.

| Mutation | Result |
|---|---|
| `wire::Reader::take`: bound check `self.buf.len() < n` weakened to `self.buf.len() + 1 < n` | 9 of 18 tests fail on the first truncation (`mid > len` panic in `split_at`), with the case and the input in hex |
| `ecdsa::*::parse_der`: the `body.len() < der[1]` truncation check disabled | both DER tests fail (`parse_der accepted a non-canonical encoding`, found at cases 147 and 4935) |
| `dtls_frag::Reassembler::accept`: the `end > length` check disabled | survives. `Fragment::parse_next` already refuses a fragment that runs past its length, so the public API cannot deliver such a fragment; the check is defence in depth, an equivalent mutant through the public API |

## Findings

No panic, no hang and no failed assertion in the default run (debug, 1000 cases), the release run (12 000 cases) or the
mutation-free tree. Time per call stays far below the limit.
