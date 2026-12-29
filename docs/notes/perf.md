# Throughput and handshake cost (`aes`, `gcm`, `chacha`, `record_tls13`)

Branch `perf`. Goal: sustained bulk transfer for RDP over TLS. No protocol text was read or needed: every change is an
internal rewrite checked against the code it replaced; the published vectors (`tests/aes.rs`, `gcm.rs`, `chacha.rs`,
`wycheproof.rs`) and the mutation audit (`tests/audit_aead.rs`) still pass unchanged.

## The harness in the repository

`tests/bench.rs` (audit package W2-H). Where it lives is an open owner question (Q11 of the audit plan); ignored tests
in the root package are the audit's recommendation, taken here: no new workspace member, no subcommand, no dependency.
The owner can still move it.

    cargo test --release --test bench -- --ignored --nocapture --test-threads=1

`TLSKIT_BENCH_MB` (default 4, payload of one round), `TLSKIT_BENCH_ROUNDS` (default 3, best round reported) and
`TLSKIT_BENCH_HS` (default 20, handshakes per round) size the run. The two measurements are ignored tests;
`engine_sizes_are_pinned` is not, so every `cargo test` on a 64-bit target checks it: each engine's `size_of` has a
ceiling, and growth past it fails. A layout change of a new compiler can also move these; raise the ceiling only then
or for growth that is meant. The `bench` job of `.github/workflows/nightly.yml` prints all of it to the log and the job
summary; it gates nothing and nothing is uploaded. There is no allocation count: a `GlobalAlloc` needs `unsafe`.

Covered: seal and open for TLS 1.3, TLS 1.2 (AEAD suites through the engines; CBC suites at the record layer, because
no server of the crate selects them), TLS 1.0 and 1.1, DTLS 1.2 and DTLS 1.3, in writes of 64, 1024 and 16384 octets
(DTLS: 64, 1024, 1200); full handshakes of each protocol and TLS 1.3 resumption. The CNSA 2.0 suite set, external PSKs,
early data and client authentication are not measured.

### First run

`--release`, default knobs, rustc 1.100.0, Windows 11, AMD Ryzen 9 9950X3D, 2026-12-27. **The machine was loaded**
(other builds were running), so these are low and uneven, and are not comparable with the tables below, which came from
the older harness outside the repository. MB/s, seal / open, 16384 octet writes (DTLS: 1200):

| Protocol | AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305 |
|---|---|---|---|
| TLS 1.3 | 108 / 120 | 96 / 86 | 365 / 343 |
| TLS 1.2 ECDHE-ECDSA | 107 / 118 | 95 / 87 | 455 / 430 |
| DTLS 1.2 ECDHE-ECDSA | 112 / 107 | 89 / 72 | 363 / 374 |
| DTLS 1.3 | 79 / 74 | 42 / 42 | 344 / 336 |

| CBC (record layer, ECDHE-ECDSA) | seal / open |
|---|---|
| AES-128-CBC-SHA | 28 / 106 |
| AES-256-CBC-SHA384 | 17 / 42 |

At 64 octets: TLS 1.3 AES-128-GCM 49 / 30, ChaCha20-Poly1305 109 / 115; TLS 1.2 AES-128-CBC-SHA 12 / 3.

| Handshake (client + server, construction included) | ms | per second |
|---|---|---|
| TLS 1.3 X25519 + ECDSA-P256 | 0.89 | 1120 |
| TLS 1.3 X25519MLKEM768 + ECDSA-P256 | 1.05 | 953 |
| TLS 1.3 X25519 + RSA-PSS 2048 | 4.90 | 204 |
| TLS 1.3 resumption (psk_dhe_ke) | 0.63 | 1575 |
| TLS 1.2 ECDHE-ECDSA X25519 | 0.85 | 1174 |
| DTLS 1.2 ECDHE-ECDSA X25519 (with cookie) | 0.86 | 1156 |
| DTLS 1.3 ECDSA-P256 | 1.00 | 999 |

## Method

A std-only benchmark outside the repository (`D:/temp/claude/perf-bench`, a path dependency on this crate; it reuses
the test peers of `tests/common`, `tls12_support`, `dtls_support` by `#[path]`). `--release` (default profile),
AMD Ryzen 9 9950X3D, Windows 11, rustc 1.100.0. Bulk: 100 MB per run in 16 KiB records (DTLS: 1200 B datagrams), client
seals through the engine, server opens, best of 3, timed separately around `send_application_data`+`take_output` and
`handle_input`+`poll_event`. Handshakes: both engines in one thread, per-side time of every engine call, best of 3
batches of 20. The machine is shared, so figures move by 10 to 20 percent between runs; the before and after below were
taken minutes apart on a quiet machine for the "after" column and a busy one for "before" (the primitive-level
micro-benchmarks, min of many short runs, agree: see the last table).

## Before and after, MB/s (seal / open)

| Suite | Before | After |
|---|---|---|
| TLS 1.3 AES-128-GCM | 42.7 / 41.6 | 159.9 / 159.5 |
| TLS 1.3 AES-256-GCM | 29.3 / 28.9 | 132.1 / 131.4 |
| TLS 1.3 ChaCha20-Poly1305 | 462.8 / 541.1 | 700.0 / 698.6 |
| TLS 1.2 ECDHE-ECDSA AES-128-GCM | 34.4 / 35.7 | 173.9 / 174.6 |
| TLS 1.2 ECDHE-ECDSA AES-256-GCM | 30.3 / 31.4 | 142.1 / 142.9 |
| TLS 1.2 ECDHE-RSA AES-128-GCM | 40.1 / 41.5 | 182.1 / 182.8 |
| TLS 1.2 ECDHE-RSA AES-256-GCM | 31.5 / 32.0 | 145.6 / 146.1 |
| TLS 1.2 ChaCha20-Poly1305 (RSA / ECDSA) | 535 / 488 (seal) | 662 / 617 (seal) |
| DTLS 1.2 AES-128-GCM | 42.5 / 43.1 | 158.8 / 146.1 |
| DTLS 1.2 ChaCha20-Poly1305 | 487.6 / 438.6 | 555.9 / 482.7 |

TLS 1.2 CBC-HMAC was not benchmarked through an engine (the CBC and HMAC code is untouched; its AES decrypt now uses
the same faster S-box, see below).

Handshakes (client + server CPU, one thread; public-key dominated, so unchanged within noise):

| Handshake | Total ms | per second |
|---|---|---|
| TLS 1.3 X25519 + ECDSA-P256 | 0.76 | 1324 |
| TLS 1.3 P-256 + ECDSA-P256 | 0.70 | 1418 |
| TLS 1.3 X25519 + RSA-PSS (1024-bit test key) | 0.88 | 1131 |
| TLS 1.3 resumption (psk_dhe_ke) | 0.30 | 3310 |
| TLS 1.2 ECDHE-ECDSA X25519 | 0.54 | 1848 |
| TLS 1.2 ECDHE-ECDSA P-256 | 0.80 | 1252 |
| TLS 1.2 ECDHE-RSA X25519 (1024-bit key) | 0.67 | 1497 |

Before: 0.76/0.82 ms (1.3 X25519, 1.2 ECDSA), i.e. the same. Nothing in a handshake is symmetric-cipher bound (the
RSA verify is on the client at 0.14 ms, the RSA sign on the server). No change was made there.

## Profile (primitives, MB/s on 16 KiB, min of many short runs)

| | Before | After |
|---|---|---|
| AES-128 encrypt_blocks | 50.6 | 273 |
| AES-256 encrypt_blocks | 37.7 | 204 |
| GHASH alone | about 220 (derived) | 768 |
| AES-128-GCM seal | 42.8 | 180 |
| ChaCha20 xor | 840 | 980 |
| Poly1305 | 2010 | 2800 |
| ChaCha20-Poly1305 seal | 606 | 725 |

AES was the bottleneck (the bitsliced S-box, `x^254` as four GF(2^8) multiplications, was most of the time), then
GHASH. ChaCha20 and Poly1305 were already above the 100 MB/s target.

## What changed

* `aes.rs`: the S-box is the 113-gate Boyar-Peralta circuit on the bit planes (32 AND, rest XOR/XNOR), replacing
  the arithmetic inversion; the circuit was written from memory and verified by the existing exhaustive 256-value
  FIPS 197 table 4 test (`sbox_matches_fips_197_table_4`) and the differential test, so no source is relied on. The
  inverse S-box is the inverse affine map, the forward circuit, the inverse affine map. `MixColumns` uses one
  rotation by 1 and one by 2 instead of three rotations; `ShiftRows` uses six shifted masks. Planes are `[u64; 2]`
  pairs (type `V`), so one pass processes eight blocks and the compiler can use 128-bit vector instructions
  (SSE2 baseline). Single-block calls cost one pass of eight.
* `gcm.rs`: the carry-less product uses widening 64x64 to 128 multiplications over the four bit classes (one
  product per class pair, 16 per 64x64 instead of 32 plus two bit reversals), with the top bit of each class of the
  hash-subkey operand split off (applied by masked shifts) so a column sum never exceeds 15 and cannot carry into
  the next kept bit. The subkey operands are prepared once per key. CTR runs eight blocks per AES pass and, when
  sealing, `E(K, J0)` rides in the first pass instead of costing one (opening still computes it first, because the
  tag is verified before anything is decrypted and the data is untouched on failure).
* `chacha.rs`: `chacha20_xor` computes four blocks per call with the state held as four-lane words (`W4`, plain
  array code the compiler vectorizes) while more than two blocks remain, single blocks for the tail.
  `chacha20_block` and Poly1305 are unchanged.
* `record_tls13.rs`: `write_padded`/`write_one` seal in place in the caller's output buffer (no staging vector, header
  vector or body vector); a failure cuts the output back to its length at entry, as before.

## Constant time

No secret-indexed table, no secret branch was introduced: every new function is straight-line integer code on
words; the loops are over public counts and constants. The Boyar-Peralta circuit is table-free. GHASH still assumes
operand-independent timing of the 64-bit multiplier (as stated in `gcm.rs`). The J0 fold changes only which
block shares a pass. The secret-flow branch-site counts did not change (`robustness::secret_dependent_branches_reviewed`).
Wipes: the plane arrays, the staging block arrays and the prepared hash-subkey operands are overwritten as before
(`wipe_planes`, `HKey::wipe`).

## Tests

`tests/perf_diff.rs` keeps the replaced code as slow references: a byte-wise AES with an `x^254` S-box (all key
sizes, 1 to 33 blocks, encrypt and decrypt), the previous reversal-based `gf_mul` and one-block-at-a-time CTR with a
separate `E(K, J0)` (lengths around the 112/128 byte group edges, several AAD lengths, tamper check leaves the data
untouched), and `chacha20_xor` against `chacha20_block`. Mutations tried, each failing at least one test: an S-box
gate `&` to `^`; `MixColumns` second rotation 2 to 1; dropping the class top-bit split in `Operand::new`; taking the
tag mask from block 1; the fourth ChaCha counter lane `+3` to `+2`. Unit tests in `aes.rs` and `gcm.rs` were adapted
to the 128-byte layout and the prepared operand.

## Not done, and why

ChaCha20 and AES are within about 2x of what safe scalar and SSE2-baseline Rust can do; further gains would need
platform intrinsics (forbidden by `unsafe_code = "forbid"`) or per-record work in the handshake engines (not mine).
GHASH aggregation over four blocks and a bitsliced CBC path were not attempted. TLS 1.2 CBC and DTLS CBC throughput
were not measured.

## The record paths (audit package W3-H)

Measured 2026-12-27 on the machine of "Method", loaded with other builds: one binary before and one after, run in turn
five times each, the minimum of many batches of 100 calls reported (20 for CBC). Minima repeat within a few percent; single
runs spread by 30 percent. So only differences of more than about 5 percent mean anything.

| One call (`send_application_data` + output), ChaCha20-Poly1305 | Before, us | After, us |
|---|---|---|
| TLS 1.3, 64 octets | 0.363 | 0.304 |
| TLS 1.2, 64 octets | 0.330 | 0.260 |
| DTLS 1.2, 64 octets | 0.341 | 0.262 |
| `tls::Client` (TLS 1.3), 64 octets | 0.387 | 0.307 |
| TLS 1.3, 1 MiB | 1747 | 1604 |
| TLS 1.2, 1 MiB | 1935 | 1605 |
| 16000 writes of 16 octets before one `take_output` (TLS 1.3), ms | 16.0 | 3.8 |

Single writes of 16 KiB (TLS 1.2, 1.3, facade), DTLS 1.2 at 1200 octets and TLS 1.1 AES-CBC at either size did not
change beyond the noise: the cipher is the cost there. The TLS 1.0/1.1 writer change is kept for the two allocations per
write it removes, not for a time. The throughput harness above has no case for the facade or for queued writes; these
came from a temporary test built from its helpers.

Not changed:

* The receive path. Each record's plaintext is copied once, into the `Vec` of its event, and decrypted there; an
  in-place open over the engine's input buffer would need the same copy to make that `Vec`. What is left is the copy of
  the caller's octets into the input buffer, about 1 percent beside the fastest AEAD here. Removing the event `Vec` takes
  a borrowing receive call, which is a public addition. The drivers already pass their read buffer without a copy.
* The TLS 1.0/1.1 engines still keep their handshake transcript after the handshake.

## Branch-site counts (`docs/notes/secret-flow.md`)

Re-read after the rewrite: `aes.rs` 15 to 11 (the arithmetic inversion and its constant-matrix loops are gone),
`chacha.rs` 21 to 23 and `gcm.rs` 18 to 23 (loops and `if`s over the public length, the public `with_mask` flag and
the public group position in `ctr_xor` and `keystream4`, and the loops of `Operand::new`/`clmul` over public
constants). No branch or index depends on a key, a state byte, the hash subkey or a tag.
