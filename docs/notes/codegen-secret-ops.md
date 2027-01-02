# The compiled code of the secret operations

A reading of the release assembly of the operations the open row
`constant_time::generated_code_has_no_secret_dependent_branch` names, for conditional jumps and indexed loads that
depend on a secret (2027-01-01, commit `36f66f4`). It is a partial reading: the row stays `[open]`, and "What remains"
says why. Most of the code is `cryptokit` 0.2.0 as published (the registry copy `Cargo.lock` pins), which is not
changed here. The two `last_nonzero` functions are this crate's.

## Compiler and builds

`rustc 1.100.0 (0ef1bc386 2026-11-09)`, LLVM 23.1.5, Windows 11 host. `cargo build --release -p tlskit --locked`
(opt-level 3, no LTO, no `target-cpu`), plus `debug=line-tables-only` for source locations and `--emit=asm`.

| Build | Target | `codegen-units` | How far read |
|---|---|---|---|
| A | `x86_64-pc-windows-msvc` | 16 (the release default) | the tables below |
| B | `x86_64-pc-windows-msvc` | 1 | the two RSA parses; a spot check of the jumps whose source line is `cryptokit`'s in `Field::{mul, pow}`, `Curve::mul`, `select_entry`, `ladder`, `Mont::{mul, sqr, add}` |
| C | `x86_64-unknown-none` | 16 | the two RSA parses |
| D | `thumbv7em-none-eabi` | 16 | the two RSA parses, `ct::eq`, `Field<4>::mul` and `select_entry` for P-256 |

`--emit=asm` without `-Ccodegen-units=16` silently gives one codegen unit (build B), so build A has to ask for 16.
Whether the emitted assembly is octet for octet the code of a plain `cargo build --release` (without line tables) was
not checked.

## How to repeat

```text
export RUSTC_WRAPPER= CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
export CARGO_TARGET_DIR=<a directory outside the repository>
RUSTFLAGS="--emit=asm -Ccodegen-units=16 -Cllvm-args=--x86-asm-syntax=intel" cargo build --release -p tlskit --locked
```

Drop the `-Cllvm-args` part for `--target thumbv7em-none-eabi`. The `.s` files are under
`$CARGO_TARGET_DIR/[<target>/]release/build/{cryptokit,tlskit}/*/out/` (cargo 1.100.0). A function starts at its mangled
label and ends at `.seh_endproc` (COFF) or `.Lfunc_end` (ELF). `.cv_loc` (COFF) or `.loc` (ELF) lines give the source
line of the instructions that follow, and `.cv_file` or `.file` name the files. The reading lists, for each function
below, every `j<cc>` (x86) or `b<cc>`, `cbz`, `cbnz` and `it` (Thumb) with the instruction that set the flags, then
follows that operand back to a length, a loop counter, a public value or a secret. A jump whose location is in the
standard library (an inlined iterator) still counts: filtering by the file name of the crate misses it. Search for calls
to `memcmp` and `bcmp` too.

## Which symbols exist

`ct_select` is inlined into `Uint::ladder`, `Uint::secret_pow` into `rsa_private_block` (which calls
`secret_pow_bits`, which calls `secret_pow_core`), `Field::inv` into its callers (which call `Field::pow`),
`last_nonzero` into `Tls13Receiver::read` and `Dtls13Receiver::open_datagram`. `Curve::mul`, `select_entry`,
`Field::{mul, pow}` and `ct::eq` are symbols of their own, and `ct::eq` is also inlined into many callers (84 functions
of build A carry its source line).

## Findings

### F1: `decrypt_pkcs1_v15` branches on which padding check failed (cryptokit)

The source (`src/rsa.rs`, `RsaPrivateKey::decrypt_pkcs1_v15`) computes three booleans and combines them with `&`, "so
every term is computed", and its documentation says the time does not depend on which check failed. The compiler split
the combination into three conditional jumps. Build A:

```text
 test cl, 1             ; `seen`: a zero separator exists
 je   .LBB77_17
 mov  rcx, rax
 add  rcx, -10          ; `long_enough`: the separator is at 10 or later
 js   .LBB77_17
 cmp  byte ptr [rbp + 48], 0    ; `header`: the block starts 00 02
 je   .LBB77_17
```

Builds B and C have the same three jumps, and build D has `beq`, `bmi`, `beq`. The terms are all computed (the scan is
masked and branch-free), but which of the three jumps is taken tells a local observer of branch history, and in principle
of time, which check failed: no separator, a short padding string, or a bad header. The function already gives away the
verdict and says not to use it on a peer's ciphertext; this gives away more than the verdict. This crate does not call it
(`src/tls10_server.rs` and the TLS 1.2 server use `decrypt_pkcs1_v15_fixed`). For the `cryptokit` repository: fold the
three into one integer mask and pass it through `black_box` before the single test, as `decrypt_pkcs1_v15_fixed` does,
and until then drop "or on which check failed" from the documentation.

### F2: `rsa_crt_block` compares secret key values with an early exit (cryptokit)

`private_block` takes `Uint::rsa_crt_block` for a key with its factors, and `rsa_private_block` only for a key without.
On every operation `rsa_crt_block` evaluates `dp >= p`, `dq >= q` and `qinv >= p` with `Uint`'s `Ord`, which is a
limb-by-limb loop from the top that stops at the first difference (build A: `cmp qword ptr [...]` then `jne`, from the
iterator comparison). The outcome is the same for every operation with a valid key, and the number of iterations depends
on the key and not on the input, so a chosen ciphertext learns nothing from it; it tells where the top differing limb of
`dp` and `p` (and the others) is. Low. The same function tests `ct::eq(..) & (high == 0)` with two jumps, as in F1; both
outcomes only report a fault. The row does not name `rsa_crt_block`.

### F3: after `last_nonzero`, the content type is read at a secret index (this crate)

`Tls13Receiver::read` then loads `buf[at]` (`at` depends on the padding length) and dispatches on the content type
through a jump table, and `truncate(at)` follows. This is in the source, not made by the compiler, and the content type
has to be dispatched somewhere. The load's address can tell a cache observer the padding length to a cache line, which
is what the masked scan keeps from a timing observer. It is recorded here; no change is proposed.

## What was read and found free of secret-dependent jumps and loads

Build A. "Read" means the whole function's listing was followed; "jumps" means every conditional jump was listed with its
flag instruction and source line and classified, without following every instruction.

| Operation | How | What the jumps depend on; what is secret |
|---|---|---|
| `weier::Curve::select_entry` (a symbol for N = 6, 8, 9; inlined into `mul` below that) | read for N = 6, jumps for the others | one jump, the loop over the 16 entries. The digit (secret) goes only through `xor`, `dec`, `sar` into the mask; all entries are read with `movdqu` at offsets from the loop counter |
| `weier::Curve::mul` (N = 3, 4, 5, 6, 8, 9, the widths instantiated) | jumps, and the digit and select code for N = 4 | table construction (`i % 2`, the count to 16), the window counter, the select loop bound. The scalar `k` (secret) is loaded at index `w >> 4` (public) and reaches only the select mask. No jump on a digit |
| `Curve::{add, double}`, which `mul` calls | jumps | `a_is_minus_3`, a constant of the curve (public) |
| `mont::Field::mul` (N = 3 to 9) | jumps | none for N = 3 and 4, a limb loop for N = 5 to 9. The final subtraction is a mask (`setb`, no jump) |
| `mont::Field::pow` and so `inv` (N = 3 to 9) | jumps | loop counters and the digit of the exponent `e`. `e` is public at every caller in `src/` (`m - 2`, and square-root exponents): `je` after `and rax, 15` and the load of `table[digit]` are on `e`, not on the base |
| `ct_select` in `Uint::ladder` | read | lengths and loop counters. The digit (secret) goes only into the mask; every entry is read |
| `bignum::Mont::{mul, sqr, add}` | read | limb counts, loop counters and bounds checks of indices. Carries and borrows stay in registers (`setb`, `adc`); the carry propagation of `sqr` runs to its fixed end; the final subtraction is a mask |
| `Uint::secret_pow_bits`, `secret_pow_core` | jumps | allocation, `base >= m` (public base and modulus), `exp.bits() > nbits` (the top limb of `d` goes through `bsr`; the jump only rejects, which a valid key never does). The `memcpy` length is the limb count of `d`, as `secret-flow.md` records |
| `Uint::rsa_private_block` | jumps | allocation, lengths, the bits of `e` (public), the self-check verdict (a fault report). No call to `memcmp` |
| `ct::eq` | read | the two lengths and the loop counter. The OR accumulator is stored and reloaded (`black_box`) and turned into the result with `dec`, `shr`, `and` |
| `decrypt_pkcs1_v15`, the scan | read | the block length. `is_zero_u8`, `select_u64` and `seen` are masks. The verdict: F1 |
| `decrypt_pkcs1_v15_fixed` | read from the decrypted block on, jumps for the rest | lengths only. The verdict becomes a mask by `neg`, `sbb` (Thumb: an `it` block with `movne`), and the select between fallback and message does not branch on it |
| `last_nonzero` (both copies) | read | the buffer length; the maximum is `pmax` or `cmova`. The one jump after it is on "no non-zero octet" (an authenticated violation) |

Loads with a register index in the functions marked "read" use loop counters or public offsets only.

## What remains

The row is not done. Not read:

* Every instruction (and so every indexed load) of the functions marked "jumps", and the helpers they call:
  `Mont::{new, to_mont, to_mont_limbs, window_table, finish_fixed}`, `encode_limbs_be`, `Field::{add, sub}` beyond
  having no jump on a secret line. `Mont::new` runs on the secret primes in the CRT path. `rsa_crt_block` and
  `reduce_wide` had their jumps listed (F2) and were not otherwise read.
* The 84 inlined copies of `ct::eq`, among them the AEAD tag checks and the Finished comparison. Only the standalone
  function and the copy in `rsa_private_block` (jumps) were looked at.
* The other x86-64 targets beyond the RSA parses (`x86_64-unknown-linux-gnu`, and `x86_64-unknown-none`, which has no
  SSE and so different code), `thumbv7em` beyond the table above, `wasm32`, `thumbv6m`, `i686`; LTO, `target-cpu` and
  other optimisation levels; other compiler versions (the MSRV 1.85 in particular).
* Secret operations the row does not name (X25519, Ed25519, ML-KEM, ML-DSA, AES, GHASH, the DH ladder beyond
  `Uint::ladder`).

Nor does a reading of assembly say anything about variable instruction latency (`mul`, `bsr`, and on Cortex-M3 `umull`)
or about the processor below it.
