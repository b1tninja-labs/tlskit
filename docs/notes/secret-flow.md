# Where a secret reaches a branch, an index or a variable-time operation

Review of `src/` at commit `6c5e5c5` (main), for the M8 row "A reviewed list of every place a secret value reaches a
branch, an index or a comparison" and the M2 row `bignum::secret_operations_are_constant_time`. Method: every line of
the files named below was read; there was no disassembly, no `cargo asm`, and no measurement beyond the smoke test in
`tests/timing.rs`. A "no" in a table means "no such construct in the source". It does not mean "the compiler emitted
none": that is item D3 below, and nothing here measures it.

**Staleness.** The `aes-speed` and `pk-speed` branches rewrite `aes`, `gcm`, `bignum`, `mont` and `weier` internals.
Every finding about those files must be re-read against the merged code; a table lookup is exactly what a speed rewrite
introduces. The checklist is "Questions to ask of any rewrite" at the end.

Read: `ct`, `aes`, `cbc`, `gcm`, `chacha`, `hash` (Digest, Block), `sha2` (the 256-bit compress), `hmac`, `hkdf`, `prf`,
`aead`, `mont`, `x25519`, `weier`, `p256`, `p384`, `ecdsa`, `bignum`, `rsa`. Not read: `sha1` and the 512-bit SHA-2
compress (same shape as the 256-bit one, assumed alike: unverified), `wire`, `error`, `auth`. `record`, `tls12`,
`tls13` and `dtls` are placeholders at this commit and are not reviewed; their obligations are listed at the end.

## Status after the `wipe` branch (read against `main` at `f42ce7d`, after aes-speed and pk-speed)

The defect list below is the original review. This section records what changed and what did not. The merged
`aes`, `gcm`, `bignum`, `mont` and `weier` were re-read first: AES is bitsliced (no S-box table, no run-time
mask: `xtime`/`gmul` are `const fn`s for constants and the round constant), GHASH is a masked-operand
integer-multiply carry-less product (no per-bit mask at all), and `bignum` has no `ct_swap` any more (a
4-bit window with `ct_select`, whose mask is behind `black_box`). The `Curve::mul` window table is read
through a masked scan of all 16 entries, as question 1 at the end requires.

| Item | Status | What was done |
|---|---|---|
| D1 nonce, key copy, `Proj` | fixed, best effort | `ct::Secret<T>` (a `Deref` guard that `fill(0)`s and `black_box`es on drop, on every exit including `?`), `mont::SecretLimbs<N>` for limbs. `SecretKey::limbs()` returns a guard; `sign_scalar` guards `kl`/`k`, `km`, `kinv`, `dm`, `sm`, the point `k*G` and its y; `sign_deterministic` guards the `expose_bytes` copy and the nonce; `ecdh` guards the scalar limbs, the shared point, its affine x and y and the plain x, and clears its local `out` after copying it into the `SharedSecret` (`[u8; N]` is `Copy`). X25519 wipes ladder state and the unreduced result. The `Hmac` trait docs say the caller's MAC keeps what it keeps. |
| D2 `mod_exp_secret` | fixed | the exponent copy is allocated at width `k` (no freed shorter copy); `e`, table, base, `sel`, `acc`, `tmp`, `scratch` and the result are all guards, so the `r0`/`tmp` residue is covered on every path. |
| D3 masks behind `black_box` | done where a mask still existed | `cbc::lt_mask` (now not `const`), Poly1305 `keep_g`, the `rsa` fixed-decrypt mask. `ct_swap` and `Mont::mul` already were (pk-speed). `aes` and `gcm::gf_mul` have no run-time mask any more. Cost measured below. Generated code was still not inspected. |
| D4 `private_op` | restructured | `Uint::rsa_private_block`: the ladder, the public-exponent re-check (square-and-multiply over the public bits of `e`, on the limbs) and the encoding all stay fixed-width; the re-check compares two fixed-width encodings with `ct::eq`; no `>= n`, `rem`, `trim` or `bits()` touches the plaintext. The decrypted block is a guard. The one secret-dependent branch left is the re-check outcome (a fault). |
| D5 `decrypt_pkcs1_v15` | not removed (owner) | documented as oracle-shaped and local-use only; `decrypt_pkcs1_v15_fixed` is the documented safe form. `tests/tls12_support/mod.rs` (a test server) and `tests/rsa.rs` call the generic one, so making it `pub(crate)` would first need the test server moved to the fixed form. |
| D6 `expected` tags | fixed | GCM and ChaCha20-Poly1305 `open` hold the recomputed tag in a guard. `lt_vartime` is renamed `lt` with an honest doc. Hash working variables and CBC temporaries are untouched. |

**What wiping means here.** `unsafe` is forbidden, so there is no volatile store: a wipe is `fill(0)`, then
`black_box`, then a compiler fence, the same as `ct::zeroize`. It reaches the guarded value and nothing else:
not a register or stack slot the compiler copied it to, not the products inside `Field::mul`, not a `Vec`'s
earlier allocation after growth, not what a caller's `Hmac` keeps. A compiler that can prove the buffer dead
may still elide it; nothing here proves otherwise.

**Observability.** Wiping cannot be read back from safe Rust. Under `cfg(test)` every guard that drops records
whether it held a non-zero value and asserts that it is all zero after the wipe (`ct::observe`). Unit tests
assert exact counts: nine guards for `sign_deterministic`, eight for `sign_with_nonce`, five for `ecdh`, nine
for the ladder, sixteen for `rsa_private_block` plus its result block, one for the `expected` tag of each AEAD,
seventeen for a fixed RSA decrypt. Mutations done, each failing before it was reverted: the `kinv` guard removed
(8 instead of 9 in the ECDSA tests), the exponent guard `e` removed (8 instead of 9 in the ladder test), the
re-check disabled (the wrong-`e` test fails). Not mutation-checked, because nothing observes them: the
`black_box` on the masks. The post-condition assertion in `Drop` catches a wipe that does nothing.
`tests/wipe.rs` pins from outside that the fixed-width RSA path still answers correctly for blocks with leading
zero limbs and for signatures with a leading zero octet.

**Cost of the `black_box` masks** (std-only benchmark outside the repository, release, median of nine batches,
three alternating runs, baseline `main`): `cbc::check_tls12_padding` on a 512-octet record 0.110 to 0.132
microseconds (+20 percent of that helper, 22 ns, which is 0.09 percent of the 25.4 microsecond CBC decrypt of the
same record); ChaCha20-Poly1305 seal 64 B 0.238 to 0.240 and 1 KiB 1.39 to 1.39; AES-128-GCM seal 1 KiB 15.0 to
15.2 (noise); P-256 ECDH 90.5 to 87.7 and `sign_deterministic` 95.5 to 93.4 (noise, slightly faster); RSA-1128
`decrypt_pkcs1_v15_fixed` 526.8 to 523.3 (the fixed-width re-check replaces a `Uint` one and is no slower). The
one measurable slowdown is the padding helper, where `black_box` inside the 255-iteration loop stops the compiler
vectorising it.

## Findings that are real defects, ranked

None of these is a demonstrated timing leak. The code as written has no secret-indexed table, no per-bit branch on a
key, and no early-exit comparison of a secret. What the review found is residue (secrets left in memory), an
inconsistent use of the one barrier the crate relies on, a small variable-time spot on the RSA decrypt path, and one
oracle-shaped public function.

### D1. `ecdsa::sign_deterministic` copies the private key and the nonce and never wipes them (residue)

`let x = key.expose_bytes();` is a full copy of the private scalar and is not wiped on any path. In `sign_scalar` the
nonce limbs `k`, `km`, `kinv` and the key limbs `d.limbs()`, `dm` are plain `[u64; N]` locals; `sign_with_nonce` holds
`kl`. A leaked nonce gives the private key. `SecretKey::limbs()` is also called by `public_key` and `ecdh`, and `ecdh`
leaves the shared point (`Proj`: X, Y, Z) on the stack. Rust gives no guarantee about stack copies (see `ct.rs`), but the
explicit copies the code makes should be wiped, as `kk`, `v` and `t` already are.

Proposed code (a limb wiper and a guard type beside `mont::wipe`):

```rust
// mont.rs
pub(crate) fn wipe_limbs(buf: &mut [u64]) { crate::ct::zeroize_u64(buf); }

/// Secret limbs, wiped on drop.
pub(crate) struct SecretLimbs<const N: usize>(pub(crate) [u64; N]);
impl<const N: usize> Drop for SecretLimbs<N> { fn drop(&mut self) { wipe_limbs(&mut self.0); } }
```

Return `SecretLimbs<$n>` from `SecretKey::limbs()`, wrap `kl`/`k`, `km`, `kinv`, `dm` the same way, wipe `x` after the
`loop`'s single `break` (as `kk` and `v` are), and wipe the `Proj` coordinates after `ecdh`. Rank 1 because the nonce is
the most damaging single value in the crate to leave behind.

### D2. `bignum::mod_exp_secret` leaves secret intermediates and may copy the exponent (residue)

* `let mut e = exp.limbs.clone(); e.resize(mont.k, 0);` reallocates when `d` has fewer limbs than the modulus; the first
  allocation (a copy of `d`) is freed unwiped. Fix: `let mut e = vec![0u64; mont.k]; e[..exp.limbs.len()].copy_from_slice(&exp.limbs);`.
* At return `r0` (the result in Montgomery form; for RSA decryption that is the plaintext) and `tmp` (holds a previous
  `r0` or `r1`) are not wiped; only `r1` and `e` are. Fix: `let out = mont.finish(&r0); r0.fill(0); tmp.fill(0); black_box((&r0, &tmp)); out`.
* `RsaPrivateKey` derives `Clone`; each clone of `d` is a `Uint`, wiped on its own drop. Fine.

### D3. `bignum`'s masks are not behind `black_box`; `mont.rs`'s are (inconsistent barrier)

`mont::mask` and `ct::mask_u64` pass the mask through `core::hint::black_box`. `bignum::ct_swap` builds
`bit.wrapping_neg()` directly and `Mont::mul` builds `keep_diff.wrapping_neg()` directly, so the optimiser sees through
both and may turn the final subtraction or the ladder swap into a branch on secret data. The same is true of `aes` (the
`0u8.wrapping_sub(b & 1)` masks in `gmul`, which run at run time on key and state bytes through `sub_byte`),
`gcm::gf_mul` (`0u128.wrapping_sub(bit)`), `cbc::lt_mask`, and Poly1305's `keep_g`. `black_box` is documented as best
effort: a mitigation, not a proof. But the crate already relies on it in `ct` and `mont`, and these sites are the same
class of construct. Fix for bignum (two lines):

```rust
fn ct_swap(a: &mut [u64], b: &mut [u64], bit: u64) {
    let mask = core::hint::black_box(bit.wrapping_neg());
    /* unchanged */
}
// in Mont::mul
let mask = core::hint::black_box(keep_diff.wrapping_neg());
```

For `aes` and `gcm`, route the masks through `ct` helpers (`ct::mask_u8`, `ct::mask_u128`, to be added). The `const fn`
S-box helpers cannot call `black_box` in a `const` context on MSRV 1.85, so run-time use would need a non-const twin.
The real remedy for all of D3 is to inspect the generated code of one release build per target and record the result;
that cannot be done from a source review.

### D4. `RsaPrivateKey::private_op` runs variable-time `Uint` operations on a secret value (small leak, oracle-shaped)

`private_op` calls `public_op(&m)` with `m` the result of the private exponentiation. For `sign_*` `m` is the signature
(public). For the decrypt functions `m` is the padded plaintext, which is secret. `public_op` does `*x >= self.n`
(`cmp_limbs`: limb count, then a lexicographic compare that stops at the first differing limb), `mod_exp` does
`self.rem(m)` (early return on `self < d`), `Mont::finish` goes through `Uint::from_limbs`/`trim`, which pops zero limbs in
a data-dependent loop, and `to_be_bytes_padded` calls `bits()`. All of that depends on the number of leading zero limbs
of `m` and on where `m` first differs from `n`. For a conforming `00 02 ...` block the top limb is nonzero and below
`n`'s, so the difference is confined to rare cases (equal top limbs, short limb count), which is why this is ranked low;
but it is the place a Bleichenbacher timing oracle would sit. Fix: do the self-check on fixed-width limb slices (a
`pub(crate)` fixed-width `finish` that does not trim, and a compare of the re-encrypted block with `c` through `ct::eq` of
both `to_be_bytes_padded(k)` encodings). Also wipe the decrypted block: `decrypt_pkcs1_v15_fixed` returns a copy of the
tail of `em` and drops `em` (which holds the whole padded plaintext, including the premaster secret) unwiped; add
`ct::zeroize(&mut em)` before returning.

### D5. `RsaPrivateKey::decrypt_pkcs1_v15` is a public oracle (owner decision)

Variable-time padding parse (`position`, early `return Err`), documented as "an oracle if misused". Decision D9 in
ROADMAP says "No RSA decryption" while the code ships `decrypt_pkcs1_v15` and `decrypt_pkcs1_v15_fixed`. Options:
delete `decrypt_pkcs1_v15` (nothing in `src/` calls it; tests do), or make it `pub(crate)`. A decision, not a code fix.

### D6. Smaller points

* `gcm::Gcm::open` and `chacha::ChaCha20Poly1305::open_detached` leave `expected` (a valid tag for the supplied message,
  nonce and AAD) on the stack unwiped; `ct::zeroize` it after the compare.
* `mont::lt_vartime` is documented "variable-time: public inputs only" but its body is a fixed-length subtraction with no
  data-dependent branch, and it is called on the secret `d` in `SecretKey::from_bytes` and on the nonce in `in_range`.
  Not a leak (only its result is branched on, to reject), but the name misdescribes it; rename to `lt` and say so.
* `bignum::mod_inverse` (Euclid on `Uint`, branches on every operand) has no caller on a secret in `src/`; keep the
  "public values only" rule. `ecdsa` uses `Field::inv`, a fixed Fermat exponentiation.
* `ecdsa::sign_deterministic` passes the private key to the caller's `Hmac::mac`; what the caller's implementation keeps is
  out of this crate's hands. Say so in the trait docs.
* `Hmac`'s doc says its state is "overwritten on drop". It has no `Drop` of its own, but its `inner` and `outer` hash states
  have one (`Core256`, `Block`), so the claim holds transitively for SHA-2. True; recorded so nobody "fixes" it.
* Hash working variables `a..h` in `compress256` and CBC's `block`/`cipher`/`prev` are stack copies, not wiped (hygiene).

## Marks

CT = no secret-dependent branch, index or variable-latency instruction in the source (compiler output not inspected, D3).
VT = variable time: public inputs only. Platform: `u64`/`u128` multiplication assumed constant latency (false on some
embedded cores, as `mont.rs` says; true on x86-64 and AArch64 application cores).

| Primitive | Mark | Caveat |
|---|---|---|
| `ct::eq`, `is_zero_u8`, `mask_u64`, `select_*`, `zeroize*` | CT | length compare returns early (public); barrier is `black_box` |
| `aes` (computed S-box) | CT | no table; masks not behind `black_box` (D3); `Aes::new` branches on key length (public) |
| `cbc` encrypt, decrypt | CT | chaining is xor only; Lucky13 is the caller's duty |
| `cbc::check_tls12_padding` | CT | `valid` and `padding_len` are secret-derived; the caller must not branch before the MAC compare |
| `gcm` | CT | bit-serial GHASH with masks; tag compare is `ct::eq`; plaintext released only after the tag check |
| `chacha`, `poly1305` | CT | add, rotate, xor, 32x32 to 64 multiplies (platform); final reduction by mask |
| `sha2`, `sha1`, `Block` | CT (sha1 unverified) | indices are round numbers and lengths |
| `hmac`, `hkdf`, `prf` | CT | key and output lengths public; `Hmac::verify` uses `ct::eq` |
| `mont::Field` | CT | fixed loops, masks behind `black_box`; `pow` branches on its exponent, always a public modulus-derived constant |
| `x25519` | CT | fixed 255-step ladder, `cswap` by mask |
| `weier::Curve::{mul, add, double}` | CT | double-and-add-always over `64 N` bits, complete formulas, masked select; `to_affine` branches only when the result is the identity |
| `p256`, `p384` `ecdh`, `public_key` | CT | the range check in `from_bytes` branches on its outcome only to reject |
| `ecdsa` sign | CT | `r == 0`, `s == 0` and the retry on an out-of-range candidate are reject-only branches |
| `ecdsa` verify, `verify_der`, `parse_der`, `encode_der` | VT allowed | public inputs; the code in fact uses the CT `Curve::mul` |
| `bignum::mod_exp_secret` | CT (D2, D3) | ladder over `m.bits()` iterations; no blinding, no CRT |
| `bignum` all other operations | VT | public values only |
| `rsa` verify, encrypt | VT allowed | public key, signature, ciphertext; compares go through `ct::eq` anyway |
| `rsa` sign, `decrypt_pkcs1_v15_fixed` | CT core, VT edges (D4) | |
| `rsa::decrypt_pkcs1_v15` | VT, oracle (D5) | |

## Function by function

Columns: secret input, operation, branch / index / variable-time, why acceptable or the fix.

### `ct`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `eq` | both strings | `a.len() != b.len()` early return; xor accumulate; `is_zero_u8(black_box(acc))` | yes, on length only | Lengths are public: GCM and ChaCha compare a 16-octet tag after checking `tag_len`; `Hmac::verify` and `Digest::eq` compare digests of the hash's fixed length. |
| `is_zero_u8` | byte | `(x as u16 - 1) >> 8 & 1` | no | arithmetic |
| `mask_u64`, `select_u64`, `select_u32`, `select_bytes` | `cond` | `0 - cond`, and/or | no | mask behind `black_box`. `u32::try_from(mask & MAX).unwrap_or(0)`: the `Err` arm is unreachable and provably so, so no branch is expected (not checked). `select_bytes` asserts equal lengths (public). |
| `zeroize*` | the buffer | `fill(0)`, `black_box`, `compiler_fence` | no | best effort, documented |

### `aes`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `sub_byte`, `inv_sub_byte`, `ginv`, `gmul`, `xtime` | key and state bytes | `x^254` by fixed square-and-multiply, masked doubling, `rotate_left`, xor | no branch, no index | loop bounds 8 and 6 are constants. Masks are `0u8.wrapping_sub(b & 1)`, not behind `black_box` (D3). About a thousand operations per byte: slow by design. |
| `shift_rows`, `inv_shift_rows` | state | permutation `r + 4 * ((c + r) % 4)` | index depends on `c`, `r` only | public loop indices |
| `mix_columns`, `inv_mix_columns`, `inv_coeffs` | state | `xtime`, xor | no | |
| `add_round_key` | state, round key | xor | no | |
| `Aes::new` | key | length `match` (16, 24, 32); schedule loop with `i % nk == 0` and `nk > 6 && i % nk == 4`; `rcon = xtime(rcon)` | yes, on key length and loop index | both public; `sub_byte` on key words is the CT path above; words wiped |
| `encrypt_block`, `decrypt_block` | block, round keys | fixed `rounds` loop | no | `rounds` follows from the key length (public) |
| `Drop` | round keys | `zeroize` | no | |

Table lookups: none. The `Backend::ComputedConstantTime` statement matches the code. Early return on length:
`Aes::new`. Loop bound depending on a secret: none. `Vec` growth: none (arrays).

### `cbc`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `encrypt_in_place`, `decrypt_in_place` | plaintext, key | xor, `Aes` block call; `len % 16` check | branch on length only | public; stack copies not wiped (hygiene) |
| `write_tls12_padding` | none (padding is determined by the length) | `fill` | branch on length range | |
| `tls12_min_padding_len` | none | `%` on lengths | division by a public block length | |
| `check_tls12_padding` | decrypted record, in particular its last byte | early return `n < mac_len + 1`; reads `plain[n - 1]` and `plain[n - 2 - i]` for `i` in `0..255` with `if i + 2 > n { break }`; `lt_mask`; masked accumulate | no branch on a byte value; loop bound and indices depend on `n` (public) | Returns `valid` and `padding_len` (secret-derived; zero when invalid). `valid: bool` invites a branch before the MAC compare; the doc says not to. **Open for `record`:** `Tls12Padding::content_len` returns `None` when too short (a branch on a secret-derived length), and the MAC input length it implies is the Lucky13 channel, documented in the module and owned by the `record` row. |
| `lt_mask` | values below 2^63 | subtract, shift, negate | no | not behind `black_box` (D3) |

### `gcm`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `gf_mul` | `H` and the running value | 128 iterations; `z ^= v & (0 - bit)`; `v = (v >> 1) ^ (R & (0 - lsb))` | no; shift amount `127 - i` is the public loop index | masks not behind `black_box` (D3). No table indexed by `H`. |
| `Ghash::update_padded`, `finish` | ciphertext, AAD (public), `H` | `chunks(16)`, `gf_mul` | loop count and zero-pad copy depend on data length (public) | |
| `Gcm::new` | key | `Aes::new`, encrypt the zero block; `zero` wiped | no | |
| `Gcm::check` | none | length checks | yes, public | |
| `ctr_xor` | key, plaintext | counter blocks (counter is public), xor | no | block wiped per iteration; the final short chunk depends on length |
| `tag` | key, `H` | `Ghash`, `encrypt_block(J0)` | no | |
| `open` | expected tag | `ct::eq(&expected, tag)`; error returned before any decrypt | yes, on the compare's outcome | The outcome is the public accept or reject. A bad record costs less than a good one (no `ctr_xor`), which the peer learns from the alert anyway. `expected` not wiped (D6). |
| `Drop` | `h` | `h = 0`, `black_box` | no | `aes` wipes itself |

### `chacha` (`ChaCha20Poly1305`, `chacha20_block`, `Poly1305`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `quarter_round`, `chacha20_block`, `initial_state` | key, counter, nonce | add, xor, rotate; indices are constants and `i` | no | |
| `chacha20_xor` | key, data | counter overflow check; block loop; keystream wiped | branch on length | public |
| `Poly1305::new` | key halves `r`, `s` | masks and shifts of key words | no | clamping by constant masks |
| `Poly1305::block` | `r`, `h`, message | 26-bit limbs, 25 `u64` multiplies, carry chain; `u32::try_from(v).unwrap_or(0)` | no | the `Err` arm is unreachable (value is masked to 26 bits plus a carry) and should lower to no branch (not checked). Multiplies are 32x32 to 64 (platform). |
| `update`, `update_padded`, `finalize` | message (ciphertext, public), `h` | buffering by `fill` (public length); final reduction with `keep_g = (g4 >> 31) - 1` | no branch on `h` | mask not behind `black_box` (D3) |
| `tag` | key | one-time key from block 0, wiped | no | |
| `open_detached` | expected tag | `ct::eq`; error before decrypt | yes, outcome only | as GCM; `expected` not wiped (D6) |
| `Drop` | `r`, `h`, `pad`, `buf` | zero | no | |

### `hash` (`Digest`, `Block`), `sha2`, `hmac`, `hkdf`, `prf`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Digest::eq` | digest | `ct::eq` | no | |
| `Block::update`, `finish` | data (a key block, a PRF seed) | buffer by `used` and `total` | branches and indices on data length | public; `buf` wiped in `finish` and on drop |
| `compress256` (and the 512-bit twin, unverified) | message words, state | rotates, xor, add, `Ch` and `Maj` as boolean expressions; `K256` indexed by round number | no secret index | `w` wiped; `a..h` not (hygiene) |
| `Hmac::new` | key | `key.len() > block_len` chooses hash-then-pad; xor pads; pads wiped | branch on key length | public length |
| `Hmac::finalize`, `verify`, `mac` | key | `ct::eq` for `verify` | no | |
| `hkdf::extract`, `expand` | PRK, IKM | `prk.len() < OUTPUT_LEN` check; counter loop `1..=255` zipped with `okm.chunks_mut`; `prev: Option<Digest>` | branches on lengths and the (public) loop count; `if let Some(t)` is the first-block case | `Digest` wipes on drop. `info` for `expand_label` holds label and transcript hash only. |
| `expand_label_with_prefix`, `derive_secret*` | secret | `info` built in a fixed array; `ct::zeroize(out)` after copying to a `Digest` | branch on label lengths (public) | |
| `prf_parts`, `prf` | secret | `out.is_empty()` early return; `A(i)` chain of `Digest` temporaries | branches on lengths | |

Early returns on length in these modules: all on public lengths. `Vec` growth that depends on a secret: none (arrays
and `Digest`). `ecdsa::sign_deterministic` uses `Vec::with_capacity($len + hlen)` and extends by `hlen` while the length
is below `$len`, so it never exceeds the capacity and never reallocates.

### `mont` (`Field<N>`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `adc`, `sbb`, `mac` | limbs | `u128` arithmetic | no | `u128` multiply latency (platform) |
| `Field::mul` | both operands | CIOS loops over `N` limbs; final conditional subtraction `select(mask(hi or (borrow ^ 1)), d, t)` | no | **Montgomery conditional subtraction** is masked, mask behind `black_box` |
| `Field::add`, `sub`, `reduce_once` | operands | trial subtract or add, `select` | no | same |
| `select`, `cswap`, `mask`, `is_zero_bit` | mask, limbs | and, or, xor; `is_zero_bit` is `((acc or -acc) >> 63) ^ 1` | no | |
| `Field::pow` | base (secret); exponent (public) | `if (e[i / 64] >> (i % 64)) & 1 == 1 { r = mul(r, a) }` | yes, on exponent bits | the only caller is `inv`, with the exponent `m - 2`, a compile-time constant of the prime; the base is never branched on. A future caller with a secret exponent would be a bug. |
| `Field::inv` | `a` | Fermat, `pow(a, m - 2)` | no on `a` | `inv(0) = 0`, no special case |
| `to_mont`, `from_mont` | value | `mul` by `r2` or by 1 | no | |
| `lt_vartime` | either | `sub_n(a, b).1 == 1` | no, despite the name | D6 |
| `limbs_from_be/le`, `limbs_to_be/le` | scalar, key | byte loops with `i / 8`, `i % 8` | indices are loop counters | `assert!` on length (public) |
| `hex_limbs`, `to_mont_const`, `dbl_mod`, `Field::new` | none (compile-time curve constants) | `if` in `dbl_mod`, `panic!` in `hex_digit` | yes | evaluated at compile time for public constants only |
| `wipe` | buffer | `ct::zeroize` | no | |

### `x25519`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `x25519` | scalar | clamp; 255-step loop `t = 254..0`; `kt = (kc[t / 8] >> (t % 8)) & 1`; `swap ^= kt`; `cswap(mask(swap))`; identical field-operation sequence per step; final `inv(z2)` | no | index `t / 8` is the public loop counter; the same 5 `mul`, 4 `sqr`, `add` and `sub` run for every scalar. `kc` wiped; `x2`, `z2`, `x3`, `z3` and temporaries are stack values and not. |
| `diffie_hellman` | result | `fold(0, or)` then `if acc == 0` | yes, on "is zero" | zero occurs exactly for a small-order peer (public); a valid exchange never takes it |
| `SecretKey`, `SharedSecret` | key | wipe on drop; redacted `Debug` | no | |

### `weier`, `p256`, `p384` (macro `nist_curve_api`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Curve::add`, `double` | coordinates | complete RCB formulas over `Field` | no | no special case for identity or equal points |
| `Curve::mul` | scalar | `for i in (0..64 * N).rev()`: `double`, `add`, `select(mask(bit))` | no | fixed `64 N` iterations (leading zero bits cost the same); no window table, no precomputation: **no table lookup in the EC code at all**. The start point is the identity, which the complete formulas accept. |
| `Curve::to_affine` | `p.z` | `is_zero_bit(z) == 1` returns `None`, else Fermat `inv` | yes, only when the result is the identity | unreachable for a validated peer and `d` in `[1, n-1]` (n prime, cofactor 1); `ecdh` and `sign_scalar` turn it into an error |
| `on_curve` | public key | `is_zero_bit(diff) == 1` | yes | public point |
| `SecretKey::from_bytes`, `from_random_octets` | key bytes | length checks; `is_zero_bit(d) == 1 or !lt_vartime(d, n)` | yes, on the outcome | reject-only; a valid key takes the same path |
| `SecretKey::limbs`, `expose_bytes` | key | copies | no | residue: D1 |
| `SecretKey::public_key` | key | `Curve::mul`, `to_affine(..).expect(..)` | panic only on the identity (unreachable) | |
| `PublicKey::from_sec1_uncompressed`, `PartialEq` | peer data | checks, derived `==` on arrays | yes | public |
| `ecdh` | key | `Curve::mul`, `to_affine`, `from_mont` | no | shared point left on the stack: D1 |

### `ecdsa`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `digest_to_scalar` | digest (public) | `digest.len() > $len`, `reduce_once` | branch on length | public |
| `sign_scalar` | `d`, `k` | `Curve::mul(k, G)`; `to_affine(..)?`; `is_zero_bit(r) == 1`; `inv(k)` by Fermat; `s = k^-1 (e + r d)`; `is_zero_bit(s) == 1` | yes, on `r == 0`, `s == 0`, identity | each has probability about 2^-256 and only rejects the nonce; **no variable-time inversion of the nonce** (`Uint::mod_inverse` is not used) |
| `sign_with_nonce` | nonce | length checks; `in_range(&kl)` | yes, reject-only | |
| `sign_deterministic` | `d`, RFC 6979 state `K`, `V` | HMAC calls through the caller's `Hmac`; `while t.len() < $len`; `if in_range(&k)` else regenerate | yes: the generation loop and the retry | trip counts are fixed by lengths; the retry reveals that a rejected candidate (never used) was out of range (about 2^-32 on P-256), which RFC 6979 accepts; `kk`, `v`, `t` wiped; `x` and `k` not (D1) |
| `verify`, `verify_der`, `parse_der`, `take_integer`, `encode_der` | none (public) | all VT | yes | public; `x_mod_n(&x) == r` is an array compare of public values; `encode_der` branches on leading zeros of the public signature |

### `bignum` and `rsa`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Uint::from_be_bytes` | any | `take_while(zero)`, `trim` | yes, on leading zero octets and limbs | public, except `RsaPrivateKey::from_be_bytes(d)` at load time (leading zeros of `d`, once) |
| `Uint::bits`, `bit`, `is_odd`, `is_zero`, `is_one`, `Ord`, `Eq` | any | `leading_zeros`, `get`, compares | yes | VT by contract (module docs) |
| `Uint::add`, `sub`, `mul`, `shl`, `shr`, `divrem`, `rem`, `mod_mul`, `mod_inverse`, `mod_exp` | any | data-dependent loops, `Vec` growth, carries | yes | VT by contract. None is called on a secret in `src/`: `mod_inverse` and `mod_exp_secret` have no other caller; `mod_exp` is called by `public_op` (see D4) |
| `Mont::new` | modulus | doubling loop with an `ge_wide` branch | yes, on the modulus | the modulus is public in every use here (`n` of a public key). **If CRT is ever added, `p` and `q` are secret and `Mont::new` on them leaks them**: a constant-time `R mod n` is needed first. |
| `Mont::mul` | operands | CIOS with `vec![0u64; k + 2]` and `diff` allocations; `keep_diff` mask | no | allocation size is `k` (public); `t`, `diff` wiped; mask not behind `black_box` (D3). A heap allocation per multiply is timing noise and an allocator side channel (public sizes). |
| `Uint::mod_exp_secret` | exponent `d` | `self >= m` (public base); `exp.bits() > nbits`; ladder `i in (0..nbits).rev()`, `b = (e[i / 64] >> (i % 64)) & 1`, `ct_swap`, two `Mont::mul` per bit | branch on the bit length of `exp` only to reject; index is public | trip count is `m.bits()`, not `exp.bits()`, so a short `d` costs the same. **No blinding, no CRT.** Residue: D2. |
| `ct_swap` | bit | mask xor swap | no | not behind `black_box` (D3) |
| `RsaPublicKey::verify_pkcs1_v15`, `verify_pss`, `recover`, `public_op`, `encrypt_pkcs1_v15` | none | all VT | yes | public key, signature, ciphertext; re-encode and `ct::eq`. `verify_pss` branches on separator and zero bytes of a `DB` derived from a public signature. |
| `RsaPrivateKey::from_be_bytes` | `d` | `is_odd`, `d >= n` | yes, load time, reject | |
| `private_op` | `d`; and `m` for decrypt | `mod_exp_secret`, then `public_op(&m) != *c` | yes, on `m` | D4 |
| `sign_pkcs1_v15`, `sign_pss` | `d` (salt is not secret: it is in the signature) | `emsa_*` (public), `private_op` | no on `d` | output is public |
| `decrypt_pkcs1_v15_fixed` | plaintext | mask accumulation `bad or= ...` over `em[2..sep]`, mask select of `fallback` | no branch on `em`; `sep = k - l - 1` is public | `u32` mask not behind `black_box` (D3); a `private_op` self-check failure returns `fallback` (reveals a fault only); `em` not wiped (D4) |
| `decrypt_pkcs1_v15` | plaintext | `position`, early returns | yes | D5 |

### The specific items asked for

* **Public-input-only variable-time paths:** `ecdsa::{verify, verify_der, parse_der, encode_der}`,
  `PublicKey::from_sec1_uncompressed`, `RsaPublicKey::*` including `Uint::mod_exp` with `e = 65537`, all `bignum`
  arithmetic, `Mont::new`, `hex_limbs`, `dbl_mod`.
* **`lt_vartime`:** the body is branch-free; the name overstates the leak (D6).
* **Montgomery conditional subtractions:** `mont::Field::{mul, add, sub, reduce_once}` and `bignum::Mont::mul`, all masked;
  only the `mont.rs` ones are behind `black_box` (D3).
* **`black_box` reliance:** `ct::{eq, is_zero_u8, mask_u64, zeroize*}`, `mont::mask`; wipes only in `bignum::Uint::drop`,
  `Mont::mul`, `mod_exp_secret`, `gcm::Gcm::drop`, `chacha::Poly1305::drop`. Not covered: `aes`, `gcm::gf_mul`, the
  `chacha` final reduction, `cbc::lt_mask`, `bignum::ct_swap` and the `Mont::mul` mask.
* **Table lookups:** none indexed by a secret anywhere in `src/` at this commit: the S-box is computed, GHASH has no
  table, the EC multiplier has no window, SHA-2 and ChaCha index by round number. The tables that exist are `K256`/`K512`
  (round constants, public index).
* **Early returns on length:** `ct::eq`, `Aes::new`, `hkdf::expand`, `Aead::check`, `cbc::*`, `check_tls12_padding`
  (`n < mac_len + 1`), `ecdsa` signature width, `rsa::decrypt_*` (`ct.len() != k`). Each is a length visible on the wire.
* **Loop bounds that depend on a secret:** none. Closest: the retry `loop` in `ecdsa::sign_deterministic` (reject-only),
  `check_tls12_padding` (fixed 255, shortened only by the public `n`), `mod_exp_secret` (the public modulus width),
  `Field::pow` (public exponent).
* **`Vec` growth that depends on a secret:** none. `Uint` trims and grows only in the VT operations (D4 names the one place
  a secret meets `trim`); `mod_exp_secret`'s `resize` is D2.
* **Comparison functions:** `ct::eq`, `Digest::eq`, `Hmac::verify`, the GCM and ChaCha tag checks (CT); `rsa` verify (CT
  compare of public values); `Uint` `Ord`/`Eq` (VT); `PublicKey`'s derived `PartialEq` (VT, public); `lt_vartime` (D6);
  `ecdsa::verify`'s `x_mod_n == r` (array `==`, public).

## What `tests/timing.rs` does and does not show

Three `#[ignore]`d tests, run by hand, release, one thread (`cargo test --release --test timing -- --ignored --nocapture
--test-threads=1`): `ct::eq` early versus late mismatch with a positive control (a naive early-exit compare, which must come
out far below 1.0 or the harness is blind); X25519 with an all-zero versus an all-one free-bit scalar; AES-128-GCM
`open_detached` with the tag differing in the first versus the last octet. They print the ratio of medians of interleaved
batches. Assertions: the control below 0.5, the others between 0.5 and 2.0. The tests carry `#[ignore = "timing smoke
test, ..."]`; `tests/roadmap_rows.rs` was changed to exempt that prefix from its orphan-stub check, because no row names
them. One run on the review machine (Windows 11, release, three tests on parallel threads, so noisier than the documented
command): GCM 1.026, X25519 0.996, `ct::eq` 0.988, control 0.001.

What this cannot show: a leak of a few percent (a ratio inside 0.5 to 2.0 is not a pass in any statistical sense; there is
no confidence interval); anything about inputs other than the two extremes; and the GCM test is insensitive to the tag
compare itself, because the bit-serial GHASH costs thousands of times more than a 16-octet compare, so it only shows that
the open path does not return early on a bad tag. The `ct::eq` test covers one length and one compiler. A real test needs
dudect-style t-tests over many more samples. None of it reads generated code. The only mutation done is the harness's own
positive control (the naive compare is seen at 0.001); no mutation of `src/` was made because this task does not edit `src/`.

## Questions to ask of any rewrite (aes-speed, pk-speed)

1. Does any array or table index depend on a key, state or scalar byte? Window tables in `Curve::mul` need a masked scan
   of the whole table; T-tables are not acceptable; a bitsliced S-box is, if it is branch- and index-free.
2. Does any `if`, `match`, `?`, `min`, `max`, `unwrap_or`, short-circuit `&&`/`||`, `position`, `any` or `all` touch a
   secret-derived value?
3. Is each mask built through `ct::mask_*` or `mont::mask`? Is the final Montgomery subtraction still a mask?
4. Is every loop trip count a function of public sizes only (modulus width, `64 N`, record length)?
5. Does any `Vec` grow, `resize`, `clone` or `to_vec` hold a secret (leaves an unwiped copy)?
6. Is every new copy of a key, scalar or nonce wiped on every exit, including `?` returns?
7. If CRT is added to RSA, `p` and `q` are secret: `Mont::new` and `Uint::rem` need constant-time versions.
8. Run the timing test, and read the release disassembly of the hot loop for conditional jumps on secret-dependent flags.

## What remains for the two ROADMAP rows (both stay `[open]`)

* `bignum::secret_operations_are_constant_time`: needs (a) D2 and D3 fixed; (b) a measurement that is more than a smoke
  test (a dudect-style two-class t-test at 10^5 samples or more, or inspection of the generated assembly of
  `mod_exp_secret`, `Field::mul` and `Curve::mul` on each supported target); (c) a test that fails on regression, for
  instance a `cfg(test)` counter in `Mont::mul` showing the same multiply sequence for exponents of different Hamming
  weight (needs a hook in `src/`, which this task could not add).
* `robustness::secret_dependent_branches_reviewed`: this note is the review for `6c5e5c5`. The row can go `[ok]` when a test
  named in it exists and fails on regression; a feasible form is a source-level lint test that scans `src/` for forbidden
  constructs (`position(`, `.contains(`, `unwrap_or` on masks, `as usize` indexing on named secrets) against an allow-list
  that mirrors this note's tables. It also depends on the D-findings being fixed or accepted by the owner, on `record`
  computing the MAC over a data-independent amount of input (Lucky13), and on repeating this review for `record`, `tls12`,
  `tls13` and `dtls`, which are placeholders now.
