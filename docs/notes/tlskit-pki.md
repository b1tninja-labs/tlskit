# tlskit-pki: the adapter between pemkit, x509kit and tlskit

Member crate `tlskit-pki/` (workspace member, `std`, `unsafe` forbidden by the workspace lint table). Rows: ROADMAP M11,
tests `tlskit-pki/tests/*.rs`. First built 2026-12-04 as `tlskit-der` with its own PEM, base64 and key walking; rewritten the
same day as a **thin adapter** over the two first-party repositories that now own those jobs, and renamed `tlskit-pki` (the
crate no longer holds a DER codec; the name says what it is for). It is **not a certificate validator**: the core parses no
X.509 (D8), a later separate `tlskit-x509` crate is planned for path validation, and everything here that looks at a
certificate says DISPLAY ONLY and takes no trust decision.

## Who does what

| Repository (sibling checkout, path dependency) | Owns | Used here through |
|---|---|---|
| `pemkit` (`../../pemkit`) | strict base64, RFC 7468 PEM, PKCS#8 / PKCS#1 / SEC1 structure into neutral `RsaPrivate`, `EcPrivate`, `OtherPrivate`, the writers, `KeyError::Encrypted` | `pemkit::pem` (re-exported as `tlskit_pki::pem`), `pemkit::key::{parse_pem, parse_pkcs8, parse_rsa_pkcs1, parse_ec_sec1}`, `pemkit::oids::NamedCurve`, `pemkit::base64` (pin text) |
| `x509kit` (`../../x509kit`) | the certificate reader (strict DER), typed extensions, `Policy`, `Time` with Unix seconds, `SubjectPublicKeyInfo` and `KeyKind`, typed `Name`, the OID table, RFC 4514 / ISO / hex display helpers | `read`, `tbs.spki`, `tbs.extensions` and `ParsedExtension::decode`, `display::{Rfc4514, Iso, Oid, Hex}`, `oids::{SECP256R1, SECP384R1, SUBJECT_ALT_NAME, BASIC_CONSTRAINTS}` |
| `berkit` (`../../berkit/crates/berkit`) | the DER framing under both | only to read the `RSAPublicKey` inside a key BIT STRING (`tlskit-pki/src/spki.rs`, one function) and in `Error::Der` |
| `tlskit` (the core) | the primitives | `sha2`, `rsa`, `p256`, `p384`, `bignum`, `sigverify::PublicKeyMaterial` |

What stays in `tlskit-pki` (and is the only code here):

| Module | What | Why it cannot live in pemkit or x509kit |
|---|---|---|
| `key` | `EcPrivate` into `p256`/`p384::SecretKey` (curve OID mapping, exact scalar length, tlskit's range check, derived point equal to an embedded `publicKey`); `RsaPrivate` into `RsaPrivateKey` (`p * q = n`, `check_pair`); `Error::{EncryptedKey, KeyRejected, Unsupported}` mapping | they need tlskit's types; pemkit is neutral and does no arithmetic (`pemkit/docs/notes/tlskit-der-move.md`) |
| `spki` | x509kit `SubjectPublicKeyInfo` into `sigverify::PublicKeyMaterial` (RSA modulus and exponent, EC point checked on the curve, uncompressed only, whole-octet BIT STRING); SHA-256 certificate and SPKI fingerprints and pins; colon hex | tlskit's key shapes and `tlskit::sha2` |
| `summary` | the display summary assembled from x509kit's accessors; terminal safety (see request 2) | the summary is this tool's text, not a library type |

Deleted in the rewrite (now `pemkit`'s or `x509kit`'s, with their own tests): `base64.rs`, `pem.rs`, the PKCS#8 / PKCS#1 / SEC1
walks in `key.rs`, `der.rs`, `oids.rs`, `name.rs` (RFC 4514 renderer), `time.rs` (calendar arithmetic), the SPKI splitter
(`spki::parse`, `subject_public_key`), the SAN and basicConstraints decoders in `summary.rs`, the `PemError` type (pemkit's is
re-exported through `Error::Pem`), and the tests whose subject moved: `tests/pem.rs`, `tests/oids.rs`, the structural halves
of `tests/key.rs`, the time and name tests of `tests/summary.rs`, the PEM and depth-bound parts of `tests/hostile.rs`.

## API change for `tlskit-cli` (the only consumer)

`pem::decode_all` and `Block.der` became `pem::parse_all` and `Block.data` (the re-exported pemkit type);
`spki::spki_of_certificate(leaf).and_then(spki::public_key)` became `spki::public_key_of_certificate(leaf)`, because x509kit
splits a SPKI only as part of a certificate (request 1). `summary::Summary` now holds `version: Option<u8>` and the validity as
`not_before: String` (ISO text, what `Display` printed before) plus `not_before_unix: i64`, the same for `not_after`.
The CLI's integration tests pass unchanged. `summarize` also lost the old `DateTime` type; x509kit's `Time` carries the Unix
seconds.

Behaviour that differs from the first `tlskit-der`: a `PRIVATE KEY` whose algorithm pemkit does not know (Ed25519) is
`Error::Unsupported` as before, but the curve restriction is now tlskit's (`secp256r1` and `secp384r1`; another curve pemkit
names, such as `secp521r1`, is `Unsupported`); x509kit refuses a SAN with one non-IA5 `dNSName` as a whole (warning
`subjectAltName is malformed`, no names), where the old code did the same per extension; a `dNSName` is no longer
RFC 4514-escaped (it is a `GeneralName`, not an RDN value), only made terminal-safe; the validity of a certificate is
Unix seconds from x509kit rather than berkit text parsing in this crate.

## Decisions

1. **Strict DER, no BER.** RFC 5958 §2 says receivers MUST support BER; RFC 5915 §4 says SHOULD be prepared for BER (both read
   in the first build). pemkit offers `Encoding::Ber`; this crate asks for `Encoding::Der`, as before. A deliberate deviation
   and an owner decision: the switch is one constant in `key.rs`.
2. **Public keys.** RSA needs `rsaEncryption` with NULL parameters (RFC 8017 A.1); EC needs `id-ecPublicKey`, a `namedCurve` of
   `secp256r1` or `secp384r1`, and an uncompressed point that tlskit confirms lies on the curve. RFC 5480 §2.2¶3 lets
   implementations support the compressed form and §2.2¶5 says any first octet other than 02, 03, 04 must be rejected; a
   compressed point is `Unsupported` here because `PublicKeyMaterial::Ec` takes the uncompressed form, any other first octet
   is `Invalid` (RFC 5480 §2.2 re-read on 2026-12-04). The modulus and exponent are returned without leading zero octets and must be non-zero.
3. **Private keys.** The scalar of an EC key must have exactly the length of the order (RFC 5915 §3¶4, re-read on 2026-12-04: "an octet
   string of length ceiling (log2(n)/8)"); an embedded `publicKey` must equal the point derived from the scalar (RFC 5915 §3¶6
   says the field is a convenience that can always be recomputed); `parameters` may be absent inside PKCS#8, where the algorithm
   identifier names the curve (pemkit takes the hint). RSA: `p * q = n` through `tlskit::bignum` and `check_pair` must hold:
   a flipped bit in `d` or a prime is `KeyRejected`. Encrypted keys give `Error::EncryptedKey`; there is no password input and no
   decryption (pemkit's decryption row is open).
4. **Secrets.** pemkit's `RsaPrivate`, `EcPrivate`, `OtherPrivate` and `pem::Block` wipe their octets on drop (pemkit's own best-effort
   `zeroize`, not `tlskit::ct`); the converted tlskit key types redact `Debug` and wipe on drop; `PrivateKey` here prints its kind
   only; no `Error` carries input octets. Not covered: the caller's own copy of the PEM `String`, and the transient `Vec`s inside
   `Uint` during `p * q`.
5. **Summary (DISPLAY ONLY).** Every field comes from x509kit's typed values; subject and issuer are `display::Rfc4514` text (RFC 4514
   escapes, `#hex` for types without a string form), then passed through `terminal_safe`, which writes every control character
   (U+0000 to U+001F, U+007F and the C1 range U+0080 to U+009F) as `\XX` per UTF-8 octet. x509kit's renderer already does the first
   two ranges; the C1 range (U+009B is the 8-bit CSI) it leaves in the text. SAN shows `dNSName` (terminal-safe) and `iPAddress`
   (4 or 16 octets), counts other forms; `basicConstraints` shows `cA`, `pathLenConstraint`, `critical`; a malformed SAN or
   basicConstraints is a warning, not an error. The reader is x509kit's strict `Policy` (the default), so an input that breaks DER (an
   unordered multi-valued RDN, an encoded default `critical`) is a certificate error or an `Unparsed` extension warning, as with
   x509read before it. The crate never compares a date to a clock.

## Requests for the x509kit and pemkit owners (nothing was edited there)

Found while writing the adapter against `x509kit` head a29b27f and `pemkit` head 28ac01f, on 2026-12-04:

1. **x509kit: a public stand-alone `SubjectPublicKeyInfo` reader** (`SubjectPublicKeyInfo::decode(encoding: &[u8], policy: &Policy)`).
   Today a SPKI exists only inside a certificate (`spki::spki` is `pub(crate)`), so a PEM `PUBLIC KEY` block (RFC 7468 §13) cannot be read
   by itself; the adapter's tests carry such a key in a minimal generated certificate (`cert_around`, `tests/support/mod.rs`), and
   `tlskit_pki::spki::public_key` takes a `&SubjectPublicKeyInfo` from `read(..)` instead of the SPKI bytes it took before. With the
   decoder the byte-slice entry point comes back and `tlskit cert` could show a `PUBLIC KEY` file.
2. **x509kit: escape the C1 controls in `display::Rfc4514`** (U+0080 to U+009F) and expose the escaper for a `&str` value
   (`display::Escaped`), so that `terminal_safe` and the SAN path can be deleted. The adapter keeps the first tlskit-der rule that a
   hostile name cannot drive a terminal (`summary::c1_controls_are_hidden_too`).
3. **x509kit: `SubjectPublicKeyInfo::rsa_public_key()`** returning the modulus and exponent magnitudes (the `RSAPublicKey` of RFC 8017
   A.1.1, `rsaEncryption` only), and a `named_curve()` / `ec_point()` accessor pair. The adapter reads `RSAPublicKey` with berkit
   itself (one 25-line function) and is the only reason this crate still depends on berkit apart from `Error::Der`.
4. **pemkit: re-export `berkit::Error`** (or make `KeyError::Der` carry an opaque type), so that a consumer need not depend on berkit
   to name the error it gets. Today `Error::Der(berkit::Error)` is why `berkit` stays in `tlskit-pki/Cargo.toml`.

## Owner decisions

- **Name.** The member is `tlskit-pki` (was `tlskit-der`), changed in this one commit in the manifest, `Cargo.lock`, the CLI dependency,
  ROADMAP, README, AGENTS.md, PLAN.md, `docs/layout.md`, `docs/msrv.md`, `docs/notes/*`, `tests/smoke.rs`'s member list. The rename is easily
  reverted; say so if the owner prefers another name.
- **BER keys** (decision 1): accept `Encoding::Ber` or stay strict.
- **CI token.** The three sibling repositories are private: the workflow checks them out with the repository secret `SIBLINGS_TOKEN`
  (`docs/notes/workspace.md`, "CI and the siblings"). The secret was not created.

## Sources read

`rfc_info` for RFC 5915 (INFORMATIONAL, current). On 2026-12-04, through `rfc_read`: RFC 5915 §3 (cite: <https://www.rfc-editor.org/rfc/rfc5915.html#section-3>)
and its verified erratum 3962 (a parametrisation of ECParameters in the ASN.1, no effect here), RFC 5480 §2.2
(<https://www.rfc-editor.org/rfc/rfc5480.html#section-2.2>), RFC 8017 A.1.1 (<https://www.rfc-editor.org/rfc/rfc8017.html#appendix-A.1.1>).
Everything else the adapter relies on was read by the first build (RFC 7468, RFC 5958 §2, RFC 8017 A.1 and A.1.2, RFC 5480 §2.1 to
§2.2, RFC 5280 §4.1 to §4.2.1.9, RFC 4514, X.690 and X.680 clauses; see `docs/sources.md`) and now lives in pemkit's and x509kit's own notes
(`pemkit/docs/sources.md`, `x509kit/docs/sources.md`); it was **not re-read for this change**. Not read: RFC 5208 (obsolete), RFC 4519, the
RFC 5280 extension sections other than 4.2.1.6 and 4.2.1.9; the `RSA PRIVATE KEY` label has no RFC source (OpenSSL convention, unverified).

## Oracles

Listed in `docs/notes/oracles.md`: three throwaway key pairs (RSA 2048, P-256, P-384), their PKCS#8 / traditional / SEC1 / encrypted PEM
files, and four self-signed or CA-signed certificates, generated once with Git's `openssl.exe` (3.5.6). The expected fingerprints, SPKI pins,
serials, dates, names, modulus and EC points in `tests/support/mod.rs` and `tests/summary.rs` are what `openssl x509`, `openssl pkey`
and `openssl rsa -modulus` printed. No test runs OpenSSL.

## Tests that remain (and the ones that moved)

| File | Tests | Subject |
|---|---|---|
| `tests/adapter.rs` | 1 | PEM text to pin, fingerprint, summary, a PKCS#8 key signing and the certificate's key verifying through `sigverify`, PEM re-encode |
| `tests/key.rs` | 9 | scalars and RSA signing equal to OpenSSL's, labels, encrypted keys, secp256k1 refused, EC and RSA conversion refusals, PKCS#8 algorithm mapping, no secret in `Debug` or errors |
| `tests/spki.rs` | 10 and one ignored stub (the open row) | fingerprints and pins, subslice, RSA and EC keys equal to OpenSSL's, `sigverify` shape, RFC 7468 Figures 15 and 16, refusals, unused bits |
| `tests/summary.rs` | 11 | summary fields equal to OpenSSL's, Figure 16, display text, terminal safety (C0, C1, SAN), non-IA5 SAN warning, x509kit refusal |
| `tests/hostile.rs` | 8 | truncation, bit flips, depth bombs, huge lengths, damaged key PEM, SPKI truncations and flips, through the adapter's entry points |

Moved with their subject (no longer here): the RFC 4648 and RFC 7468 PEM vectors and the PEM damage sweeps (`pemkit`), the OID table check, the
name renderer, the calendar arithmetic and the DER nesting bound (`x509kit`, berkit), the PKCS#8 / PKCS#1 / SEC1 structural refusals
(`pemkit`).

## Mutation record (2026-12-04; one mutant at a time, each applied once to the source and reverted, `CARGO_TARGET_DIR=D:/temp/tlskit-derslim-mut`, 120 s cap per run)

Harness `D:/temp/derslim-mut.sh` (outside the repository; `perl` replaces one string, runs `cargo test -p tlskit-pki --no-fail-fast`, restores the
file). 39 mutants of the adapter code; the first run left three alive, each a missing assertion, now killed after the test was added (second run,
`D:/temp/derslim-mut2.sh`). `git status` was checked clean of source changes after each run.

| Mutant | Killed by |
|---|---|
| K1 `p * q = n` check disabled, K2 `check_pair` disabled | `key::rsa_conversion_refusals` |
| K3 scalar length `==` to `>=` | `key::ec_conversion_refusals` |
| K4 embedded public key comparison inverted | `adapter::...end_to_end`, `key::ec_keys_load_from_pkcs8_and_sec1...`, `ec_conversion_refusals`, `hostile::a_clean_certificate_survives_the_same_paths` and others |
| K5 curve hint P-256 mapped to secp384r1, K10 hint dropped | `key::ec_conversion_refusals` |
| K6 P-384 scalar length taken from P-256 | `key::pkcs8_algorithm_mapping`, `ec_keys_load_from_pkcs8_and_sec1...`, `ec_conversion_refusals` |
| K7 `KeyError::Encrypted` mapped to `Invalid` | `key::encrypted_keys_are_refused_by_name` |
| K8 `KeyError::NoKey` mapped to `Unsupported` | `key::the_labels_select_the_loader_and_other_blocks_are_skipped` |
| K9 `e` and `d` swapped in `RsaPrivateKey::from_be_bytes` | `key::rsa_loads_from_pkcs8_and_pkcs1...`, `rsa_conversion_refusals`, `debug_and_errors_show_nothing_secret` |
| S1 unused bits accepted | `spki::a_key_bit_string_with_unused_bits_is_refused_by_name` |
| S2 RSA NULL parameter not required, S4 on-curve check disabled, S5 compressed point accepted, S7 zero modulus accepted, S8 third integer accepted, S9 SEQUENCE tag unchecked | `spki::refusals` |
| S3 / S15 curve table swapped | `adapter::...end_to_end`, `spki::ec_points_match_openssl`, Figure 16 and verification tests |
| S6 point length `!=` to `<` | **survived the first run**; `spki::refusals` after adding a 66-octet point |
| S10 INTEGER tag unchecked in `RSAPublicKey` | **survived the first run**; `spki::refusals` after adding an OCTET STRING child |
| S11 pin over the certificate, S12 `:` separator | `adapter::...end_to_end`, `spki::fingerprints_match_openssl` |
| S13 modulus and exponent swapped in `material()` | `spki::the_material_has_the_shape_sigverify_takes` |
| S14 bit count off by the leading bits | `spki::rsa_modulus_and_exponent_match_openssl` |
| M1 C1 controls not escaped | `summary::c1_controls_are_hidden_too` |
| M2 subject taken from issuer, M13 notBefore from notAfter, M14 serial dropped | `summary::a_leaf_has_its_own_subject_and_its_issuers_name`, `ec_certificates_summarise`, Figure 16 |
| M3 IPv4 octets reversed, M11 other SAN entries not counted | `summary::the_rsa_certificate_summary_matches_openssl`, `display_text_...` |
| M4 critical flag dropped, M5 pathLen dropped, M6 whole-certificate fingerprint taken over the SPKI, M8 notAfter from notBefore | `summary::*` (named in the log) |
| M7 `spki_sha256` taken over the certificate | **survived the first run**; `summary::the_rsa_certificate_summary_matches_openssl` after adding the pin check |
| M9 `dNSName` not made terminal-safe | `summary::a_dns_name_with_a_control_character_is_shown_escaped` |
| M10 non-IA5 SAN warning dropped | `summary::a_dns_name_that_is_not_ia5_is_a_warning_not_a_name` |
| M12 unsupported key shown as `unreadable` | `summary::a_key_tlskit_cannot_use_is_named_by_its_algorithm_not_an_error` (added for this mutant; it was a gap before the run) |

Not mutation-tested: the `From` impls of `Error` other than the two mapped arms above, `Display` wording outside the substrings tested, the zeroization
in pemkit (best effort, not observable by a safe test), the sweeps' two-second bound, `pin_text` (pemkit's base64, tested there; the pin equals OpenSSL's
in `spki::fingerprints_match_openssl`), and `hex_upper` (x509kit's `Hex`).

## Sweeps (`hostile.rs`, no panic, no hang)

Every prefix of the four certificates and seven key files through the adapter's entry points (a strict prefix is never accepted as a certificate or key);
every single-bit flip of the three OpenSSL certificates, the RFC 7468 Figure 16 certificate and the four EC keys; a sample of RSA key flips (each
surviving flip costs a modular exponentiation); depth bombs from 1 to 5000 nested SEQUENCEs, 5000 levels of indefinite length and a deep field inside a
certificate-shaped input; eleven crafted length fields; truncations and flips of the three SPKI encodings, each carried in a freshly framed certificate;
damaged key PEM (every truncation, byte flips). Each call runs under `catch_unwind` and a 2 s bound.

## Verification of the sibling layout (2026-12-04)

The CI layout was simulated outside the repository, in `D:/temp/ci-sim/`: a fresh clone of branch `derslim` as `tlskit/` and fresh clones of the
three committed siblings (`berkit` 377f1be, `pemkit` 28ac01f, `x509kit` a29b27f; the untracked `x509read` is therefore absent, as in CI) beside it.
From `tlskit/`, `cargo build --workspace --locked` succeeded (so `Cargo.lock` is current and every path resolves), and the `smoke`,
`roadmap_rows`, `docs_sync` and `noleak` tests and the CLI's `commands` and `formats` tests passed. The GitHub workflow itself was **not run**.
Found on the way, not caused by this change: the CI job `no_std` runs `! grep -rnE '(^|[^a-z_])std::|extern crate std|use std' src`, which matches the
`extern crate std` and `std::thread_local!` lines of the test modules in `src/ct.rs` and `src/record_tls12.rs` on `main` too, so that step would fail
as written (owner: restrict the grep to non-test code, or exclude those two blocks).
