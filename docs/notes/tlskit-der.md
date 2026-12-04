# tlskit-der: PEM, key loading and certificate display for the tools

Member crate `tlskit-der/` (workspace member, `std`, `unsafe` forbidden by the workspace lint table). Rows: ROADMAP M11,
tests `tlskit-der/tests/*.rs`. Written 2026-12-04. It is **not a certificate validator**: the core parses no X.509 (D8),
a later separate `tlskit-x509` crate is planned for path validation, and everything here that looks at a certificate says
DISPLAY ONLY and takes no trust decision.

## What is reused and what is built

The first brief asked for a DER reader here. The coordinator redirected: the portfolio already has first-party Rust ASN.1,
so this crate is a layer on top of it and holds no DER parser of its own.

| Reused (path dependencies, first-party) | For |
|---|---|
| `berkit` (`D:\code\berkit\crates\berkit`, public repository b1tninja-labs/berkit): `tlv::{Tlv, Limits}`, `Mode::Der`, `integer`, `bitstring`, `oid`, `boolean`, `strings`, `time`, `tag` | every TLV read, minimal lengths, no indefinite form, bounded depth and length, minimal INTEGER, BIT STRING unused bits, OID contents, string alphabets, RFC 5280 time text |
| `x509read` (same checkout, `crates/x509read`): `read`, `Certificate`, `Name`, `Extension`, `Time` | the Certificate walk: SPKI encoding, serial, issuer and subject RDNs, validity text, extensions |
| `tlskit` core: `sha2`, `ct::zeroize`, `rsa`, `p256`, `p384`, `bignum`, `sigverify::PublicKeyMaterial` | fingerprints, key types, the shape the verification helper takes |

| Built here | Module |
|---|---|
| strict base64 (RFC 4648 alphabet, canonical bits) | `base64` |
| PEM decode and encode, RFC 7468 | `pem` |
| `SubjectPublicKeyInfo` to `sigverify::PublicKeyMaterial`, RSAPublicKey, ECPoint, SHA-256 fingerprints, pin text | `spki` |
| PKCS#8 / PKCS#1 / SEC1 private keys into `RsaPrivateKey` and `p256`/`p384::SecretKey` | `key` |
| certificate summary, RFC 4514 name text, calendar arithmetic | `summary`, `name`, `time` |
| the OID constants (DER contents) and dotted text | `oids` |

The dependency is `berkit = { path = "../../berkit/crates/berkit" }` and the same for `x509read`: a sibling checkout of
`D:\code\berkit` next to `D:\code\tlskit` (the portfolio convention). `x509read` was an uncommitted work in progress in
that checkout when this crate was built (not edited here); if its API moves, this crate follows. `tests/smoke.rs` now
declares the two siblings explicitly (`SIBLINGS`) and allows them for non-core members only; the core `tlskit` still has no
dependency of any kind (`smoke::manifest_declares_no_dependencies`). CI needs a checkout of `berkit` at `../berkit`
(see "Owner decisions").

## Sources read (primarysource, 2026-12-04)

`rfc_info` first: RFC 7468 PROPOSED STANDARD current; RFC 5280 current (updated by several RFCs, none read); RFC 5958
current, obsoletes RFC 5208 (so RFC 5958 was read, not RFC 5208); RFC 8017 INFORMATIONAL current; RFC 5480 current;
RFC 5915 INFORMATIONAL current; RFC 4514 current; RFC 4648 current.

| Source | Sections read | Used for |
|---|---|---|
| RFC 7468 (`RFC 7468 §2 "General Considerations"`, cite: <https://www.rfc-editor.org/rfc/rfc7468.html#section-2>) | §2, §3 (Figures 1 to 3), §4, §10, §11, §13, §14, Appendix A, Appendix B; errata 4508 | PEM grammar, label rule, tolerances, the four examples used as vectors |
| RFC 4648 (§10 read; §3.5 seen in a search hit) | §10 test vectors; §3.5¶2 "decoders MAY choose to reject" non-zero pad bits | base64 vectors; the canonical-bits policy |
| RFC 5280 (`§4.2.1.6 "Subject Alternative Name"`) | §4.1 to §4.1.2.9, §4.2.1.6, §4.2.1.9, A.1 (OID lines by `rfc_grep`) | Certificate layout, time profile, SAN, basicConstraints, attribute OIDs |
| RFC 5958 | §2 and its errata (2653, 8490: editorial) | PrivateKeyInfo / OneAsymmetricKey, versions, `[0]`, `[1]` |
| RFC 8017 | A.1, A.1.1, A.1.2, Appendix C ¶9-¶10 (prints the DER of `pkcs-1`) | RSAPublicKey, RSAPrivateKey, rsaEncryption |
| RFC 5480 | §2.1, §2.1.1, §2.1.1.1, §2.2 | id-ecPublicKey, namedCurve, secp256r1, secp384r1, ECPoint, point prefix rule |
| RFC 5915 | §3, §4 and errata 2698, 3962 | ECPrivateKey, "EC PRIVATE KEY" label |
| RFC 4514 | §2 to §2.4, §3¶16 (short names via `rfc_grep`) | name text, escapes, `#hex` form |
| X.690 (02/2021) and X.680 (02/2021) PDFs under `D:\reference\itu\corpus`, `pdftotext -layout` (the `itu` index was not used) | X.690 8.1.2.2, 8.1.2.4, 8.1.3, 8.2, 8.3, 8.6, 8.8, 8.19, 10.1, 10.2, 11.1, 11.2, 11.5 to 11.8; X.680 Table 8 and Table 10, 46.3, 47.3 | read to check berkit's rules and the string tag numbers (the extraction of Table 8 is garbled: 19 PrintableString and 22 IA5String were read off its row alignment and Table 10) |

Not read: RFC 5208 (obsolete), RFC 4519 (attribute short names beyond RFC 4514 §3), RFC 4648 beyond §10 and the §3.5 hit,
RFC 8017 outside Appendix A and C, the RFC 5280 extension sections other than 4.2.1.6 and 4.2.1.9, any RFC for the
labels `RSA PRIVATE KEY` (OpenSSL convention, **unverified** against an RFC; RFC 5915 §4 names `EC PRIVATE KEY` only).

## Decisions

1. **Strict DER, no BER.** RFC 5958 §2 says receivers MUST support BER; RFC 5915 §4 says SHOULD be prepared for BER. Keys
   are read in berkit's DER mode. `openssl` writes DER; a BER key is refused with a typed error. Deliberate deviation.
2. **PEM**: text before the first block is ignored (RFC 7468 §2¶1), blank lines between blocks are fine, anything else
   between or after is `Garbage` (the brief: reject garbage between); `-----END` label must equal `-----BEGIN` (§2¶2 lets a
   parser ignore a mismatch; refused here); headers (`Proc-Type:`) are refused (§2¶5), and when the key loader sees
   `ENCRYPTED` near one it says `EncryptedKey`; blank lines or inner blanks in the base64 are refused (Figure 3); any line
   width is accepted if every non-final line is a whole number of four-character groups (§2¶8 MAY); trailing blanks and
   CRLF/CR/LF are accepted; base64 padding is required and its unused bits must be zero (RFC 4648 §3.5 lets a decoder
   reject: policy); `encode` writes Figure 3 (64 columns, LF, final newline) and reproduces RFC 7468 Figures 12, 13, 15, 16
   byte for byte. Bounds: 16 MiB of text (RFC 7468 Appendix B¶10 calls 16 KiB large for one structure; bundles are bigger),
   4096 blocks, 1024 characters per line. Lines are read lazily, so a text of only line ends costs no memory.
3. **Public keys.** RSA needs `rsaEncryption` with NULL parameters (RFC 8017 A.1: "SHALL"); EC needs `id-ecPublicKey`,
   a `namedCurve` of `secp256r1` or `secp384r1`, and an uncompressed point (RFC 5480 §2.2: compressed `02`/`03` is allowed by
   the RFC but `PublicKeyMaterial::Ec` takes the uncompressed form, so it is `Unsupported`; any other first octet is
   `Invalid`) that tlskit confirms lies on the curve. The modulus/exponent are returned without leading zero octets and
   must be non-zero; no size policy (tlskit refuses a modulus under 1024 bits when the key is built).
4. **Private keys.** PKCS#8 versions 0 and 1; attributes `[0]` and `publicKey [1]` are skipped, `[1]` only in version 1.
   RSA: version 0 only (multi-prime is `Unsupported`), all nine integers positive, `p * q = n` through `tlskit::bignum`, and
   `RsaPrivateKey::check_pair` must hold: a flipped bit in `d` or a prime is `KeyRejected`. EC: the scalar octet string must
   have exactly the length of the order (RFC 5915 §3¶4); `parameters` may be absent inside PKCS#8 (the algorithm identifier
   gives the curve), must agree when both are present, and bare SEC1 without parameters is refused; an embedded
   `publicKey` must equal the point derived from the scalar. Encrypted keys: `ENCRYPTED PRIVATE KEY`, an
   `EncryptedPrivateKeyInfo` handed to the PKCS#8 loader, or a `Proc-Type: 4,ENCRYPTED` block all give `Error::EncryptedKey`.
   There is no password input and no decryption.
5. **Secrets.** `pem::Block` zeroizes its decoded octets on drop (`ct::zeroize`, best effort, the same caveat as the core)
   and its `Debug` prints the label and the length; the base64 working buffer is zeroized; `PrivateKey` is a thin enum over
   tlskit's key types, which redact `Debug` and wipe on drop; no `Error` carries input octets. Slices of the secret that the
   loaders borrow are not copied. Not covered: the caller's own copy of the PEM `String`.
6. **Summary (DISPLAY ONLY).** Subject and issuer are RFC 4514 text (RDNs last to first, `+` joins a multi-valued RDN in
   encoded order, `CN L ST O OU C STREET DC UID` short names, everything else dotted OID with `#hex` of the value; values
   other than UTF8String, PrintableString and IA5String are `#hex` as §2.4¶1 says). Every control character (U+0000 to U+001F,
   U+007F, U+0080 to U+009F) is written `\XX` per UTF-8 octet, so a hostile name cannot drive a terminal; the same escaping
   applies to `dNSName`. SAN shows `dNSName` and `iPAddress` (4 or 16 octets, else a warning), counts other forms.
   `basicConstraints` is shown with `cA`, `pathLenConstraint` and `critical`. A malformed SAN or basicConstraints is a
   warning, not an error. Dates are RFC 5280 text parsed by berkit and checked for a real calendar day here (berkit leaves
   that to the caller); `DateTime::unix_seconds` uses Hinnant's days-from-civil, checked against known values and a
   day-by-day calendar from 1970 to 9999. The crate never compares a date to a clock.
7. **Limits.** `max_depth` 32 (a certificate nests about 7), `max_content_length` 16 MiB, through berkit's `Limits`.

## Requests for the berkit owner (nothing was edited in berkit)

Found while building on `berkit` and `x509read` (`x509read` read as it was in the checkout on 2026-12-04, uncommitted):

1. `x509read` returns `subject_public_key_info` as an encoding only: a `SubjectPublicKeyInfo` accessor (algorithm OID,
   parameters encoding, key BIT STRING) would remove `spki::parse` from this crate.
2. No `Time` to calendar conversion: `berkit::time::Fields::is_calendar_date` exists, but no day number or Unix time, and
   `x509read::Time` returns only the content octets; a `Fields` for a `Time` and a `to_unix` would remove `time`.
3. No names: `Name` iterates RDNs and attributes, but an RFC 4514 renderer (with the escapes) is left to the caller; the
   `Attributes` iterator ends silently on a malformed attribute (`attribute(&tlv).ok()`), so a damaged RDN prints as if it
   were shorter. An error item would let a display tool say "damaged".
4. No extension decoders: `subjectAltName` and `basicConstraints` values come as DER contents; typed accessors (GeneralNames,
   BasicConstraints with the DEFAULT FALSE rule of X.690 11.5) are needed by every consumer.
5. `x509read` rejects an INTEGER version other than 0, 1, 2 although RFC 5280 §4.1.2.1¶2 says implementations SHOULD accept
   any version (it says so in its own docs); and it demands `Extension::critical` FALSE not be encoded (DER 11.5), which is
   right but turns the extension into `Unparsed`; both are fine for a display reader but should be a documented option.
6. No PKCS#8, RSAPrivateKey or ECPrivateKey readers (not x509, but the same borrow-from-input style would fit a `pkcs` crate).
7. OID constants: no table of well-known OIDs with their DER contents; this crate keeps its own in `oids` and checks each
   against berkit's encoder (`tests/oids.rs`).
8. Observed, not a defect: OpenSSL 3.5.6 (Git for Windows) writes a multi-valued RDN `OU=Unit+CN=...` in input order, not in
   DER SET OF order (CN `55 04 03` sorts before OU `55 04 0b`). `x509read::read` accepts that certificate (the tlskit-der
   test `ec_certificates_summarise` shows it), so berkit's DER mode does not check the SET OF order through `x509read`'s walk
   (berkit's typed layer checks it when the caller names the type; `x509read` does not).

## Owner decisions

- `tests/smoke.rs` was edited (the workspace agent's file): a `SIBLINGS` list of `(package, path)` allowed for non-core members,
  the path compared exactly, the sibling manifest read only when the checkout exists. The core is unaffected. The owner may
  prefer a different shape.
- CI (`.github/workflows/ci.yml`, not edited) needs `actions/checkout` of `b1tninja-labs/berkit` into `../berkit` before
  `cargo` runs, or the workspace does not resolve. Until then CI fails at `cargo metadata`.
- Whether `tlskit-x509` (path validation) is built on `x509read` or on this crate is open; this crate never validates.

## Oracles

Listed in `docs/notes/oracles.md`: three throwaway key pairs (RSA 2048, P-256, P-384), their PKCS#8 / traditional /
SEC1 / encrypted PEM files, and four self-signed or CA-signed certificates, generated once with Git's `openssl.exe`
(3.5.6). The expected fingerprints, SPKI pins, serials, dates, names, modulus and EC points in `tests/support/mod.rs` are what
`openssl x509`, `openssl pkey` and `openssl rsa -modulus` printed. No test runs OpenSSL.

## Mutation record (one mutant at a time, each applied to the source once and reverted, `CARGO_TARGET_DIR` under `D:/temp`)

Harness `D:/temp/claude/derwork/mut.py` (outside the repository). 65 mutants; 6 survived the first run: four were
weak or missing tests (S1, S6 and D3 had assertions loose enough to accept the neighbouring error, S4 had no test of
`material()`) and are now killed after the test was tightened or added; two remain as equivalent mutants (B5, T5). A
concurrent second copy of the harness interleaved its log once; the sources were checked pristine and the table was run
again alone.

| Mutant | Killed by |
|---|---|
| B1 padding character `=` changed | `pem::rfc4648_section_10_base64_vectors`, `rfc7468_examples_decode_and_re_encode_byte_for_byte`, others |
| B2 nonzero trailing bits accepted | `pem::base64_is_strict` |
| B3 value of `+` changed | `pem::rfc7468_examples_decode_and_re_encode_byte_for_byte` |
| B4 length not a multiple of four accepted | `pem::base64_is_strict` |
| B5 padding limit `> 2` to `> 3` | **survives, equivalent**: `Z===` still ends in `BadPadding` through the one-character quad |
| P1 END label mismatch ignored | `pem::malformed_boundaries_labels_and_bodies_are_refused` |
| P2 blank line inside the body accepted | same |
| P3 garbage between blocks accepted | `pem::text_before_the_first_block_is_ignored_but_not_between_or_after` |
| P4 header lines accepted | `pem::malformed_boundaries_labels_and_bodies_are_refused` |
| P5 wrap at 76 | `pem::encode_wraps_at_64_and_round_trips_every_length` |
| P6 short non-final line accepted | `pem::other_line_widths_are_accepted_in_whole_groups` |
| P7 text-size bound removed, P9 block-count bound removed | `pem::oversized_and_overfull_inputs_are_bounded` |
| P8 CRLF counted as two line ends | `pem::line_ends_blanks_and_a_missing_final_newline_are_tolerated` |
| P10 label may start with a hyphen | `pem::malformed_boundaries_labels_and_bodies_are_refused` |
| P11 empty body accepted | same |
| S1 EC point length unchecked | `spki::refusals` (after tightening to the message) |
| S2 on-curve check removed, S3 RSA NULL not required, S9 zero modulus accepted | `spki::refusals` |
| S4 `material()` swaps modulus and exponent | `spki::the_material_has_the_shape_sigverify_takes` (added) |
| S5 curves swapped | `spki::refusals`, `ec_points_match_openssl`, `the_rfc7468_certificate_in_figure_16_has_a_p256_key` |
| S6 hybrid prefix accepted | `spki::refusals` (after tightening) |
| S7 pin over the certificate, S8 `:` separator | `spki::fingerprints_match_openssl` |
| D1 BIT STRING unused bits accepted | `spki::a_key_bit_string_with_unused_bits_is_refused_by_name` (added: berkit alone refuses most cases, this one needs zero pad bits) |
| D2 nesting bound 64 | `hostile::the_nesting_bound_is_thirty_two_levels` |
| D3 negative INTEGER read as zero | `spki::refusals` (after tightening to the message) |
| K1 to K12 (encrypted detection, version bounds, `p*q=n`, `check_pair`, embedded public key, scalar length, curve conflict, multi-prime, legacy encrypted PEM, v1 with publicKey, RSA NULL in PKCS#8, EC version) | `key::encrypted_keys_are_refused_by_name`, `pkcs8_refusals`, `sec1_refusals`, `rsa_refusals` |
| N1 to N7 (RDN order, comma, controls, leading and trailing blanks, string types, `+`) | `summary::*` (named in the log) |
| T1 to T4 (epoch, century rule, Jan/Feb shift, leap term) | `summary::time_arithmetic_known_values`, `day_numbers_agree_with_a_day_by_day_calendar`, `time_text_is_the_rfc_5280_profile` |
| T5 UTC zone required | **survives, equivalent**: berkit's RFC 5280 parsers already refuse any zone but `Z` |
| U1 to U8 (IPv4 order, SAN IA5 check, pathLen, critical, fingerprint input, serial pad, subject/issuer swap, cA boolean) | `summary::*`; U2 by the added `a_dns_name_that_is_not_ia5_is_a_warning_not_a_name`, U7 by `a_leaf_has_its_own_subject_and_its_issuers_name` |
| O1 secp384r1 constant, O2 dotted separator | `oids::*` |
| H1 SPKI child count by indexing, H2 PKCS#8 child count by indexing, H3 negative INTEGER `panic!` | `hostile::well_framed_inputs_of_every_shape_are_refused_without_a_panic` |

Not mutation-tested: the zeroization calls (best effort, not observable by a safe test, the same limit as the core's
`ct::zeroize`), `Display` wording outside the substrings tested, and the `hostile` time bounds (2 s per input).

## Sweeps (`hostile.rs`, no panic, no hang)

Every prefix of the five certificates and seven key files through every reader (a strict prefix is never accepted as a
certificate or key); every single-bit flip of the three OpenSSL certificates, the RFC 7468 Figure 16 certificate and the
four EC keys; a sample of RSA key flips (each surviving flip costs a modular exponentiation); depth bombs from 1 to
5000 nested SEQUENCEs, 5000 levels of indefinite length and a deep field inside an SPKI-shaped input; eleven crafted
length fields (4-, 8- and 9-octet lengths, `ff`, indefinite, a length beyond the buffer, a tag of 11 octets); 4000+
well-framed inputs of every shape of 0 to 3 pool elements; truncations and flips of the SPKI encodings; damaged PEM
text (every truncation, byte flips) and pathological shapes (a million line ends, 10 000 BEGIN lines, a megabyte line,
100 000 short lines, a 100 000-character label). Each call runs under `catch_unwind` and a 2 s bound. Memory is bounded by
the input size (`Vec` of children per element, base64 buffer) and berkit's 16 MiB / depth 32 limits.
