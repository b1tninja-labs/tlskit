# Vectors that are not published vectors

Checked at the end of wave 1 (2026-12-04) by `grep -rniE "python|openssl|hashlib|Command::new|std::process" src
tests Cargo.toml`: no source file, test or build script runs Python or OpenSSL; `Cargo.toml` has no `[dependencies]`,
`[dev-dependencies]` or `[build-dependencies]`. Every value below was produced once, outside the repository, and pasted
in as data. None is a specification vector.

| Where | What | How it was produced | Status |
|---|---|---|---|
| `tests/hash.rs` `oracle` tables | boundary-length digests, SHA-512/224 and SHA-512/256 | Python 3 `hashlib` | oracle; FIPS 180-4 read from the corpus file (see nist-a.md), operator glyphs unreadable |
| `tests/prf.rs` `PRF` table | TLS 1.2 PRF outputs (no RFC vector exists) | independent `P_hash` in Python `hmac` | oracle |
| `tests/aes.rs` appendix C test | FIPS 197 (2001) Appendix C | OpenSSL (Python `cryptography`) cross-check | unverified source; row says so |
| `tests/gcm.rs` `GCM_CASES` | McGrew-Viega cases 1 to 4 and 13 to 16 | inputs typed from memory, outputs by OpenSSL | unverified source; open row `gcm::gcm_published_vectors` replaces |
| `tests/bignum.rs` known answers | modexp, mul, div, inverse | Python integers | oracle; row says so |
| `tests/rsa.rs`, `tests/common/rfc8448.rs` | RFC 8448 signatures and certificate data | extracted by script from the RFC text | published (RFC 8448), checked against the text |
| `tests/ec_x25519.rs` `small_order_points_are_refused` | low-order point octets | from memory, checked by the in-test slow reference | unverified source; row says so |
| `tests/common/rfc8448_trace.rs` | the three RFC 8448 traces (sections 3, 5, 7) as named octet strings | parsed by a Python script from the RFC text, outside the repository; lengths asserted | published (RFC 8448), checked against the text; the script is not in the repository |
| `tests/audit_ec.rs` `SMALL_Y_256`, `SMALL_Y_384` | P-256 point with y = 5, P-384 point with y = 1 (x-coordinates) | one-off Python polynomial gcd for roots of `x^3 - 3x + b - y^2` | oracle; every test re-checks the curve equation with `ec_support` |
| `tests/ec_support` | affine reference for P-256, P-384, X25519 | written in the tests | cross-check, not a vector |
| `src/ec` formulas (`weier.rs`) | Renes-Costello-Batina complete formulas | from memory | validated only by agreement with the affine reference |
| `src/sha2.rs`, `src/aes.rs` constants | SHA constants and AES S-box | computed (roots of primes, GF(2^8)) | checked by the published digests and FIPS 197 Appendix B |

## Published vectors transcribed by script (not oracles)

`tests/data/rfc7714_gcm.txt` holds RFC 7714 §16.1.1, §16.1.3, §16.2.1, §16.2.3, §17.1 and §17.3 (key, IV, AAD, plaintext,
ciphertext, tag, H), parsed from `D:/reference/rfc/mirror/rfc/rfc7714.txt` (SHA-256 `342116b69f55f905522c358e3711cfc3d88a445f5361a8728bb49f72655b5350`;
section lines 1353-1462, 1575-1637, 1698-1811, 1911-1973, 2135-2246, 2359-2424) by a script kept outside the repository
(`extract7714.py`, SHA-256 `75bdab8e061e1c2ca5b2cf8812b9cde22ce82524a4538a7b501d45200ec287f4`; the output file has SHA-256
`024c6bf14c0e3a066da5d3bf00ee767a7234bdd07fd61f3d3065f64b59a037e3`). The script asserts ciphertext length equals plaintext length
and H is 16 octets. No Python output is used as a value. Mutations tried: AAD bit-length halved in GHASH (fails 16.1.1 tag),
one tag octet changed in the data file (fails 17.3). RFC 7714 errata 4938 and 7858 do not touch these vectors (7858 corrects
the packet in the §17 introduction; every §17 example already uses the corrected packet).
| `tests/exporter.rs` `ref_prf`, `ref_expand_label` | TLS 1.2 and 1.3 exporter outputs (no RFC publishes one; RFC 8448 has none) | reference computed in the test from the RFC formulas over `Hmac` only, independent of `exporter`, `prf` and `hkdf`; input secret from RFC 8448 §3 | self-computed oracle; row says so |

## Project Wycheproof (added 2026-12-04)

`tests/data/wycheproof/*.txt` (27 files, 5,586 cases): published vectors from a third-party corpus
(<https://github.com/C2SP/wycheproof>, Apache-2.0, commit `c0cfeee0654850a5f407628a00381e6e685227cd`), transcribed by script, provenance
recorded. The script (`D:\reference\c2sp\wycheproof\convert.py`, SHA-256 `97e4169bf502fdde3d02f7f3984005dfcccaa7475d02f6066ad1dbf23da1332d`) is
standard-library Python run once outside the repository; no value is computed by it, every hex string is copied from the JSON.
The first line of each data file names its source file and that file's SHA-256, every case keeps its upstream `tcId`, and the
tests read the files with `std` only. Not a specification vector and not an interoperability claim: see `docs/notes/wycheproof.md`.
