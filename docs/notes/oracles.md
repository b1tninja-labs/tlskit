# Vectors that are not published vectors

Checked at the end of wave 1 (2026-12-04) by `grep -rniE "python|openssl|hashlib|Command::new|std::process" src
tests Cargo.toml`: no source file, test or build script runs Python or OpenSSL; `Cargo.toml` has no `[dependencies]`,
`[dev-dependencies]` or `[build-dependencies]`. Every value below was produced once, outside the repository, and pasted
in as data. None is a specification vector.

| Where | What | How it was produced | Status |
|---|---|---|---|
| `tests/hash.rs` `oracle` tables | boundary-length digests, SHA-512/224 and SHA-512/256 | Python 3 `hashlib` | oracle; FIPS 180-4 itself unread |
| `tests/prf.rs` `PRF` table | TLS 1.2 PRF outputs (no RFC vector exists) | independent `P_hash` in Python `hmac` | oracle |
| `tests/aes.rs` appendix C test | FIPS 197 (2001) Appendix C | OpenSSL (Python `cryptography`) cross-check | unverified source; row says so |
| `tests/gcm.rs` `GCM_CASES` | McGrew-Viega cases 1 to 4 and 13 to 16 | inputs typed from memory, outputs by OpenSSL | unverified source; open row `gcm::gcm_published_vectors` replaces |
| `tests/bignum.rs` known answers | modexp, mul, div, inverse | Python integers | oracle; row says so |
| `tests/rsa.rs`, `tests/common/rfc8448.rs` | RFC 8448 signatures and certificate data | extracted by script from the RFC text | published (RFC 8448), checked against the text |
| `tests/ec_x25519.rs` `small_order_points_are_refused` | low-order point octets | from memory, checked by the in-test slow reference | unverified source; row says so |
| `tests/ec_support` | affine reference for P-256, P-384, X25519 | written in the tests | cross-check, not a vector |
| `src/ec` formulas (`weier.rs`) | Renes-Costello-Batina complete formulas | from memory | validated only by agreement with the affine reference |
| `src/sha2.rs`, `src/aes.rs` constants | SHA constants and AES S-box | computed (roots of primes, GF(2^8)) | checked by the published digests and FIPS 197 Appendix B |
| `tests/exporter.rs` `ref_prf`, `ref_expand_label` | TLS 1.2 and 1.3 exporter outputs (no RFC publishes one; RFC 8448 has none) | reference computed in the test from the RFC formulas over `Hmac` only, independent of `exporter`, `prf` and `hkdf`; input secret from RFC 8448 §3 | self-computed oracle; row says so |
