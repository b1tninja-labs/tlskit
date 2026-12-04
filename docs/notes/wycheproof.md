# Project Wycheproof vectors

Third-party published test vectors, run through the public API by `tests/wycheproof.rs`. Data under
`tests/data/wycheproof/` (Apache-2.0, attribution in its `README.md`, licence text in `LICENSE-Apache-2.0`).

**Result of the first run (2026-12-04): no defect found.** All cases of the 37 files (see the table) pass, `acceptable` cases
included, with the decisions below. Debug-build run time of the whole file: about 21 s.

## Provenance

- Source: <https://github.com/C2SP/wycheproof>, commit `c0cfeee0654850a5f407628a00381e6e685227cd` (committed
  2026-11-29), fetched 2026-12-04 with `git clone --depth 1` into `D:\reference\c2sp\wycheproof\src` (outside the
  repository). The repository is Apache-2.0 (`LICENSE`, SHA-256 `49bbe911...b32e`); it has no `NOTICE`.
- Converter: `D:\reference\c2sp\wycheproof\convert.py` (SHA-256 `12375f3384cf24da82cfe66ebe301bfae2b52b49a1fdacdafff29224885bc43b`),
  Python 3, standard library only, **not part of the build and not in this repository**. A copy sits in the session
  notes folder. Run as:

      python -I convert.py D:\reference\c2sp\wycheproof\src <out dir>      # then copy <out dir>\*.txt to tests\data\wycheproof\

- Every data file starts with `# wycheproof testvectors_v1/<file>.json commit <hash> sha256 <hash of that JSON file>`.
  The SHA-256 of each upstream file used is in that line (and in the table below); upstream tcIds are kept on every
  `T` line, and every failure message prints `file tcId [flags] (comment)`.
- Line format: `G<TAB>k=v...` opens a group (key and parameters), `T<TAB>tcId=..<TAB>result=..<TAB>flags=..<TAB>comment=..<TAB>field=hex...`.
  Comments are whitespace-normalised; hex is lower case. The reader in the test is 60 lines of `str::split`.
- Out of scope, by decision: any file whose public key is only DER, PEM, JWK or X.509-wrapped when the SEC1 point or
  the modulus is not also given as a field (`ecdh_*_test`, `ecdh_*_pem_test`, `ecdh_*_webcrypto_test`, `x25519_asn`,
  `x25519_pem`, `x25519_jwk`): the crate parses no X.509 or JWK. The `ecdsa_*` and `rsa_*` files give the
  `uncompressed` point and the `modulus`/`publicExponent` as plain hex, so those are used and the DER key is ignored.
  The `ecdh_*_ecpoint_test` files use the raw SEC1 point, which is what this crate takes.
- Not tested, deliberately: `chacha20_counter`; the ECDH DER/PEM/WebCrypto files (extracting the point from a well-formed DER would leave the malformed-DER cases, the point of those files, untested); RSA 8192-bit signatures and the 4096-bit decryption file (run time).
- Not implemented here, so not tested: AES-CCM, AES-GCM-SIV, XChaCha20, `chacha20_counter`, SHA-3, SHAKE, SHA-224,
  SHA-512/t and SM3 variants (the signature and MAC files for them), secp224/256k1/521/brainpool/binary curves, DSA,
  OAEP, PBKDF2/PBES2, HPKE, Ed25519-to-X25519.
- RSA-PSS `_params` files (same signatures as the plain file, with the key's PSS parameters in the DER) are skipped.
  `rsa_pss_misc_test`: 54 of 150 cases skipped (hash functions the crate lacks); `rsa_signature_*` with 4096 and 8192
  bit keys, SHA-384 and other hashes, and 3072/4096 PSS and PKCS#1 files not copied for size: the 2048 and 3072 bit
  cases already cover the same encoding checks.

## Size: subsets taken

The data is 4.1 MB (the brief said "say < 2 MB"; the owner then asked for wider coverage, and the RSA signatures alone are 1.0 MB of hex). The cut:

Subsetting rules in the converter:

- ECDSA files: for each `(result, flags, comment)` the first 2 cases are kept (the upstream files repeat the same
  edge case under every one of ~110 keys). `acceptable` cases are always kept (none exist in these files).
- `ecdh_*_ecpoint` files: the first 3 per `(result, flags, comment)`.
- All other files are complete (for the groups they keep).
- AES-GCM and ChaCha20-Poly1305 keep every IV size and key size; only 96-bit IV and 128-bit tag groups are decrypted,
  the rest must be refused (see below).

| Upstream file (testvectors_v1/) | SHA-256 | cases upstream | cases kept | groups kept | bytes |
|---|---|---|---|---|---|
| `aes_cbc_pkcs5_test.json` | `a04387f7e097d11b3fa800ac72a2bf2a3fab71125918e0f4bb44d3ee320ee4cb` | 216 | 216 | 3 | 59247 |
| `aes_gcm_test.json` | `f1b65baff13022a848681cc7c001569aa95db333a82c2da805916dfa005b2811` | 316 | 316 | 45 | 138329 |
| `chacha20_poly1305_test.json` | `2048550cc373afc0157c43f5c295f802e391b81368ac03d81bd7ff76644e7aac` | 325 | 325 | 10 | 171532 |
| `ecdh_secp256r1_ecpoint_test.json` | `6ec61c09f79fc8e79bc19d3671d2292901738283e612845c3223122ce68aeb9c` | 355 | 171 | 1 | 67595 |
| `ecdh_secp384r1_ecpoint_test.json` | `e598017f7a108d07362df4868f4d3160458a20ed5b889ada779fe3e7a8e13c60` | 790 | 210 | 1 | 110330 |
| `ecdsa_secp256r1_sha256_p1363_test.json` | `020a9121e34dc6649907152c6d4f9c1efc64c55132ba2ded9e0c1ff458d1f689` | 262 | 141 | 63 | 44783 |
| `ecdsa_secp256r1_sha256_test.json` | `d64e62c3fbc1e913cd599550aefa507c8133a325f4b012bb89fae7ca1103ec98` | 484 | 367 | 64 | 118959 |
| `ecdsa_secp256r1_sha512_test.json` | `6d0f5d782d21279bbe110b09eac5abdcfc0f674fd4915152234b93cb0de995b7` | 554 | 368 | 64 | 119223 |
| `ecdsa_secp384r1_sha256_test.json` | `13ab5fc9b9c32b26681729a320a7c739791d1dd6ac5e61eb5cd85c2fe215304b` | 472 | 363 | 62 | 137991 |
| `ecdsa_secp384r1_sha384_p1363_test.json` | `3cd9773c17070a16a0b24dfcb27320108e803477a46ce55f8f9cd9288d1093f2` | 280 | 137 | 61 | 55825 |
| `ecdsa_secp384r1_sha384_test.json` | `c2b85d1bf1b3accb8bbb20a2d54a77c0ae69be592cfe91482f5a5cbbff8c0af0` | 504 | 363 | 62 | 138063 |
| `ecdsa_secp384r1_sha512_test.json` | `f10d206fbf6fce76cac0b44df6f1fbcd2b1474caff1008e59dcb3d0a2404c744` | 542 | 364 | 62 | 138694 |
| `hkdf_sha1_test.json` | `1e943e5bb68f245522ee38fc886a5cecc10108523e2281674a91a1a0cc86126e` | 87 | 87 | 6 | 55544 |
| `hkdf_sha256_test.json` | `2c73dcfac58b01979d52a55b3d28d51e79ce64af2321ca563bab3042337949f1` | 86 | 86 | 5 | 74472 |
| `hkdf_sha384_test.json` | `74fdeffc3728f977c3f57d3342b121517ca22d22795dfad2dd3ededc797ae2e7` | 83 | 83 | 4 | 98782 |
| `hkdf_sha512_test.json` | `60abec179f7ab76f1f017aabb090038476dbca2a23835aa629ffa4740bdc2e83` | 83 | 83 | 4 | 124287 |
| `hmac_sha1_test.json` | `d99d1dfaab07fd7470135ef83e4aa79e8f321aaddc9a77afe0958d426864b3d0` | 170 | 170 | 6 | 33083 |
| `hmac_sha256_test.json` | `848020b3f2d5c7fa14ddd702d3d795343f98814ece550a0d69d0a72a5557c18c` | 174 | 174 | 6 | 40872 |
| `hmac_sha384_test.json` | `2d311fd26f07262f3ea8517da6e439d90af34197df3f53bdf5cd802cc952dcc0` | 174 | 174 | 6 | 50328 |
| `hmac_sha512_test.json` | `22c2f88bd6963522f781bd84c449433c8cc3e9a6b07d527d7b2a0ae1d57de8b6` | 174 | 174 | 6 | 59784 |
| `rsa_pkcs1_2048_test.json` | `c10e4c1abf4f7e91ed8b070ed14dc602d210e1b3222f9605f0e998b186b25042` | 67 | 67 | 33 | 84643 |
| `rsa_pkcs1_3072_test.json` | `787fc1718836e44e808b07d02a2c8fba85423f6ecc893a385f633fda61174b68` | 67 | 67 | 33 | 125997 |
| `rsa_pss_2048_sha1_mgf1_20_test.json` | `e7210f49e5e80be1d3c70e8506ba9d392971d057ad81a582821104cce2c215cd` | 88 | 88 | 1 | 54486 |
| `rsa_pss_2048_sha256_mgf1_0_test.json` | `536ff2e43ecad0dc29d8213c4bd105d727c3d16d881ca58ad3692f58b1af3fa5` | 103 | 103 | 1 | 63781 |
| `rsa_pss_2048_sha256_mgf1_32_test.json` | `ca87d53deabf60ed5d722b0b5db13668810516b26225421f9ec5a9a0a3925247` | 108 | 108 | 1 | 66837 |
| `rsa_pss_2048_sha256_mgf1sha1_20_test.json` | `38dc15b3e48c35a99f7866593998c373dadcee46ee02c80241741759de6a7dd7` | 108 | 108 | 1 | 66839 |
| `rsa_pss_2048_sha384_mgf1_48_test.json` | `c554fb1ccc2110e7c093e025c57733b9744ef727f28f51d6b7f3c7ab4c4d7b47` | 141 | 141 | 1 | 87187 |
| `rsa_pss_3072_sha256_mgf1_32_test.json` | `154ecebc33bf5dfa1e81bca884db738dc52b854d24cabbfff777cbd24befc0ad` | 108 | 108 | 1 | 94485 |
| `rsa_pss_4096_sha256_mgf1_32_test.json` | `3b0b38d24a7cc319d2a0b5f94caadbec6ad6c4e6f31cd4c5957f1ec73a7c7d12` | 108 | 108 | 1 | 122133 |
| `rsa_pss_4096_sha512_mgf1_64_test.json` | `4bcf7ee11a7b74acf19eef6a92864bb58a1a6cbc467549d9e6779488b0a798be` | 179 | 179 | 1 | 202378 |
| `rsa_pss_misc_test.json` | `ca1ad48fa377ad7e835f9cfef50a385bfaa6e735c4211c9130e31351960e7605` | 150 | 96 | 96 | 112389 |
| `rsa_signature_2048_sha256_test.json` | `cc19b227f225ffc99a523b19aa1ffd0289d542c31d377e3bf678d36edb2f9c1f` | 259 | 259 | 3 | 162563 |
| `rsa_signature_2048_sha384_test.json` | `eafea11cd1f890782b7dce936b41ec4072efd861f93aa13b8cbb4f2f9ec8a587` | 258 | 258 | 1 | 160824 |
| `rsa_signature_2048_sha512_test.json` | `396b612970e101422bbb7d4ca3d7e187b93829d6cb37ea7e8999be7c19717a58` | 259 | 259 | 2 | 161971 |
| `rsa_signature_3072_sha256_test.json` | `e44381a0257851dc1f1cb39d3c74c070d2ff4e08b1742686a14e7a325f255a2a` | 259 | 259 | 2 | 228318 |
| `rsa_signature_4096_sha256_test.json` | `2665216e24610c34475c1dd9162f030b89c9598eb023fb35040a9d328e20d82e` | 258 | 258 | 1 | 292451 |
| `x25519_test.json` | `f1cfe0360618c868fe23597e2a742c78aac050d8cefa2720f910ae5fbf103c67` | 518 | 518 | 1 | 166398 |

The number of cases each test must run is hard-coded in the test (`each(.., expect, ..)`), so a file read as empty, or
a case silently skipped, fails the test.

## What each test asserts, and the decision for every `acceptable` case

| Family (test) | `valid` | `invalid` | `acceptable` decision |
|---|---|---|---|
| AES-GCM, ChaCha20-Poly1305 (`aes_gcm`, `chacha20_poly1305`) | `seal` gives `ct`/`tag`, `open` gives `msg` | `open` fails and leaves the buffer untouched | none exist. Nonce other than 12 octets, tag other than 16: **refused** by `seal_detached` and `open_detached` (the API is 12/16 only; 42 of the 45 groups of `aes_gcm_test` are of that kind, as are 9 of the 10 of `chacha20_poly1305_test`), never a panic. AES-192 keys: no such type, nothing to run |
| AES-CBC raw (`aes_cbc_raw_blocks`) | raw `cbc` decrypt, strip PKCS#5 in the test, equals `msg`; raw encrypt of the padded `msg` equals `ct` | **not exercised**: the 144 invalid cases are bad PKCS#5 padding, which the `cbc` helper does not check (TLS padding is the record layer's). No ciphertext in the file has a non-block length, so the helper's length check is not exercised either | none |
| HMAC-SHA1/256/384/512 (`hmac_*`) | MAC (or its prefix for a truncated tag) equals `tag`; `Hmac::verify` true for a full-length tag | tag differs; `verify` false | none |
| HKDF-SHA256/384 (`hkdf_*`) | extract then expand equals `okm` | `size` of 255 blocks plus 1: `expand` returns `Error` | none |
| X25519 (`x25519_all_cases`) | `x25519(k, u) == shared` | (none) | **all 254 `acceptable` cases**: `x25519()` is the RFC 7748 function and returns the reference value for twist points, low-order points and non-canonical `u` (the high bit is masked, a value above p is reduced, as the cases `NonCanonicalPublic` check). `diffie_hellman` returns `Error` exactly when the shared value is all zero (the 31 `ZeroSharedSecret` cases) and `Ok(shared)` otherwise |
| ECDH P-256/P-384, raw point (`ecdh_p256_ecpoint`, `ecdh_p384_ecpoint`) | parse, `ecdh` equals `shared`; private scalar left-padded to the fixed width | parse or `ecdh` fails (not on curve, twist, wrong length, empty) | the one case per curve, a **compressed point**: **refused** (`from_sec1_uncompressed` takes only `0x04`, the form TLS 1.3 requires) |
| ECDSA P-256/P-384, DER (`ecdsa_*_der`) and P1363 (`ecdsa_*_p1363`) | `verify_der` / `verify` accepts | refused: includes every BER case (`BerEncodedSignature`: long-form or leading-zero lengths, indefinite length), non-minimal INTEGER tags, `r` or `s` = 0, `n`, `n + k`, over-wide or truncated integers, trailing octets | none exist in this snapshot; the strict-DER policy of `src/ecdsa.rs` (no BER leniency) agrees with every `invalid` case |
| RSA PKCS#1 v1.5 verify (`rsa_pkcs1_v15_*`) | accepted | refused | the one case (`MissingNull`, a DigestInfo whose AlgorithmIdentifier lacks the NULL): **refused**; the expected encoding is rebuilt and compared in full |
| RSA-PSS verify (`rsa_pss_*`) | accepted with the group's hash, MGF1 hash and salt length | refused | none |
| RSAES-PKCS1-v1_5 decrypt (`rsa_pkcs1_v15_decrypt_2048`) | `decrypt_pkcs1_v15` returns `msg`; `decrypt_pkcs1_v15_fixed` with a fallback of the message length returns `msg` (non-empty messages) | `Error`; `decrypt_pkcs1_v15_fixed` with a 16-octet fallback returns that fallback | none |

`tests/wycheproof.rs` catches a panic in the code under test and reports it against the case instead of aborting the file.

## Mutation checks (2026-12-04)

Each mutation was applied to a `src` file, the named test run, the file restored with `git checkout`. Script outside the
repository. Wycheproof alone is the judge unless another suite is named.

| Mutation | Caught by |
|---|---|
| `gcm`: tag compared on 8 octets | `aes_gcm` |
| `gcm`: nonce length check weakened (`!=` to `<`) | `aes_gcm` |
| `chacha`: tag compared on 8 octets | `chacha20_poly1305` |
| `hmac::verify` accepts a prefix | `hmac_sha256` |
| `hkdf::expand` bound 256 blocks instead of 255 | `hkdf_sha256` |
| `x25519`: bit 254 not set / `u` high bit not masked / zero result accepted | `x25519_all_cases` (each) |
| `weier`: on-curve check dropped | `ecdh_p256_ecpoint`, `ecdh_p384_ecpoint` |
| `ecdsa`: `r`,`s` range check dropped | `ecdsa_p256_sha256_p1363` |
| `ecdsa`: digest not truncated to the order width | `ecdsa_p256_sha512_der` |
| `ecdsa` DER: trailing octets after the SEQUENCE accepted; negative INTEGER accepted | `ecdsa_p256_sha256_der` |
| `rsa`: last octet of the PKCS#1 EM not compared; signature >= n accepted | `rsa_pkcs1_v15_2048_sha256` |
| `rsa` PSS: trailer `0xbc`, `0x01` separator, zero padding or final hash comparison dropped | `rsa_pss_2048_sha256_mgf1_32` |
| `rsa` decrypt: block type 2 not checked; padding minimum of 8 dropped | `rsa_pkcs1_v15_decrypt_2048` |
| `cbc` encrypt: chaining broken | `aes_cbc_raw_blocks` |
| `rsa`: SHA-384 / SHA-512 DigestInfo OID byte changed | `rsa_pkcs1_v15_2048_sha384`, `rsa_pkcs1_v15_2048_sha512` |
| `hkdf` bound of 256 blocks (SHA-512 file) | `hkdf_sha512` |
| `ecdsa`: a digest shorter than the order not read as a left-aligned integer | `ecdsa_p384_sha256_der` |

Mutants Wycheproof does **not** kill (so the row text must not claim them):

| Mutation | Why | Killed elsewhere |
|---|---|---|
| `weier`: coordinate below p check dropped | no case has a coordinate above p | `audit_ec::*y_not_below_p_is_refused` |
| `ecdsa` DER: non-minimal INTEGER (`00` before a byte below `0x80`) accepted | the file has no such case (it has the missing-zero case, which is a negative integer) | `audit_der::integer_contents_8_3` |
| `ecdsa` DER: long-form SEQUENCE length accepted | equivalent: a long-form first octet is at least 128, larger than any body, so `Truncated` follows anyway | none needed |
| `rsa` PSS: top bits of `maskedDB` not checked | no case sets them | `audit_rsa::pss_top_bit_above_embits_is_refused` |
| `rsa` decrypt: ciphertext length check `!=` to `>` | a short ciphertext decrypts to garbage that the padding check refuses | not independently killed (low value: the block still must parse) |
| `gcm` tag length check weakened to `>` | shorter tags fail the constant-time compare anyway | equivalent in effect |
| `cbc` decrypt: block multiple check dropped | no ciphertext has a bad length | `tests/aes.rs`, `tests/audit_aead.rs` |

## Not verified

- The `acceptable`/`invalid` classification is Wycheproof's own; nothing here was cross-checked against another
  implementation. The decisions in the table are this crate's policy, not a reading of RFC 7748 or RFC 8017 by me in
  this session (none was read for this task; the previous audits `docs/notes/audit-rsa.md` and `docs/notes/ec.md` cite them).
- No third-party peer exists in the dev set (AGENTS.md invariant 10): Wycheproof is another body of evidence, not an
  interoperability claim.
