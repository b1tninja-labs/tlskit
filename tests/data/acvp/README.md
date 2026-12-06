# NIST ACVP ML-DSA vectors (subset)

Third-party test vectors from the NIST Automated Cryptographic Validation Test System, `usnistgov/ACVP-Server`, directory
`gen-val/json-files/`, at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (the head of the default branch on 2026-12-06). They are DATA used by
`tests/mldsa.rs`, not a dependency. NIST-developed software and data are provided "AS IS" as a public service and are not subject to
copyright protection in the United States; the notice that the repository's `README.md` states under "License" is copied in
`LICENSE-NIST-ACVP-Server.txt`, and this file is the notice that the vectors were **modified** (cases left out, whitespace removed; no
value changed) on 2026-12-06. NIST is the source.

## Provenance

* Downloaded with `curl` from `https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/<directory>/<file>`
  into an empty directory outside this repository, 2026-12-06. SHA-256 of the files as downloaded:

| File | SHA-256 |
|---|---|
| `ML-DSA-keyGen-FIPS204/prompt.json` | `e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953` |
| `ML-DSA-keyGen-FIPS204/expectedResults.json` | `2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85` |
| `ML-DSA-sigGen-FIPS204/prompt.json` | `ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6` |
| `ML-DSA-sigGen-FIPS204/expectedResults.json` | `17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261` |
| `ML-DSA-sigGen-FIPS204-tr1/prompt.json` | `86899023a5ecea4885771516b1e89bd2b480313d21aff820075a2a73f05c9dbf` |
| `ML-DSA-sigGen-FIPS204-tr1/expectedResults.json` | `944cc5224d1b310f6998f965e28f50dff91ca6179efc57dd6e20e74c2c6b9d07` |
| `ML-DSA-sigVer-FIPS204/prompt.json` | `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb` |
| `ML-DSA-sigVer-FIPS204/expectedResults.json` | `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013` |

* `registration.json` of each directory was downloaded too and not copied. The directories are the four ML-DSA vector sets of FIPS 204
  that the repository has: `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` (revision `FIPS204`: expanded private keys),
  `ML-DSA-sigGen-FIPS204-tr1` (revision `FIPS204-tr1`: the keys are given as a seed or in the expanded form) and `ML-DSA-sigVer-FIPS204`.
  `internalProjection.json` (prompt and answers in one file) was not used.
* Subsetting script: `subset_acvp.py`, kept outside the repository (SHA-256 `4607ee887a32b7d357300c813daebf22c746b658ab2d25aecc740c8630f4caa4`, `D:\temp\claude\wt13\mldsa-tools\`), run as
  `python -I subset_acvp.py <download directory> tests/data/acvp`. It keeps the NIST schema (`prompt.json` and `expectedResults.json`,
  with `tgId` and `tcId` unchanged), writes compact JSON, and keeps **8 tests per parameter set** of key generation, **the first 3 tests of each
  group** of signature generation (24 + 48 groups of 15), and **4 invalid and 2 valid tests of each group** of signature verification (12 groups of 15).
  That is 24 + 72 + 144 + 72 = 312 of the 1335 tests (75 + 360 + 720 + 180).

## The whole set

`TLSKIT_ACVP_FULL=<directory with the four unreduced folders> cargo test --release --test mldsa acvp` runs every vector. It was run once
on 2026-12-06 against the files above: all 75 + 360 + 720 + 180 passed (`docs/notes/oracles.md`).

## Format

`prompt.json` has `testGroups[]` with `tgId`, `parameterSet`, `signatureInterface` (`external` or `internal`), `preHash` (`pure` or `preHash`),
`deterministic`, `externalMu`, `keyFormat` and `tests[]` of `tcId` and hex fields (`seed`, `sk`, `pk`, `message`, `context`, `hashAlg`, `rnd`, `mu`,
`signature`); `expectedResults.json` has the answers (`pk`, `sk`, `signature`, `testPassed`) under the same `tgId` and `tcId`. For
`internal` with `externalMu: false` the `message` field is the formatted message `M'` of FIPS 204 Algorithm 7 step 6.
