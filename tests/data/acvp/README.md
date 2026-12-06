# NIST ACVP ML-KEM vectors (FIPS 203), reduced

Third-party test vectors from the NIST Automated Cryptographic Validation Protocol server repository, used as DATA by
`tests/mlkem.rs` (`acvp_*`). They were not produced by this crate. Downloaded files are untrusted data; the test parses them
with a std-only JSON reader and checks every value against the crate's output.

## Provenance

- Source: <https://github.com/usnistgov/ACVP-Server>, `git clone --depth 1 --filter=blob:none --sparse`, then
  `git sparse-checkout set gen-val/json-files/ML-KEM-keyGen-FIPS203 gen-val/json-files/ML-KEM-encapDecap-FIPS203`, into an empty
  directory outside this repository, on 2026-12-06. Commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, committed
  2026-12-01T14:56:53-05:00.
- Files read (`internalProjection.json`, which holds the prompt and the expected values together), with their SHA-256:
  `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`
  `8abb2353f697cb7bc587e6c67810ed6e6ed2338ec8b70a878b4a4598a6193d94` (75 cases, `isSample` false);
  `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
  `1703c54ffdb4b69362b5f3bcebb07c74663d15acd26027dea62da49c6151e9cf` (`isSample` true).
- Reducer: `trim_acvp_mlkem.py`, kept outside the repository at `D:\reference\nist\tools\` (SHA-256
  `f6ca075b282429400c872ee5706f9610b802926aefb480f7fa1b09bd6efff99d`), run as
  `python -I trim_acvp_mlkem.py <ACVP-Server checkout> tests\data\acvp`. Deterministic: source order, compact JSON, LF.
- Modification notice: the files were reduced, no value was changed. Every test group is kept; the first 8 tests of each `AFT` group
  (key generation: 8 per parameter set, 24 in all; encapsulation: 8 per set, 24 in all) and all 10 tests of each `VAL` group
  (decapsulation with valid and with modified ciphertexts, encapsulation key check, decapsulation key check, per set) are kept;
  `deferred` and fields a group does not use are dropped.
- Output SHA-256: `ML-KEM-keyGen-FIPS203.json` `01bf19b3e46e50923f9eb33126b46e38719910a322de7bb63064a666be8bdd2b`;
  `ML-KEM-encapDecap-FIPS203.json` `5ecd1c61b1102db05eb2839c9757fdf0259ac496d959bdba30c6b0e56d0761bd`.

## Licence

The repository's README ("License") says NIST-developed software is provided as a public service, may be copied, modified and
distributed provided the notice is kept intact and NIST is acknowledged as the source, that modified works carry a notice stating
that they were changed and the nature of the change (given above), and that software developed by NIST employees is not subject
to copyright protection within the United States. The notice, in full: "NIST-developed software is provided by NIST as a public
service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire
notice. [...] NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND [...]". Source: National
Institute of Standards and Technology, ACVP-Server, <https://github.com/usnistgov/ACVP-Server#license>. No licence file is in the
sparse checkout; the README text above is the licence statement.
