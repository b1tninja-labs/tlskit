# C2SP survey for `primarysource`: measured sizes and licences (companion to `c2sp-survey.md`)

Written in parallel with `c2sp-survey.md` (the survey of record; it reaches the same recommendation: Wycheproof as a vectors source first, tag pins for the text corpus, x509-limbo then CCTV). This file adds what that one marks unmeasured: sizes, the CCTV per-directory licences, the version-tag state, and a Wycheproof adapter sketch.


Question: what does C2SP publish that would make a good `primarysource` corpus? Read-only; `D:\code\primarysource` was
**not** modified. Sources read today: `gh api` listings of the four repositories of <https://github.com/C2SP>
(`C2SP`, `CCTV`, `wycheproof`, `x509-limbo`; the organisation has no others), the READMEs of `CCTV`, `CCTV/ML-KEM`,
`CCTV/ed25519`, `CCTV/age`, `CCTV/ML-DSA/accumulated`, `x509-limbo`, the Wycheproof `schemas/` and `doc/` listings, the
Wycheproof JSON itself (27 files, see `wycheproof.md`), and in `primarysource`: `AGENTS.md`, and on its branches
`docs/c2sp.md` (the existing `c2sp` text collection) and `docs/cavp.md` (the existing vectors collection).
Not read: <https://c2sp.org> itself (the site is generated from the `C2SP` repository: `.website/`), the CCTV age and
ML-DSA vector files, `limbo.json`.

## What `primarysource` already has

- **`c2sp` (text) is already built**: the 31 top-level `*.md` specifications of `C2SP/C2SP`, pinned to commit
  `09f3e519fe79bcbdccadcf821182e3b488a14d71`, CC BY 4.0, refs `c2sp:static-ct-api@09f3e51§Log Entries¶2`
  (`docs/c2sp.md`; the same files are fetched at `D:\reference\c2sp\09f3e51...`). Its own text says test vectors and
  `jq255/`-style subdirectories are *not* in the collection, and that a tag-per-spec catalogue (`<name>/vX.Y.Z`) is
  an open row. So the spec documents are not a new candidate: only their versioning is.
- **`cavp` (vectors) is already built** and is the precedent for a vectors corpus: the unit is a case, a ref names
  set, group and case (`nist:acvp/ECDSA-SigVer-1.0#1/3`), pins are sha256 of the downloaded artifact, nothing is
  stored in the repository, bounds on file and case counts. Wycheproof's `testGroups` / `tcId` model is
  almost the same shape as ACVP's `tgId` / `tcId`.

## Table

| Item | URL | Format | Licence | Size | Versioning | Fit as primarysource corpus | Why |
|---|---|---|---|---|---|---|---|
| C2SP specifications (31 `*.md`) | <https://github.com/C2SP/C2SP>, <https://c2sp.org/<name>> | Markdown, one file per spec | CC BY 4.0 (specs); BSD-1-Clause (code and data) per the repository's `.github/README.md` as read by `docs/c2sp.md` | ~0.7 MB | per-spec semver tags `<name>/vX.Y.Z` (e.g. `tlog-witness/v1.1.0`, `upki-revocation/v1.0.0`), consumers pin a commit | **already done** (`c2sp`) | Headings and blocks give section-precise refs. Remaining work: tag-per-spec catalogue, and a `ref@tag` form |
| Project Wycheproof vectors | <https://github.com/C2SP/wycheproof> `testvectors_v1/` (359 JSON files, 115 MB), `schemas/` (62) | JSON: `testGroups[]` with parameters, `tests[]` with `tcId`, `comment`, `flags`, `result` (`valid`/`invalid`/`acceptable`) | Apache-2.0 (no NOTICE at the pinned commit) | 115 MB of vectors (76 MB git); 8 KB to 11 MB per file | no release tags worth pinning (`google-wycheproof/v0.9`, `wycheproof-v0-vectors` are old); pin the commit and the file sha256; each file carries `source.version` (`0.9rc5`) | **yes, as a vectors corpus** | Cite a case as `wycheproof:ecdsa_secp256r1_sha256_test#<group>/<tcId>`; the flags are a controlled vocabulary (`doc/types.md`, `doc/files.md`, `doc/bugs.md` explain each flag and the bug it targets) so `find` by flag is meaningful. Implementers want "what do the vectors say about X", not the files |
| Wycheproof docs | same repository `doc/` | Markdown (`aesgcm.md`, `ecdsa.md`, `rsa.md`, `ecdh.md`, `bugs.md`, `types.md` 85 KB, `files.md` 29 KB, ...) | Apache-2.0 | ~250 KB | commit | maybe (as the explanatory half of the Wycheproof entry) | Short, useful, section-citable text (what each flag means, which known bug a test targets). Cheapest to serve through the existing markdown reader (`c2sp.markdown`) |
| CCTV (Community Cryptography Test Vectors) | <https://github.com/C2SP/CCTV> | Mixed: `ed25519vectors.json` (351 KB), `ML-KEM/*.txt` (intermediate, strcmp, unlucky, accumulated, modulus `.gz`), `ML-DSA/accumulated`, `age/testdata` (147 files, text), `RFC6979`, `cocktail-dkg`, `jq255`, `kopis`, `sequencehash`, `keygen` | per directory: ML-KEM CC0 1.0; `ed25519/` BSD-style (Google, Filippo Valsorda); `age/` 0BSD / CC0 (three-way); others to read | 3.7 MB, 393 files | none (no tags); commit | **maybe, directory by directory** | Not one format, so not one adapter: a per-directory spec in a catalogue. The accumulated vectors are hash-of-random-run values, not cases to cite. Worth it only for the edge-case sets that name each case: `ed25519vectors.json` (flagged edge cases), `age/testdata`, ML-KEM negative and intermediate vectors |
| x509-limbo | <https://github.com/C2SP/x509-limbo> | `limbo.json` (41.8 MB), schema `limbo-schema.json`; sources are Python in `limbo/testcases/`; each testcase has an id, a description, DER/PEM certificates inline, the expected result | Apache-2.0 | 189 MB repository, `limbo.json` 41.8 MB | none (no tags), `limbo.json` is regenerated on every commit; the project says "work in progress" | **maybe** (a vectors corpus, but only the metadata, not the certificates) | Relevant to this workspace: tlskit's `Authenticator` leaves chain validation to the caller, and `certledger`/`pkix` do path validation. Test cases have stable ids and descriptions that cite RFC 5280 requirements. The certificate bodies are 40 MB of base64 and are not what a reader cites; index id, description, flags, expected result, and fetch the PEM on demand |
| C2SP site (`c2sp.org`) | <https://c2sp.org> | HTML generated from the repository | as the specs | - | - | no | Same text as the `C2SP` repository, no extra information |

## Recommendation: add, in this order

1. **`wycheproof` as a vectors collection (prefix `wycheproof_`), built on the `cavp` skeleton.** Reasons: the
   one corpus here with immediate use (`tlskit`'s `tests/wycheproof.rs` and the `pkix`/`certledger` signature code take
   their cases from it), a case-level model identical to ACVP's, a licence that allows keeping a pinned copy in a
   home directory, and a flag vocabulary that makes queries ("every `acceptable` ECDSA case", "everything flagged
   `BerEncodedSignature`") answerable. Adapter shape:
   - `vectors.toml` pins, per file: raw URL at a **commit** (never a branch), sha256 of the JSON, and the algorithm
     family; the importer refuses files whose digest differs. The repository stores no vector.
   - Import model: one *set* per JSON file (`id` = file name without `.json`); a *group* is `testGroups[i]` with its
     non-`tests` fields (key, sha, curve, ivSize...) as the group label; a *case* is `tests[j]`, keyed by `tcId` (unique
     per file in the files read here). Large hex strings are kept as fields; the key objects `publicKey` and
     `privateKey` are expanded as fields (`wx`, `wy`, `modulus`, ...) and the DER/PEM/JWK forms kept as fields too.
   - Refs: `wycheproof:<file>[#<groupIndex>[/<tcId>]]` mirroring `nist:acvp/<set>[#<tgId>[/<tcId>]]`; `wycheproof:<file>` for the
     set with its header (the `header` array in the JSON explains the test type) and the result and flag counts.
   - Tools (as `cavp_`): `wycheproof_sets`, `_groups`, `_read`, `_find` (by field value, hex compared without case, and by
     `flag` and `result`), `_cite` (cite line with source URL, commit and file sha256; `span:` hash of the case).
   - Also useful and cheap: `wycheproof_flags(file)`, the flag vocabulary with counts per file, taken from the data.
   - Bounds as in `cavp`: files up to 64 MiB, 2,000,000 cases; the largest Wycheproof file read is 11 MB.
   - Roadmap rows to write there, not here: pin, import, ref grammar, `find` by flag, tests with invented vectors.
2. **Wycheproof `doc/*.md` and the CCTV `README`s through the existing markdown reader (`c2sp.markdown`)**, as a
   `wycheproof-docs` entry or as extra documents of the `c2sp` catalogue with a different `repo`/commit. Little code:
   the catalogue needs a `repo` field per document (it assumes `C2SP/C2SP` today), and the CC BY 4.0 attribution line
   must become per-document (Apache-2.0 here). Gives the reader the *meaning* of the flags next to the vectors.
3. **`c2sp` tag catalogue (the open row in `docs/c2sp.md`)**: record each spec's current `<name>/vX.Y.Z` tag
   and let a ref say `c2sp:tlog-witness@v1.1.0`. A text-versioning change inside the existing adapter, small, and it
   fixes the weakness that a commit pin does not say which semver a citation is about.

Not recommended now: x509-limbo (40 MB regenerated file, no version to pin; revisit as a metadata-only index when
`pkix` path validation needs to cite cases) and CCTV as a whole (mixed licences and formats; take `ed25519vectors.json`
and `age/testdata` individually if a consumer appears: tlskit and `rdpkit` need neither).

## Licence notes to carry into any adapter

- Wycheproof: Apache-2.0. A pinned copy in a user's home directory needs no attribution beyond the cite line; a copy
  shipped in an image must carry the licence text and, if modified, a statement of change (section 4b).
- CCTV: licence differs by directory (CC0 for ML-KEM, three-way 0BSD/CC0/other for `age`, BSD-style for `ed25519`);
  read each directory's text before listing it. The repository itself reports no licence to GitHub.
- C2SP specifications: CC BY 4.0, attribution on every cite line (as `c2sp` already does).
