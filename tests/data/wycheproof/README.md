# Project Wycheproof test vectors (subset, reformatted)

These `*.txt` files are **derived from Project Wycheproof**, <https://github.com/C2SP/wycheproof>, copyright Google LLC
and the Wycheproof contributors, licensed under the Apache License 2.0 (the text is `LICENSE-Apache-2.0` here, copied
unmodified from the repository). The repository has no `NOTICE` file at the pinned commit.

- Source commit: `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29), directory `testvectors_v1/`.
- Modifications (Apache-2.0 section 4b): each upstream JSON file was converted by a one-off script, kept outside this
  repository, into a line format (`#` provenance, `G` group, `T` test; tab-separated `key=value`). Fields the crate does
  not use are dropped, the RSA modulus and exponents and the EC public point are taken from the `publicKey` object
  (the DER, PEM and JWK forms are dropped), leading zero octets of an ECDH private scalar and of RSA integers are
  stripped, and some files are subsetted (see `docs/notes/wycheproof.md`). The first line of every file names its
  source file and the SHA-256 of that file; every `T` line keeps the upstream `tcId`, `result`, `flags` and `comment`.
- Nothing here is a dependency: the tests (`tests/wycheproof.rs`) read the files with `std` only.

How the files were made, what was dropped and what every `acceptable` case must do: `docs/notes/wycheproof.md`.
