# CNSA 2.0 and post-quantum support: what was read, and the plan (2026-12-06)

The owner asked (2026-12-06) to focus on support for the CNSA 2.0 post-quantum ciphers. This note records only what was read
first-hand; the build plan follows. Nothing here is from memory.

## Sources read

- NSA press release "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"
  (2026-12-02), read in the browser pane. It tells NSS owners and vendors to prioritise CNSA 2.0 and names no algorithms.
- NSA advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, December 2026, Ver 1.0), read from the PDF the owner
  saved (`CSA_Immediate_Actions_Push_Toward_PQC.PDF`, text via `pdftotext`). Its Appendix Table I is CNSS Policy 15 (March 2025):
  - **AES**, FIPS 197: 256-bit keys for all classification levels.
  - **ML-KEM**, FIPS 203, key establishment: **ML-KEM-1024** for all classification levels.
  - **ML-DSA**, FIPS 204, signatures in any use case including firmware and software: **ML-DSA-87** for all classification levels.
  - **SHA**, FIPS 180-4: **SHA-384 or SHA-512**.
  - **LMS and XMSS**, NIST SP 800-208, signing firmware and software only: all parameters approved; **LMS SHA-256/192 recommended**.
  - **SHA-3**, FIPS 202: SHA3-384 or SHA3-512 for internal hardware functionality only (for example boot-up integrity checks).
  - Table II (CNSA 1.0, October 2016) is the classical fallback: AES-256, ECDH P-384, ECDSA P-384, SHA-384, DH and RSA at least 3072 bits.
  - Step 2 of the advisory: use TLS 1.3, enable PQC where available, **a hybrid key exchange is to be configured according to RFC 10024**
    (read with `rfc_info`: PROPOSED STANDARD, current, 2026-08), and the TLS profile is the IETF Internet-Draft
    "Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3" (`draft-becker-cnsa2-tls-profile`, cited as
    reference [4]; **its text has not been read yet**: the first task of the TLS integration is to read it from the datatracker).
  - It also flags as not approved in CNSA 2.0 or 1.0: DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA,
    deprecated DH groups, pairing-based cryptography; and asks for roots of RSA 3072 or P-384 as the classical base size.
- NSA Post-Quantum Cryptography Resource Hub: states that all new commercial NSS are to support quantum-resistant algorithms by
  2027, with legacy systems phased out by 2030 (Executive Order 14412 is named there).
- The CNSA 2.0 FAQ (October 2026 update) was not read; its URL is in the advisory's reference [2].
- IANA TLS registry (local mirror `D:/reference/iana/tls-parameters.xml`): supported groups `MLKEM512` 512 (0x0200), `MLKEM768` 513
  (0x0201), `MLKEM1024` 514 (0x0202) (reference `RFC-ietf-tls-mlkem-10`, an Internet-Draft in the RFC process); hybrids from RFC 10024:
  `SecP256r1MLKEM768` 4587 (0x11EB), `X25519MLKEM768` 4588 (0x11EC), `SecP384r1MLKEM1024` 4589 (0x11ED); signature schemes `mldsa44`
  0x0904, `mldsa65` 0x0905, `mldsa87` 0x0906 (reference `RFC-ietf-tls-mldsa-06`). Pure ML-KEM and ML-DSA in TLS are drafts, so
  their text must be read from the datatracker when built and marked as draft.
- Standards in the local corpus (`primarysource`): FIPS 203, 204, 205, 202, 180-4, 197, SP 800-208; RFC 10024 and RFC 9954 (hybrid
  key exchange framework), RFC 9881 (ML-DSA in PKIX), RFC 9935 (ML-KEM in PKIX), RFC 9909 (SLH-DSA in PKIX), RFC 8554 (LMS), RFC 9858
  (additional LMS parameter sets), RFC 9708 and 9882 and 9936 (CMS), RFC 10033 (stateful hash-based signature state management).

## What CNSA 2.0 asks of this repository

1. **ML-KEM-1024** (FIPS 203), first-party, constant-time, all three parameter sets (512, 768, 1024) so the standard is implemented
   whole; the CNSA 2.0 profile selects 1024.
2. **ML-DSA-87** (FIPS 204), all three parameter sets, pure and HashML-DSA, deterministic and hedged signing.
3. **LMS and XMSS verification** (SP 800-208, RFC 8554 for LMS; XMSS from RFC 8391 / SP 800-208), verification first (firmware and
   software signature checking); signing needs state management (RFC 10033) and is a later row.
4. **TLS 1.3**: hybrid key exchange from RFC 10024 (`SecP384r1MLKEM1024` is the CNSA-aligned one), pure ML-KEM groups, ML-DSA signature
   schemes, and a `Config::cnsa2()` profile (TLS 1.3 only, AES-256-GCM with SHA-384, ML-KEM-1024, ML-DSA-87, nothing classical-only)
   once `draft-becker-cnsa2-tls-profile` is read.
5. **PKI**: ML-DSA and ML-KEM keys and certificates in x509kit, pemkit (PKCS#8 seed and expanded forms, RFC 9881 section 8, RFC 9935),
   certpath (ML-DSA signature verification through the adapter, a CNSA 2.0 algorithm-profile check).

## Status (2026-12-06, later)

Step 1 of the plan above is half built: **ML-DSA** (FIPS 204, all three parameter sets, pure and HashML-DSA, hedged and deterministic, external mu) is `src/mldsa.rs` on branch `mldsa` with its verification reached through `sigverify` (`mldsa44` 0x0904, `mldsa65` 0x0905, `mldsa87` 0x0906, TLS 1.3 only, empty context) and through `certpath-tlskit`; the record is `docs/notes/mldsa.md`. The draft `draft-ietf-tls-mldsa-06` was read for the signature schemes (an Internet-Draft, cited as work in progress); `draft-becker-cnsa2-tls-profile` is still unread. HashML-DSA is implemented but is not permitted by the CNSA 2.0 profiles.
