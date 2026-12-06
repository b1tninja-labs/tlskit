# Stateful hash-based signatures: LMS and HSS (`lms`; XMSS follows in `xmss`), 2026-12-06

Part of the CNSA 2.0 plan (`docs/notes/cnsa2.md`): CNSA 2.0 approves LMS and XMSS (SP 800-208) **for signing firmware and software only**, all
SP 800-208 parameter sets, with SHA-256/192 LMS recommended. Verification is the use case that matters to a device; signing needs the state
discipline of RFC 10033 and SP 800-208 section 8 and is a separate, guarded API.

## API for firmware verification

```rust
// public_key: the HSS public key u32str(L) || lms_public_key, as carried by an RFC 9802 SubjectPublicKeyInfo
tlskit::lms::verify(public_key, message, signature)?;          // HSS (L from 1 to 8); a bare LMS key is HSS with L = 1
tlskit::lms::verify_lms(lms_public_key, message, lms_signature)?; // bare LMS key and signature (the NIST ACVP form)
let mut v = tlskit::lms::Verifier::hss(public_key, signature)?;   // structure and the signed public keys checked here
for chunk in image_chunks { v.update(chunk); }                    // the message streams in: a firmware image need not fit in memory
v.finish()?;
```

Every function returns an `Error` (`Invalid` for malformed or not verifying, `Unsupported` for an unassigned typecode or OID) and never panics.
`lms::HssPublicKey::parse` and `LmsPublicKey::parse` give the parameter sets, `I` and the root and re-encode byte for byte.

## What was read

Through `primarysource` (`rfc_info`, `rfc_read`, `rfc_errata`, `nist_read`); the tools printed line ranges, not `cite:` lines, for the RFCs. The `nist_read` of
SP 800-208 printed `cite: NIST SP 800-208, lines 700-1100` and `... lines 1260-1620`.

| Source | Status | Facts used |
|---|---|---|
| RFC 8554 (INFORMATIONAL, current; erratum 7409 verified: Table 3 sizes; 7994 held: XDR names `n32` vs `m32`; 8907 rejected) lines 354-500 (section 3.1 to 3.3), 520-690 (3.3 XDR), 691-1805 (sections 4 to 6.3, Algorithms 0 to 8), 1760-1960 (6.3, 6.4, 7), 2515-2700 (Appendix A to D), `rfc_grep` of section 8 (IANA tables, typecodes 0x1 to 0x4 and 0x5 to 0x9), Appendix F as text through a script | read | the formats; `coef`; Algorithms 1, 2, 3, 4a, 4b, 5, 6, 6a, 7, 8; `D_PBLC` 0x8080, `D_MESG` 0x8181, `D_LEAF` 0x8282, `D_INTR` 0x8383; the Appendix B formulas for `p` and `ls`; Appendix A pseudorandom key derivation `x_q[i] = H(I \|\| u32str(q) \|\| u16str(i) \|\| u8str(0xff) \|\| SEED)`; the test cases |
| RFC 9858 (INFORMATIONAL, current; erratum 8749 verified: heading of A.3 is SHAKE256/256; 8896 reported: the ASCII rendering of the messages) lines 114-330 (sections 2 to 7), 596-1141 (Appendix A) | read | SHA-256/192, SHAKE256/256, SHAKE256/192; LM-OTS typecodes 0x5 to 0x10, LMS typecodes 0xA to 0x18 with `n` or `m` 24 and `p` 200, 101, 51, 26; the four test cases |
| NIST SP 800-208 lines 700-1620 (sections 4 to 9): its LMS tables have the identifiers "TBD" (RFC 9858 assigns them); XMSS Tables 9 to 17 (numeric identifiers 0xD to 0x15, 0x21 to 0x38 are the SP's own); sections 6 (random bit generation), 7.2.1 (Algorithm 10', 12'), 8 (conformance: the incremented index in non-volatile storage before the signature is exported), 9.1 | read | see `xmss` and the signer sections below |
| RFC 10033 (state management), RFC 9708 (CMS), RFC 8391 Appendix A to C XDR | see the signing sections | |

## Decisions (`lms`)

* The typecode tables are typed from RFC 8554 Tables 1 and 2 and RFC 9858 Tables 1 and 2; `p` and `ls` are computed from `n` and `w` by the formulas of RFC 8554 Appendix B
  at compile time (`const fn`), and `tests/lms.rs` compares every row with the tables as printed.
* `Verifier` is streaming. The message of a signature is hashed last (`Q = H(I || q || D_MESG || C || message)`), so the structure and, for HSS, every
  signed public key above the message are checked first and the message is fed afterwards.
* Strictness beyond RFC 8554 Algorithm 6, from SP 800-208 section 4: one hash function for the LMS and the LM-OTS parameter set of a key and for every level of an
  HSS key. RFC 8554 does not check this (it says SHOULD in 5.1); different `h` and `w` per level are accepted (RFC 8554 section 6). A signer that follows
  SP 800-208 never produces a mixed chain, so the check costs no valid signature.
* `L` is 1 to 8 (RFC 8554 section 6); `Nspk + 1` must equal `L`; `q` is below `2^h`; every length is exact; trailing octets are refused.
* Public data only: variable time is acceptable and documented; the final comparison uses `ct::eq` anyway.
