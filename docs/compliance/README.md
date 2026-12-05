# Conformance matrices

Each `*.tsv` file here is the normative conformance matrix of one specification for this crate: one row per normative
statement (MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, OPTIONAL, and MAY only where
the code has a choice worth recording), with what the code does about it and the test that would fail if it stopped.
`ROADMAP.md` is the plan and the obligation matrix of the crate; these files are the audit of one document against it.
`tests/compliance_sync.rs` checks every file in this directory, so a new matrix needs no edit to the test.

The owner's goal (2026-12-05) is full standards compliance, built first-party, with nothing excluded and things only
prioritised. So a feature that was never built (0-RTT, client certificates, external PSKs) is an `open` row with a
backlog entry below, not an `na`.

## How to read a row

Columns, tab separated (a `#` line is a comment; the first other line is the header):

| Column | Meaning |
|---|---|
| `id` | `<section>-p<paragraph>-s<statement>`: the section of the specification, the paragraph number as `rfc_read` prints it (`[RFC9846§4.2.2¶7]`; paragraphs without a BCP 14 keyword are not numbered in the normative view but are counted), and the statement within the paragraph in order of appearance. Unique in its file. |
| `level` | the BCP 14 keyword of the statement |
| `role` | `client`, `server` or `both`: the engine the statement binds (the TLS 1.3 server is a test peer, decision D3, but its rows are kept) |
| `requirement` | a short paraphrase in the matrix author's words (the specification text is not held here) |
| `status` | `ok`, `partial`, `open`, `na` or `deviation`, below |
| `test` | `module::test_name` (`tests/<module>.rs`; `<member>/tests/<module>` for a member crate), several separated by `; `, or `-` |
| `note` | what the row rests on, or why; required for `na` and for `deviation` (which cites its decision `D<n>`) |

Status:

- `ok`: a named test exists, is live and fails if the behaviour regresses. Where a row says "receiver side tested" the
  sending side holds by construction and is not separately pinned.
- `partial`: part of the statement is tested or built; the note says which part is not.
- `open`: not built. It names an `#[ignore = "not implemented: ..."]` stub of a ROADMAP row (milestone M12), or nothing
  when the gap is too small for a row.
- `na`: the statement binds something this crate is not (a certificate chain builder, a middlebox, an application
  profile, a specification author, or the TLS 1.2 wire rows kept in `rfc5246.tsv`). The note gives the reason.
- `deviation`: built differently on purpose, with the owner decision that says so.

`ok` rows whose test was written by an earlier pass (`review13`, `audit_tls13`, `record_version`, the loopback and
trace tests) rest on that pass's record (`docs/notes/review13.md`, `docs/notes/audit-tls13.md`), on reading what the
test asserts, and on the spot mutations listed in `docs/notes/compliance-rfc9846.md`; they were not all re-mutated.

## Summary

| File | Rows | ok | partial | open | na | deviation |
|---|---|---|---|---|---|---|
| `rfc9846.tsv` | 412 | 288 | 24 | 43 | 54 | 3 |

`rfc9846.tsv`: RFC 9846, TLS 1.3 (PROPOSED STANDARD, 2026-07, current; it obsoletes RFC 8446, 5246, 5077, 6961, 7627 and 8422
and updates 5705 and 6066), for the TLS 1.3 client engine and the TLS 1.3 server engine. The statements of RFC 9846 about TLS 1.2
(Appendix D, E, the downgrade values) are rows here with the engine that holds them; the TLS 1.2 wire rows themselves are in
`rfc5246.tsv` when that matrix exists. Erratum 9040 (Appendix E.2, verified) is applied: a server without
`supported_versions` negotiates TLS 1.2 or answers `protocol_version`.

## Deviations (`deviation`)

- `5.1-p8-s2`: The plaintext legacy_record_version is ignored for all purposes. D10: the default Strict policy refuses a plaintext record whose version is not the expected one; Lenient is the literal reading
- `E-p3-s1`: TLSPlaintext.legacy_record_version is ignored by all implementations. D10: same as 5.1-p8-s2
- `E.2-p2-s1`: legacy_record_version is always ignored by servers. D10

All three are the one decision D10 (`ROADMAP.md`): the default `RecordVersionPolicy::Strict` refuses a plaintext record whose
`legacy_record_version` is not the expected value, where the RFC says the field must be ignored. `Lenient` is the literal
reading and is one setter away (`docs/notes/record-version.md`).

## Partial rows (`partial`)

| Row | Requirement | What is missing |
|---|---|---|
| `4.2.2-p7-s5` | The generated session id is unpredictable. | The caller's Random supplies the octets; the facade draws them from it. No engine-level test of unpredictability is possible |
| `4.2.2-p8-s1` | When negotiating a pre-1.3 version the server checks that nothing but a valid extensions block follows the compression list, else decode_error. | Held by the TLS 1.2 server decoder; the 1.3-only server answers protocol_version first. See rfc5246.tsv for the 1.2 wire rows |
| `4.2.3-p4-s3` | The bytes of ServerHello.random are random and generated independently of ClientHello.random. | The caller supplies the random; the engine only refuses a value that ends in a sentinel (review13 records the independence as the caller's input) |
| `4.3.1-p3-s1` | Without supported_versions a server that also supports TLS 1.2 negotiates TLS 1.2 or older. | The 1.3 engine alone answers protocol_version (it is 1.3-only); the TLS 1.2 server handles the no-extension hello. There is no combined server, see backlog row B9 |
| `4.3.3-p10-s3` | On TLS 1.2 an ECDSA signature on any advertised curve is accepted. | Check is in the TLS 1.2 engine and sigverify; see rfc5246.tsv. No row-specific test named here |
| `4.3.8-p10-s1` | Key exchange values for each share are generated independently. | Secrets come from the caller's ClientInputs (one per group, each used at most once) |
| `4.3.8-p11-s1` | A key share is not reused for several connections. | Every ephemeral secret is consumed once by construction; the caller must draw fresh ones per connection (ClientInputs docs) |
| `4.3.8.2-p5-s1` | Elliptic-curve shares (P-256, P-384, P-521) are validated as points on the curve. | P-256 and P-384 only; secp521r1 is not implemented (backlog row B7) |
| `4.3.10-p6-s1` | A server validates the ticket age against the time since issue when handling 0-RTT. | The age window is enforced for every PSK resumption, which is stricter than the 0-RTT case; 0-RTT itself is not built (B2) |
| `4.3.11-p5-s1` | Each PSK has one hash; external PSKs record it or default to SHA-256; the server picks a compatible PSK and suite. | Ticket PSKs carry their suite hash; external PSKs are B3 |
| `4.5.1-p8-s1` | Receivers cope with extra certificates and any order, the end-entity first. | The engine passes the list to the Authenticator untouched, leaf first; ordering tolerance is the Authenticator's (certpath) |
| `4.7.1-p5-s1` | A client resumes only if the new SNI is valid for the original server certificate. | The engine resumes with the ticket the caller selected; checking the new name against the original certificate is the caller's Authenticator (the SNI recorded with the ticket is available) |
| `4.7.1-p6-s1` | On resumption the reported SNI is the one sent in the resumption ClientHello. | The engine reports no SNI of its own; the caller reads its own Config::server_name |
| `4.7.1-p9-s5` | A fresh ticket_age_add is generated for each ticket. | Drawn from the caller's randomness per ticket; no test shows two tickets with different values |
| `4.7.1-p15-s1` | Limits are placed on the total lifetime of keying material extended by successive tickets. | Each ticket carries its own lifetime; a chain of resumptions is not bounded by the original authentication time (a policy of the caller that issues tickets; no backlog row) |
| `4.7.3-p8-s1` | A sender does not let the number of key updates exceed 2^48-1. | Code checks write_generation against 2^48-1 (tls13::Handshake::key_update); the bound is unreachable in a test |
| `4.7.3-p8-s3` | A sender at the limit does not send its own KeyUpdate in answer to update_requested and ignores the flag. | Same bound; answering path guarded by the same check, not reached by a test |
| `7.1-p18-s1` | A secret is erased once everything derived from it has been computed. | Secrets are wiped on drop; the early and main secrets are dropped after use but no test shows the moment |
| `9.2-p1-s1` | supported_versions, cookie, signature_algorithms, signature_algorithms_cert, supported_groups, key_share and server_name are implemented. | All but signature_algorithms_cert (B6) |
| `C.4-p1-s2` | A server offers as many tickets as the client may use connections. | The count is the caller's setting |
| `E-p5-s1` | Implementations that support both TLS 1.3 and earlier report extended-main-secret use in their API whenever TLS 1.3 is used. | The exporter gate treats TLS 1.3 as always bound; no explicit API value for TLS 1.3 sessions |
| `E.1-p1-s1` | A client resuming a ticket starts with the version previously negotiated. | TLS 1.2 tickets resume under TLS 1.2; a combined hello offers both versions when a TLS 1.3 ticket is absent |
| `E.2-p1-s2` | Without it the server negotiates the minimum of legacy_version and TLS 1.2, aborting with protocol_version when it supports only higher versions. | Errata 9040 narrows this to TLS 1.2 or protocol_version. The 1.3-only server answers protocol_version; the 1.2 server handles legacy 0x0303; no combined server (B9) |
| `F.1.4-p1-s1` | Exporter secrets are erased as soon as possible. | Wiped on drop; the early erase after precomputation is not offered |

## Backlog (`open` rows, ROADMAP milestone M12)

Each entry is one `[open]` ROADMAP row whose first test is an ignored stub in `tests/compliance_rfc9846.rs`. Effort guesses
are working days for one engineer who has read the sections, including tests against the crate's own peer.

| Id | Gap | Rows of the matrix | Effort | Stub |
|---|---|---|---|---|
| B1 | Client certificate authentication (Certificate and CertificateVerify, `oid_filters`, `status_request` answer; the server requesting) | 4.3.5, 4.4.2, 4.5.1.1-p3, 4.5.1.2-p4, 4.5.2-p1/p15 | 4 | `client_authentication_not_implemented` |
| B2 | 0-RTT in both roles with the section 8 anti-replay store and the early exporter (owner decision D5 to be revisited) | 4.3.10, 4.3.11, 4.6, 4.7.1-p11, 7.5, 8, E.3, F.5.1 | 6 | `zero_rtt_not_implemented` |
| B3 | External PSKs and `psk_ke` | 2.2-p6, 4.3.9-p5, 4.3.11-p4, 4.4.2-p6, F.1-p9 | 3 | `external_psk_not_implemented` |
| B4 | Post-handshake authentication | 4.4.2-p4/p6, 4.7.2 | 2 (after B1) | `post_handshake_authentication_not_implemented` |
| B5 | Raw public keys and certificate-type negotiation (RFC 7250, not read) | 4.5.1-p9 | 2 | `raw_public_key_not_implemented` |
| B6 | `signature_algorithms_cert`, server `supported_groups`, `certificate_authorities` | 4.3.3-p2, 4.3.7-p7, 9.2-p1 | 1 | `signature_algorithms_cert_is_not_interpreted` |
| B7 | ffdhe groups (RFC 7919, not read) and secp521r1 | 4.3.8.1, 4.3.8.2 | 4 | `finite_field_groups_not_implemented` |
| B8 | OCSP stapling: `status_request` in a CertificateEntry (RFC 6066 and RFC 6960, not read) | 4.5.1-p6, 4.5.1.1 | 2 | `certificate_status_not_implemented` |
| B9 | One server that negotiates TLS 1.3 or TLS 1.2 | 4.3.1-p3, E.2 | 3 | `combined_server_negotiation_not_implemented` |
| B10 | A server that requires `server_name` | 4.5.1.2-p6, 9.2-p8 | 0.5 | `server_cannot_require_server_name` |

Open rows with no stub (the gap is under half a day and needs no row): `4.3.7-p7-s3`, a server sending `supported_groups`
(part of B6).

## What the pass found

No failure of a MUST in the two engines' handshake or record behaviour that an earlier review had not already recorded and
fixed. The pass tightened the TLS 1.3 client's configuration checks, which accepted the caller's lists as given although the
RFC forbids offering what they could hold: a duplicate `supported_groups` entry (4.3.7), a group in an `obsolete_RESERVED`
range (B.3.1.4), an MD5, SHA-224 or DSA signature pair or a reserved scheme (4.3.3), a legacy SHA-1 scheme listed before
another scheme (4.3.3) and key shares out of the order of `supported_groups` (4.3.8). The RFC 8448 trace replay needs the
published list, DSA pairs included, so `tests/traces.rs` now sends it as a raw `signature_algorithms` extension. The rest of
the work is evidence: the server's refusal of a `psk_ke`-only PSK offer and the on-the-wire shape of everything the engines
write (alignment before key changes, no empty Handshake or Alert record, one alert per record) are now tests.

## How the matrix was made

`rfc_info RFC9846` (current), `rfc_errata RFC9846` (one verified erratum, 9040, which Appendix E.2 row applies), then
`rfc_read view=normative` over sections 1 to 9 and 11 and Appendices B to F, and the plain text of 9.2, B.3.1.3, B.3.1.4 and
Appendix D and E. The normative view prints only paragraphs that contain a BCP 14 keyword, so a rule stated without one (a
structure's bounds, a figure) has no row. `docs/notes/compliance-rfc9846.md` lists what was read, the mutations and what was not.
