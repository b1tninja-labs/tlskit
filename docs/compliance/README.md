# Conformance matrices

One tab-separated file per specification group: `id`, `level`, `role`, `requirement` (a short paraphrase, never the
words of the RFC), `status`, `test`, and an optional `note`. `tests/compliance_sync.rs` reads every `*.tsv` in this
directory and fails when a row and the test suite disagree. `ROADMAP.md` stays the plan: every `open` row here waits for
an `[open]` row of milestone M12a there, whose first test is the ignored stub the matrix row names.

| Status | Meaning | What the check requires |
|---|---|---|
| `ok` | A named test exists and would fail if the behaviour regressed | every named test exists, has `#[test]`, is not ignored |
| `partial` | Part is built and tested; the note says what is missing | the named tests are live |
| `open` | Not built, or waiting for an owner decision | the first named test is an `#[ignore = "not implemented ..."]` stub |
| `na` | Not this crate's job, or about a feature that is out of scope | no test; the note gives the reason |
| `deviation` | The crate does something else, on purpose, under an owner decision | the note cites the decision (`D<n>`); the named tests are live and show what it does instead |

`id` is the section and paragraph as `rfc_read` numbers them (`6.2.3.2-10`: section 6.2.3.2, paragraph 10; a letter
splits one paragraph into several statements). Rows from the documents that update RFC 5246 begin with `U` and the RFC
number (`U5746-3.6-2`: RFC 5746 section 3.6 paragraph 2). Test names are `module::name` for `tests/module.rs`, the form
`ROADMAP.md` uses. A row states one requirement; where one paragraph holds a MUST and a MAY about different behaviour it
is two rows.

## The documents

Status confirmed with `rfc_info` on 2026-12-05. **RFC 5246 is OBSOLETE** (obsoleted by RFC 8446 and RFC 9846) but it is
still the only text that specifies the TLS 1.2 handshake and record layer; RFC 9846 says it obsoletes RFC 5246 and
defines only the deltas for TLS 1.2 (its section 1.4, section 4.2.3 and appendix D). The rows follow RFC 5246 and add
what the updates changed.

| Document | Status | Where |
|---|---|---|
| RFC 5246, TLS 1.2 | PROPOSED STANDARD, OBSOLETE (RFC 8446, RFC 9846); 10 errata verified: 2865 and 4912 (the signature-list bounds) and 4507 (a ServerHello after a ClientHello is not an error) are applied by the engines (`docs/notes/tls12.md`), 2643 concerns SSL 2.0, the others are typography | `rfc5246.tsv` |
| RFC 5746, renegotiation_info | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 7627, extended master secret | PROPOSED STANDARD, OBSOLETE (RFC 9846) | `rfc5246-updates.tsv` |
| RFC 7507, fallback SCSV | PROPOSED STANDARD, OBSOLETE (RFC 8996) | `rfc5246-updates.tsv` |
| RFC 7905, ChaCha20-Poly1305 suites | PROPOSED STANDARD, current; **no BCP 14 keyword** (`rfc_read view=normative` found none), so no rows: its suite code points, the nonce rule (IV xor sequence number, no explicit part) and the AAD are covered by `record::tls12_gcm_chacha_record` and `review12::server_flight_and_keys_for_every_suite_and_group` | none |
| RFC 5288, AES-GCM suites | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 5289, ECC suites with SHA-256/384 and GCM | PROPOSED STANDARD (published as INFORMATIONAL), current | `rfc5246-updates.tsv` |
| RFC 8422, ECC for TLS 1.2 and earlier | PROPOSED STANDARD, OBSOLETE (RFC 9846); the only text of the ECC suites | `rfc5246-updates.tsv` |
| RFC 7919, FFDHE groups | PROPOSED STANDARD, current; finite-field DH is never offered (D9) | `rfc5246-updates.tsv` |
| RFC 8996, deprecating TLS 1.0 and 1.1 | BEST CURRENT PRACTICE 195, current | `rfc5246-updates.tsv` |
| RFC 10015, deprecating RSA and DH key exchange | PROPOSED STANDARD, current (2026-07) | `rfc5246-updates.tsv` |
| RFC 7465, RC4 | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 7685, ClientHello padding | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 6066, extension definitions | PROPOSED STANDARD, current (updated by RFC 9846) | `rfc5246-updates.tsv` |
| RFC 9846, TLS 1.3 | PROPOSED STANDARD, current: only the TLS 1.2 parts (section 4.2.3 downgrade sentinel, section 9.3 invariants); the rest is `rfc9846.tsv` | `rfc5246-updates.tsv` |

DTLS 1.2 is its own matrix (RFC 6347), written by another agent. RFC 5077 (tickets), RFC 5705 (exporters) and RFC 7301
(ALPN) are not rows here: they are not updates of RFC 5246's requirements, and their behaviour is in ROADMAP M6.

## Summary

| File | Rows | ok | partial | open | na | deviation |
|---|---|---|---|---|---|---|
| `rfc5246.tsv` | 131 | 77 | 8 | 11 | 34 | 1 |
| `rfc5246-updates.tsv` | 196 | 104 | 6 | 10 | 67 | 9 |

The summary lines above are checked by `tests/compliance_sync.rs`. Read them with care: `na` is mostly the SSL 2.0, finite-field,
renegotiation, client-authentication-extension and certificate-content rows (`D8`: the core parses no X.509, the caller's
`Authenticator` does, with `tlskit-pki` and `certpath`), not unfinished work.

## How the rows were produced and what `ok` means

Each normative statement was taken from `rfc_read view=normative` of the document (2026-12-05), one section at a time,
and paraphrased. A row is `ok` only when a named test exists, is live, and was read to check that it exercises the
behaviour. The review of the TLS 1.2 engines (`docs/notes/review12.md`) wrote most of those tests from the RFC text with
its own encoder, PRF and AEAD, and mutated the engines against them; this matrix reuses them and adds the tests listed in
`docs/notes/compliance-rfc5246.md`, where every new test and a sample of the old ones were broken once and seen to fail.
A test that cannot fail does not make a row `ok`: where only a unit test inside `src/` (which a matrix row cannot name)
covers a rule, the row is `partial` and says so (6.1-26, 6.2.3.2-10).

## What this matrix found

* **RFC 7507 was not implemented.** The server had no `TLS_FALLBACK_SCSV` check and the client could not send the value.
  Built: the server (a TLS 1.3 capable server refuses the value in a hello that does not also offer 1.3, with
  `inappropriate_fallback`) and `tls12::Config::fallback_scsv`. The `tls` facade has no option yet (backlog B5).
* **RFC 7919 section 4** asks for `insufficient_security` when a client lists a finite-field group and no suite is
  acceptable; the server sent `handshake_failure`. Fixed.
* **RFC 5246 section 4.7** says an implementation MUST accept a PKCS#1 v1.5 DigestInfo without NULL parameters; the RSA
  verifier refuses it on purpose (Wycheproof `MissingNull`, `docs/notes/wycheproof.md`). That is a documented policy
  without a decision number; it is open row B6.
* **RFC 5288 section 4 against RFC 5246 appendix E.1:** a GCM suite below TLS 1.2 is `illegal_parameter` in the first and
  `protocol_version` in the second; the client sends `protocol_version`. Owner decision B7.
* **The default HelloRequest policy** answers a `no_renegotiation` warning even in the middle of a handshake, where
  RFC 5246 section 7.4 says a HelloRequest SHOULD be ignored there. It is a documented choice under D14 (the `Ignore`
  policy conforms), recorded as `partial`.

## Owner decisions needed (rows marked `OWNER DECISION NEEDED` in a note)

* B6: accept a DigestInfo without NULL (RFC 5246 4.7). A relaxation of a verifier; strict DER of both forms only.
* B7: the alert for a GCM suite chosen below TLS 1.2 (RFC 5288 section 4 or RFC 5246 appendix E.1).
* B8: ratify as a deviation the opt-in legacy resumption that omits `extended_master_secret` from its ClientHello
  (RFC 7627 5.3: MUST send it; it also says a server MUST NOT resume without it when the hello has it).

## Backlog, in priority order (effort guesses)

| Id | Item | Rows | Effort |
|---|---|---|---|
| B1 | TLS 1.2 client authentication, client role: client Certificate, CertificateVerify, a `Signer` for the client key, a caller hook that picks the chain from the request | 7.4.4-11, 7.4.4-12, 7.4.6-5, -7, -12, -15, -16, 7.4.8-2, -6, U8422-3.1-1, U8422-5.6-4 | L, 3 to 5 days |
| B2 | The same, server role: send CertificateRequest, hand the chain and CertificateVerify to the Authenticator | 7.4.6-2b | M, 2 days after B1 |
| B3 | `max_fragment_length` negotiation (the record layer already has `set_max_fragment`) | U6066-4-* | S, 1 day |
| B4 | `status_request` client side: the extension, the CertificateStatus codec, a hook to the Authenticator (no OCSP parsing in the core) | U6066-8-2, -9, -17 | M, 2 days |
| B5 | `TLS_FALLBACK_SCSV` option on the `tls` facade (its ClientHello is built outside `tls12`) | U7507-4-2 | S, half a day |
| B6 | DigestInfo without NULL, if the owner says yes | 4.7-5b | S, half a day, plus a decision |
| B9 | RFC 7685 padding extension on the client (a MAY; only if a peer needs a longer hello) | U7685-3-1, -5 | S, hours |
| B10 | The receiver's sequence wrap as an integration test (needs a public way to move the receiver's counter, as the sender has) | 6.1-26 | S |
| B11 | CBC padding and MAC work equalised and measured on the target (Lucky13 class); stays `partial` until the ignored measurements run in CI | 6.2.3.2-10 | M, owner's assurance level (D6) |
| B12 | RSA blinding for the flagged RSA key transport (needs a random source in the primitive) | 7.4.7.1-26 | M; D9 keeps the feature off by default |
| B13 | Secure renegotiation (RFC 5746 3.5 and 3.7) | U5746-3.5-*, 3.7-* | XL; D14 refuses it, so only if the owner reverses D14 |
| B14 | Finite-field DH and RSA key transport as supported suites (RFC 7919) | U7919-* | XL; D9 and RFC 10015 say never, so not planned |
| B15 | The MAY extensions `client_certificate_url`, `trusted_ca_keys`, `truncated_hmac` | U6066-5-*, -6-*, -7-* | not planned (a server that receives them ignores them, tested) |

## Adding a row

Take the statement from `rfc_read ... view=normative`, paraphrase it, give it an id, and either name the live test or set
the status that says why not. Run `cargo test --test compliance_sync`. A new `open` row needs a stub in
`tests/compliance_rfc5246.rs` (or the file of its group) and an `[open]` row in `ROADMAP.md`; never delete a stub.
