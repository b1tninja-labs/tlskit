# The TLS server role for internet-facing use: gaps and plan (D3, after D32)

Written 2026-12-30 against `main` at db15042 (0.3.0, unreleased, `cryptokit` 0.2.0). A proposal: the owner decides.
First consumer: `stunrelay` (`stunkit`), TURN over TLS on port 5349, the sans-I/O engine driven by its own sockets and
threads. `stunkit`'s `ROADMAP.md` records that it waits for this.

## Status: phase 1 built (2027-01-01, branch `server-role`)

Not merged, not released. The sections below are the proposal as written on 2026-12-30; this one says what has changed.

| Gap | Now |
|---|---|
| G2 | Built: `max_handshake_size` on both server configurations, read by `tls::Server`; default and ceiling unchanged (decision 5: the defaults were kept). `tests/server_limits.rs`. |
| G4 | Built: the `interop` job in `ci.yml`, and a manual `tls::Server` run in `interop.md`. The job has not yet run on GitHub, and the manual run predates the buffer-release change. |
| G5, G6, G7 | Written: `docs/usage.md` section 11, with `tlskit-io/examples/tls_server.rs` run by `tlskit-io/tests/server_example.rs`. G6 is documented, not capped. |

Heap held by one connection, measured 2027-01-01 with a ClientHello as long as the limit admits and each unfinished
message one octet short of the limit, in one-octet records (method and peaks in `docs/usage.md` section 11):

| | Default (unchanged) | 16 KiB | 4 KiB |
|---|---|---|---|
| Before the ClientHello is complete | 1.19 MB | 154 kB | 43 kB |
| After the server's flight, waiting | 264 kB | 35 kB | 14 kB |
| Then the next message unfinished | 527 kB | 51 kB | 15 kB |

The 786,426 octets of G2 are what the client sends for a 128 KiB hello; the server holds more than it was sent because
the buffers grow by doubling and the message is copied out of the records. Until this work the record-level servers
also kept the capacity of their input buffer after reading it (362 kB for a 60,000-octet hello in one-octet records, in
`tls::retained_capacity_tests`); they now give it back. The TLS 1.0, 1.1 and DTLS servers and the clients are unchanged.

After review (2027-01-01): the example gained a cap per source address (IPv6 by /64) and handshake rate limits, and
sharing one connection between a reader and a writer thread, which the proposal below listed as not reviewed, is
documented in `usage.md` section 11 with a tested example (`tlskit-io/examples/tls_duplex.rs`). That is the pattern and
this repository's example only: `stunkit`'s own threading has still not been reviewed against it. No public API was
added.

Found on the way: on TLS 1.2 `Server::close` after the peer's `close_notify` is an error, on TLS 1.3 it is not.

Open: G1 and phase 0 (release), G3 (RSA blinding), G8 to G14, and decisions 1 to 4, 7 and 8. `SECURITY.md` is
unchanged.

## Recommendation

**Support `tls::Server` for internet use in a narrow, written form once phase 1 below is done; phase 2 (RSA blinding)
then widens it to RSA keys.** The narrow form:
TLS 1.3 and 1.2, an ECDSA (or EdDSA) server key, resumption off, no client authentication, and a caller that sets the
connection limits and timeouts. Say "supported, not independently audited". Do not add `TLS_DHE_RSA_*`.

The engine is closer to this than the three-day-old review suggests: D32 already made it a supported API and
`SECURITY.md` already puts it in scope. What is missing is a release (nobody can depend on 0.3.0 yet), limits the
caller can lower, a written caller contract, a repeatable test against another implementation, and either RSA blinding
or an explicit statement that RSA keys are outside the claim.

`D3` itself is closed (by `D32`). The open question is what "supported" promises, so record the answer as a new
decision.

## The earlier review, rechecked

| Claim (about published 0.2.0) | Now |
|---|---|
| Servers are documented as test peers | True of 0.2.0 (its `README.md`), which is still the newest on crates.io (`cargo search`). Not true of `main` for the TLS servers (D32, `SECURITY.md`), except one leftover: the `README.md` module table row "Server test peers". `docs/notes/tls12-server.md` and `tls13-server.md` keep "(test peer)" in their titles. |
| No RSA blinding in `cryptokit` | Still true in 0.2.0: `bignum.rs` and `rsa.rs` module headers say "No blinding". 0.2.0 does have the CRT path with a public-exponent re-check before release. |
| TLS 1.2 allows MD5 and SHA-1 handshake signatures; data after `close_notify` draws a fatal alert | Both true of 0.2.0, both fixed on `main` (`CHANGELOG.md` 0.3.0; `tls12_server.rs` `usable_scheme`, `closing`). The first needed a caller's signer that lists such a pair. |
| No `DHE_RSA` suite, which RFC 8489 makes mandatory | No such suite (no code point 0x009E in `src/`). See below: adding it would be wrong. |

0.2.0 also has a worse server defect than any of these: a session made without client authentication resumes on a
server that requires a certificate (`CHANGELOG.md`, D29). It needs resumption and client authentication both on.

## What binds TURN over TLS today

Read through `primarysource` on 2026-12-30.

* RFC 8656 section 3.1 sends TLS matters to RFC 8489 section 6.2.3.
* RFC 8489 section 6.2.3 (first paragraph): the ECDHE_RSA and DHE_RSA AES-128-GCM suites "MUST be implemented ...
  except if deprecated by rules of a specific STUN usage"; its second paragraph requires following BCP 195.
* RFC 10015 section 3 (July 2026): TLS 1.2 servers "MUST NOT select FFDHE cipher suites", its table 3 includes
  `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`, and it updates RFC 9325 (BCP 195), RFC 5246 and RFC 5288. It does **not**
  list RFC 8489 among the documents it updates. RFC 9325 section 4.1 already said SHOULD NOT.
* RFC 9325 also asks for: forward secrecy, RSA keys of at least 2048 bits, no MD5 or SHA-1 signatures, extended master
  secret, `renegotiation_info`, `no_application_protocol` on an ALPN mismatch (section 3.8), `unrecognized_name` for an
  unknown SNI (section 3.7), and, with tickets, key rotation and limited ticket life (section 3.4). The engines do
  these; rotation is the caller's (`TicketKeys::rotate`).
* TLS 1.3's mandatory suite, group and signatures (RFC 9846 section 9.1) are all present.
* ALPN `stun.turn` is registered by RFC 7443 (Informational). Nothing read here requires it.
* RFC 9852 (TLS 1.3 required) is for new protocols, which TURN is not.

So the DHE_RSA "MUST implement" is text that a later document forbids a server to act on. Not offering it is a
deviation from RFC 8489's letter that should be recorded, not fixed. Not read: errata beyond section 6.2.3 (none on
it), and any Internet-Draft revising RFC 8489.

## What already holds

* One front end for TLS 1.3 and 1.2 (`tls::Server`), sans-I/O, `Send` with a `Send` signer (checked by compiling an
  assertion; `tests/send.rs` asserts the engines, not the front end).
* Hostile-input review of both engines and the front end, findings fixed with tests (`server-hardening.md`). Run today:
  `server_hardening12` (9), `server_hardening13` (13), `robustness_servers` (7), `fuzz_sweep` (27), `tls12_server`
  (32), `tls13_server` (38), `facade_parity` (14), all passing. The four latest scheduled `nightly` runs passed.
* Safe defaults: 0-RTT and external PSKs cannot be set on `tls::Server` at all (`ServerTls13` has no setter); resumption
  is off until `with_resumption`; RSA key transport and CBC suites are off; renegotiation is refused; extended master
  secret is required; 2048-bit RSA floor for signers that report their size.
* SNI choice of certificate, `require_server_name`, ALPN, client authentication, stapled OCSP.
* Certificate and key reload needs nothing: each connection's `Server` is built from values the caller holds, so
  swapping them affects new connections only. `tlskit_pki::Credential` loads PEM.
* `stunrelay` already bounds TCP connections and addresses and times out idle ones (`relay.rs`, `Limits`).
* Public types are closed to literals and exhaustive matches (D33), so 0.3.x can add fields.

## Gaps

Severity is for an internet-facing TURN server. Effort: S one change with a test; M several files or two repositories;
L several rounds, or something only the owner can arrange.

| # | Gap | Severity | Evidence | Effort |
|---|---|---|---|---|
| G1 | 0.3.0 is unpublished. The newest release calls the servers test peers and has the defects above. | High (blocks) | `cargo search tlskit`: 0.2.0; `CHANGELOG.md` | S (owner approves the release) |
| G2 | Pre-authentication memory cannot be lowered. About 786 kB is accepted before a ClientHello completes (one-octet records), and about 256 kB of one unfinished TLS 1.2 message after it. No server setter; `HandshakeBuffer::with_limit` is not reachable from `ServerConfig`. 1,000 half-open connections can hold several hundred MB. | High | Measured today: 786,426 octets; 261,891 octets. `MAX_FIRST_HELLO` in `tls.rs`; `DEFAULT_HANDSHAKE_LIMIT` in `record.rs` | M |
| G3 | RSA private operations have no blinding. No remote attack is demonstrated; the constant-time claim is source-level only and the RSA timing runs used keys without CRT components, so the CRT path that 0.2.0 added is not measured. | High for an RSA key, none for ECDSA | `cryptokit` 0.2.0 headers; `tests/constant_time.rs` builds keys with `from_be_bytes(n, e, d)` | M (`cryptokit` needs randomness passed in; release; signers) |
| G4 | No test against another implementation runs anywhere by default or in CI. The server interop test exists and is gated on `TLSKIT_INTEROP`; no workflow sets it. The wider matrix in `interop.md` was a one-off before 0.3.0. | High for a support claim | `tlskit-cli/tests/interop.rs`; no `TLSKIT_INTEROP` in `.github/workflows/` | S |
| G5 | The caller contract is not written for users. What the caller must do (handshake deadline, idle deadline, connection caps, drain events after every input, bound unread output, drop failed connections) is only in a hardening note. The engines read no clock by design. | Medium | `server-hardening.md`; `docs/usage.md` client table | S |
| G6 | Work and events that grow with peer input are not capped: empty application data, warning alerts, `change_cipher_spec`, `user_canceled`, `KeyUpdate`. Cost is linear; output does not amplify. | Medium (document; cap later if measured) | `server-hardening.md`, "Left" sections; not re-measured | S document, M cap |
| G7 | Handshake CPU is the cheap denial of service: about 0.9 ms (ECDSA P-256) against 4.9 ms (RSA-2048) for client plus server, so RSA costs about five times more per unauthenticated hello. No rate limit hook is needed (the caller can count), but say it. | Medium | `perf.md` handshake table (one machine; not re-run) | S |
| G8 | No external review; one model review per engine. | Medium (disclose) | `SECURITY.md` | L |
| G9 | Fuzzing is deterministic mutation with a rotating nightly seed; no coverage-guided campaign. | Medium | `fuzz-sweep.md`, `nightly.yml` | L (a tool is a dependency and tooling decision) |
| G10 | Resumption under attack (cache eviction, ticket replay, TLS 1.3 single use without a `TicketLedger`) has no review. | Medium if on; none if off | `server-hardening.md` | M |
| G11 | The server front end has no `transport_closed`, so it reports no truncation; the caller must treat end of stream without `PeerClosed` as truncated. | Low for TURN (length-framed messages) | only the client engines define it | S |
| G12 | `tlskit_pki::Credential::server` returns a built server with no way to set ALPN, SNI names or limits; `stunrelay` has to assemble from `signer()`. | Low | `tlskit-pki/src/credential.rs` | S |
| G13 | Constant time is not established for compiled code (the `[open]` D6 row); the TLS 1.3 padding scan reveals padding length to a local timer. | Low for this use | `secret-flow.md` R1; `constant-time.md` | L |
| G14 | Stale wording and results: the `README.md` row, the note titles, timing results of 2026-12-04 that predate the `cryptokit` move. | Low | above | S |

Not gaps for the first consumer: session tickets and 0-RTT (leave off), client authentication (TURN authenticates in
STUN), DTLS (`turns` over DTLS is a separate, later claim: the DTLS servers remain test peers).

## Plan and what `SECURITY.md` could say

| Phase | Work | Claim possible afterwards |
|---|---|---|
| 0 | Publish 0.3.0 with today's wording (G1, G14). Say what 0.2.0 has. | "TLS servers are a supported API, not fully hardened" (as now, but installable). |
| 1 | Caller contract in `docs/usage.md` with a tested server example, including limits and costs (G5, G6, G7). A lowerable handshake size limit on both server configs and the front end, defaulting to today's (G2). Interop job in CI for `tlskit listen` against `openssl s_client`, and one dated manual run of `tls::Server` itself (G4). | "`tls::Server` is supported for internet-facing use when the caller applies the documented limits and timeouts. Pre-authentication memory per connection is bounded and configurable. Tested against OpenSSL. Not independently audited. Use an ECDSA or EdDSA key: RSA signing is not blinded." `stunrelay` can ship `turns:` on this. |
| 2 | RSA blinding in `cryptokit`, its signers here, CRT timing run (G3, part of G13). | As phase 1 without the key restriction: "RSA signing is blinded; timing is checked at source level and measured on one machine, not proven." |
| 3 | Resumption review with tests (G10); `transport_closed`; `Credential` options (G11, G12). | Resumption included in the claim. |
| 4 | External review and a sustained coverage-guided campaign (G8, G9). | "Reviewed by NAME on DATE at COMMIT, findings fixed." Nothing before then says "audited". |

`G2` adds setters and changes no behaviour by default, so it need not delay 0.3.0; `stunrelay` then takes 0.3.1.

Phase 1 is enough for the narrow claim, so `stunrelay` with an ECDSA key can start after it. Phase 2 removes the key
restriction.

## Decisions for the owner

1. **What "supported" promises.** The narrow form above (recommended), or wait for external review.
2. **Release 0.3.0 now**, and whether 0.2.0 gets an advisory, a yank or a backport for the D29 defect.
3. **RSA:** build blinding (recommended, after phase 1), or keep RSA outside the claim permanently. Refusing RSA keys
   is not proposed: ECDHE_RSA is what RFC 8489 and RFC 9325 expect to be available.
4. **Record the DHE_RSA deviation** from RFC 8489 section 6.2.3 on the grounds of RFC 10015 (recommended), and whether
   to report an erratum or raise it with the IETF.
5. **Default handshake size limit for servers:** keep 128 kB and 256 kB with a setter (recommended), or lower the
   defaults, which can break a peer with large chains or many extensions.
6. **Interop in CI:** allow a job that runs the runner's `openssl` (D39 allows the test; CI is not stated).
7. **Money or people for an external review**, and approval of a fuzzing tool in CI (`assurance.md`, "Owner approval").
8. **Scope:** DTLS servers stay test peers (recommended) until a consumer needs `turns` over DTLS.

## Not verified

The full test gates were not run. `tests/interop.rs` was not run. No timing was measured today and no load test was
done. `stunkit`'s threading around one `Server` (a reader and a writer sharing it) was not reviewed (see the status
section for what has been written since). G6 and G10 are
taken from the earlier notes.
