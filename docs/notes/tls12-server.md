# TLS 1.2 server (test peer)

Branch `server12`. Module `src/tls12_server.rs` (public, one `pub mod` line in `lib.rs`), tests `tests/tls12_server.rs`
and the filled stub `tls12::server_handshake` in `tests/tls12.rs`. No third-party code, no `unsafe`, no change to
`src/tls12_msg.rs` or `src/tls12.rs`: the server reuses the client's public `Output`, `TrafficKeys`, `Event`, `Random`,
`derive_master_secret`, `derive_key_block`, `finished_verify_data`, `alert_body` and the downgrade sentinels, and writes its
own ClientHello decoder and ServerHello/ServerKeyExchange encoders (about 80 lines) in the new file.

**Status (decision D32, 2026-12-29):** supported API, not fully hardened (`server-hardening.md`); before that it was documented as a test peer (D3). It has no
session cache, no resumption, no renegotiation, no client authentication, no CBC suites, no OCSP, no ALPN, no SNI-based
credential choice (the name is exposed through `client_server_name()` and is not echoed). That was the first version;
resumption, client authentication, stapling, and (branch `w2d-tls12-alpn-exporter`) ALPN, the credential choice by
`server_name` and the exporter have since been added. ALPN is chosen on every handshake and kept in no session or ticket
(RFC 7301 section 3.1). The name choice follows the rule of `tls13_server::NameSelector` and takes no caller's selector.

## Shape

* `ServerHandshake` works on handshake messages like `tls12::Handshake`: `handle_handshake(msg)`,
  `handle_change_cipher_spec(body)`, `handle_alert(body)`, `close()`, `take_alert()`; outputs are the client's `Output`
  values in order of effect: the flight (`ServerHello`, `Certificate`, `ServerKeyExchange`, `ServerHelloDone`) after the
  ClientHello; `ReadKeys` on the client's ChangeCipherSpec (the keys are held until then); `ChangeCipherSpec`,
  `WriteKeys`, `Finished`, `Established` after the client Finished verifies.
* `Server` is the record adapter, same API as `tls12::Client` (`handle_input`, `take_output`, `poll_event`,
  `send_application_data`, `close`). It is **not generic**: the brief asked for `Server<A>`, but a server without client
  authentication has nothing for `A` to be, and the signer lives in the `Credential`.
* `Credential { chain, signer: Option<Box<dyn Signer + Send>>, rsa_decryption_key: Option<RsaPrivateKey> }`; `ServerConfig`
  holds a list of them, suites in the server's order, groups in the server's order, and three flags
  (`allow_rsa_key_transport` default false, `require_extended_master_secret` default true, `tls13_capable` default false).
* `Signer { kind() -> SignerKind::{Ecdsa, Rsa}, schemes() -> &[SignatureScheme], sign(scheme, content) }`: the signer hashes as the
  scheme says and returns the wire signature (DER for ECDSA). The engine never looks inside the chain.

## Decisions (mine, flagged where the RFC text is silent)

* **Selection.** The server's suite order wins. Eligibility of an ECDHE suite: client offered it, a credential whose signer kind fits
  and has a scheme in the client's `signature_algorithms` (RFC 5246 section 7.4.3: the server MUST check candidate suites
  against that extension), a group in both `supported_groups` lists. A ClientHello with **no** `supported_groups` gets no ECDHE suite
  (RFC 8422 section 5.1 "MUST NOT negotiate" when unable to restrict to enumerated curves; an absent extension is taken as
  "cannot tell"). An absent `signature_algorithms` means `{sha1, rsa}` / `{sha1, ecdsa}` (RFC 5246 section 7.4.1.4.1) and the
  test signers cannot sign SHA-1, so such a client gets `handshake_failure`. Several credentials: the first that fits.
* **Alerts** (the RFCs mostly say "abort"; these are mine unless noted): `protocol_version` for a client below 1.2 or a
  `supported_versions` list without 1.2 (RFC 9846 appendix E.2 for the latter); `handshake_failure` for no common suite, a missing
  `extended_master_secret` (RFC 7627 section 5.2 "abort the handshake" = handshake_failure) and a non-empty
  `renegotiation_info` (RFC 5746 section 3.6 "abort"); `decode_error` for every structural defect (RFC 5246 section 7.4.1.2
  says decode_error for a length that does not match); `illegal_parameter` for duplicate extensions, two server names of
  one type (RFC 6066 section 3 forbids it), a point-format list without uncompressed (RFC 8422 section 5.1.2 says so), no null
  compression, and any invalid or all-zero ECDHE share (RFC 8422 section 5.11 says "abort"); `decrypt_error` for a client Finished
  that does not verify; `unexpected_message` for anything out of order; `internal_error` for a signer failure or an exhausted
  randomness source.
* **ClientHello version.** Above 1.2 is served at 1.2 (RFC 5246 section 7.4.1.3, RFC 5746 section 3.6). When
  `supported_versions` is present it is honoured: without 1.2 in it, `protocol_version`; with 1.3 in it and `tls13_capable` set,
  the server still negotiates 1.2 here (routing a 1.3 client to the 1.3 engine is the combined server's job) and sets the
  sentinel.
* **Extensions in ServerHello.** Only `renegotiation_info` (empty, when the client sent the extension or the SCSV `0x00ff`),
  `extended_master_secret` (when offered) and `ec_point_formats` `[0]` (when an ECC suite is selected and the client sent the
  extension: RFC 8422 section 5.2). `server_name` is echoed only when `Credential::server_names` guided the choice (RFC 6066 section 3 requires the echo when the server uses
  the name). Unknown extensions are ignored (RFC 5746 section 3.6).
* **Session id.** Always empty in the ServerHello: nothing is cached, so a non-empty client session id is not resumed.
* **RSA key transport.** Off unless the flag and a credential with a decryption key are both present; `ServerHandshake::new`
  refuses RSA suites without the flag. The premaster secret is `ClientHello.client_version || M[2..47]` from
  `decrypt_pkcs1_v15_fixed(ct, client_version || R)` with `R` 46 fresh random octets drawn before the decryption (RFC 5246
  section 7.4.7.1 first construction, "RECOMMENDED"): any defect and a wrong client version only change the master secret and show up as a
  Finished that does not verify. The structure of the message (the `opaque<0..2^16-1>` length) is checked and is a
  `decode_error`: that is the message format, not the processing of the encrypted premaster secret.
* **Downgrade.** With `tls13_capable` the last eight octets of `ServerHello.random` are `DOWNGRADE_TLS12` (RFC 9846 section 4.2.3);
  the signature covers them. Never set otherwise.
* **Renegotiation.** A ClientHello after the handshake gets the warning `no_renegotiation` (100) and is not hashed; any other
  handshake message is `unexpected_message`. A ClientHello during the handshake is `unexpected_message`.
* **Alerts received** follow the client engine: fatal ends without an answer, `close_notify` is answered (once), `user_canceled`,
  `no_renegotiation` and `unrecognized_name` warnings are ignored, other warnings are errors.

## Sources (all through `primarysource` on 2026-12-04; status by `rfc_info` recorded in `docs/notes/tls12.md`)

| Document | Sections read | cite: lines |
|---|---|---|
| RFC 5246 (obsolete, by RFC 9846) | 7.4.1.2, 7.4.1.3, 7.4.1.4, 7.4.1.4.1, 7.4.2, 7.4.3, 7.4.5, 7.4.7.1 | `RFC 5246 §7.4.1.2 "Client Hello"`; `§7.4.1.3 "Server Hello"`; `§7.4.1.4 "Hello Extensions"`; `§7.4.2 "Server Certificate"`; `§7.4.3 "Server Key Exchange Message"`; `§7.4.5 "Server Hello Done"`; `§7.4.7.1 "RSA-Encrypted Premaster Secret Message"` |
| RFC 7627 | 5.2 | `RFC 7627 §5.2 "Client and Server Behavior: Full Handshake"` |
| RFC 5746 | 3.6 (and 3.2 to 3.4 earlier) | `RFC5746§3.6 "Server Behavior: Initial Handshake"` |
| RFC 8422 | 5.1 (5.1.1, 5.1.2, 5.1.3), 5.2, 5.4 (5.4.1), 5.11 | `RFC 8422 §5.1 "Client Hello Extensions"`; `§5.2 "Server Hello Extension"`; `§5.4 "Server Key Exchange"`; `§5.11 "Public Key Validation"` |
| RFC 6066 | 3 | `RFC 6066 §3 "Server Name Indication"` |
| RFC 9846 | lines 1395-1430 (the sentinel), E.2 | `RFC9846:1395-1430`; `RFC 9846 §E.2 "Negotiating with an Older Client"` |

Earlier, for the client (still the source for the shared pieces): RFC 5246 7.4.7 (7.4.7.1, 7.4.7.2), 7.4.9, 8.1, 6.3; RFC 8422 5.7, 5.10;
RFC 5288 3; RFC 5289 3.2; RFC 7905 2; RFC 10015 4.

**Not read (so unverified):** RFC 5246 7.4.4 (CertificateRequest: the server sends none), 7.4.6 (client Certificate: a client
Certificate is `unexpected_message`), 7.4.8, 7.2.1 and 7.2.2 beyond what the client notes cover, 8.1 in the server context, A.5;
RFC 8422 5.3 (server certificate curve rules: the signer's curve is the caller's), 5.5, 5.6, 5.7 for the server side (the
client note covers the wire layout); RFC 5077; RFC 9846 4.3.1 for the server side (only E.2 read). The two-octet alert codes
are those of the `error` module. There is no published TLS 1.2 server transcript the crate can cite: the evidence is the
agreement of the server with the crate's own client and with an independent scripted client using a test-local `P_hash`; both
were written by the same agent, so a shared misreading is not caught (as for the client, see `docs/notes/tls12.md`).

## Tests

`tests/tls12_server.rs` (22 tests; names are in the ROADMAP rows) and `tls12::server_handshake` in `tests/tls12.rs` (message-level client
`Handshake` against `ServerHandshake`, all suites and groups). The scripted client in the test file writes its ClientHello,
parses the flight, runs ECDH, RSA encryption, the classic and extended master secret, the key block and both Finished values
with its own `P_hash`, and compares the server's `ReadKeys`/`WriteKeys` and Finished octet for octet. The signer in the test is
`ecdsa::sign_deterministic` over a test HMAC and the RSA private key's `sign_pkcs1_v15`.

### Mutation checks (2026-12-04)

Each mutation was applied to `src/tls12_server.rs`, `cargo test --test tls12_server` run, the killing tests noted and the file
restored from a copy (scripted, outside the repository).

| Mutation | Killed by |
|---|---|
| sentinel not set | `downgrade_sentinel_only_when_tls13_capable` |
| sentinel always | `downgrade_sentinel_only_when_tls13_capable` |
| session hash unused | `p384_signer_and_scheme_choice`, `independent_key_derivation_and_finished`, `debug_output_hides_secrets`, `no_renegotiation_after_the_handshake` and 6 more |
| ems not required | `extended_master_secret_policy` |
| version below 1.2 accepted | `client_hello_validation` |
| supported_versions ignored | `client_hello_validation` |
| compression not checked | `client_hello_validation` |
| suite not required offered | `p384_signer_and_scheme_choice`, `selection_rules`, `rsa_key_transport_is_opt_in_and_never_alerts`, `no_renegotiation_after_the_handshake` and 2 more |
| rsa flag ignored in selection | survives, equivalent: `ServerHandshake::new` already refuses RSA suites without the flag, so selection never sees one (defence in depth) |
| group not in client list | `p384_signer_and_scheme_choice`, `server_flight_contents_and_signature`, `client_key_exchange_validation`, `selection_rules` and 1 more |
| no groups ext tolerated | `selection_rules` |
| absent sigalgs accepts all | `selection_rules` |
| signer kind ignored | `selection_rules`, `server_flight_contents_and_signature`, `loopback_every_suite_group_and_signer` |
| duplicate extension accepted | `client_hello_validation` |
| non-empty renegotiation_info accepted | `client_hello_validation` |
| SCSV ignored | `selection_rules` |
| point formats without 0 accepted | `client_hello_validation` |
| two names of one type accepted | `client_hello_validation` |
| session id over 32 accepted | `client_hello_validation` |
| version of M kept in RSA premaster | `rsa_key_transport_is_opt_in_and_never_alerts` |
| RSA padding error raises alert | `rsa_decrypt_checks_the_modulus_size_of_the_ciphertext`, `rsa_key_transport_is_opt_in_and_never_alerts` |
| X25519 share length unchecked | `client_key_exchange_validation` |
| ECDHE CKE trailing octets accepted | `client_key_exchange_validation` |
| empty EC point accepted | `client_key_exchange_validation` |
| client Finished not compared | `transcript_covers_the_right_messages`, `finished_and_ordering_failures`, `rsa_key_transport_is_opt_in_and_never_alerts` |
| Finished length not checked | `finished_and_ordering_failures` |
| client Finished not hashed | `p384_signer_and_scheme_choice`, `independent_key_derivation_and_finished`, `debug_output_hides_secrets`, `no_renegotiation_after_the_handshake` and 5 more |
| CKE not hashed | `p384_signer_and_scheme_choice`, `alerts_and_close_over_records`, `independent_key_derivation_and_finished`, `debug_output_hides_secrets` and 6 more |
| server Finished with client label | `p384_signer_and_scheme_choice`, `alerts_and_close_over_records`, `debug_output_hides_secrets`, `no_renegotiation_after_the_handshake` and 5 more |
| CCS accepted in any state | `finished_and_ordering_failures` |
| CCS body not checked | `finished_and_ordering_failures` |
| no_renegotiation alert code changed | `no_renegotiation_after_the_handshake` |
| ec_point_formats always sent for ECC | `server_flight_contents_and_signature` |
| close_notify always answered | `alerts_and_close_over_records` |
| no_renegotiation warning not ignored | `alerts_and_close_over_records` |
| signed content randoms swapped | `p384_signer_and_scheme_choice`, `loopback_every_suite_group_and_signer`, `server_flight_contents_and_signature`, `downgrade_sentinel_only_when_tls13_capable` |
| params carry a fixed curve | `p384_signer_and_scheme_choice`, `transcript_covers_the_right_messages`, `client_key_exchange_truncated_at_every_length`, `alerts_and_close_over_records` and 9 more |
| first credential's chain always | `rsa_key_transport_is_opt_in_and_never_alerts`, `selection_rules`, `server_flight_contents_and_signature`, `loopback_every_suite_group_and_signer` |
| signer error ignored | `signer_failure_is_internal_error` |
| client write keys used for writing | `p384_signer_and_scheme_choice`, `independent_key_derivation_and_finished`, `debug_output_hides_secrets`, `no_renegotiation_after_the_handshake` and 5 more |
| ClientHello accepted after the ClientHello | `finished_and_ordering_failures` |
| ServerHello point format value | `p384_signer_and_scheme_choice`, `loopback_every_suite_group_and_signer`, `server_flight_contents_and_signature`, `downgrade_sentinel_only_when_tls13_capable` |
| reject_interleaving removed | first run SURVIVED (the engine rejects the CCS and application data records by itself); an ignorable warning alert between the halves of a message added to `interleaved_records_are_refused` kills it |
| require_aligned removed (equivalent expected) | survives, equivalent as in the client: `reject_interleaving` already refuses the ChangeCipherSpec record that would find a partial message |
| fatal alert from peer echoed | `alerts_and_close_over_records` |
| application data accepted before completion | `alerts_and_close_over_records` |
| empty ems with data accepted | `extended_master_secret_policy` |
| chain not required non-empty | `config_is_validated` |
| server read/write keys swapped (message level, in `tests/tls12.rs`) | `tls12::server_handshake` |

Not observable through the public API, so not mutation-checked: the wiping of the master secret, expected client Finished,
pending key sets and ephemeral key (`forget()`), that the 46 fallback premaster octets are drawn fresh (a wrong or constant
fallback only changes a secret nobody sees; the Finished fails either way), and that the Finished comparison is `ct::eq`
rather than `==` (constant time is by construction, not measured). The mutation script is not committed (scratch).

## Open points and owner decisions

* `Server` is not generic (see Shape); say if `Server<A>` is wanted for symmetry with `tls12::Client<A>`.
* Resumption lives in `src/tls12_server_resume.rs` (see the section below and `docs/notes/loopback.md`).
* The scripted `tests/tls12_support::Server` stays as it is: it can produce deliberately malformed flights that the real server
  must not, which the client tests need; the real server is used by the loopback and `server_handshake` rows only.

## Resumption and server_name (srvfix)

Read through `rfc_read`: RFC 6066 section 3 (current, PROPOSED STANDARD; no verified errata on the section). `cite:` RFC 6066 §3
"Server Name Indication", lines 292-412. What it says that this server relies on (paragraph 14): a server MUST NOT accept a
request to resume if the server_name extension "contains a different name" and "proceeds with a full handshake"; paragraph 10:
HostName is ASCII, A-labels for internationalized names, "DNS hostnames are case-insensitive", comparison algorithm in RFC 5890
section 2.3.2.4.

Implemented: the session id cache entry and the ticket plaintext (record version 3, which adds the `max_fragment_length` of the session) both carry the name the session was
created for (`Option<String>`, absent when the original hello had no server_name). `ServerHandshake::find_session` compares it
with the resuming hello's name through `tls12_server_resume::server_names_match` (ASCII case-insensitive equality) and, on any
difference, returns no session: a full handshake, never an alert, and the cached session stays for the right name. Both id and
ticket paths go through the same check; a renewed ticket repeats the stored name.

Not read / unverified: RFC 5890 section 2.3.2.4 (the comparison the RFC names); only ASCII case-folding is implemented, which is
exact for ASCII A-labels. A session with a name and a hello without one (and the reverse) is refused; paragraph 14 only speaks
of a "different name", so this is a deliberate stricter choice (a full handshake is always a safe answer), not an RFC
requirement. Tickets issued before this change (record version 1) no longer open and fall back to a full handshake.

Compatibility: `SessionCache12::insert` gained a final parameter `server_name: Option<&str>` and `Resumption12::issue` (crate
private) gained the same. Callers that restore persisted sessions pass `None`; such sessions resume only for hellos without a
server_name.

Mutations (each one at a time, reverted): comparison disabled (`if false && ...`): `review12::server_does_not_resume_a_session_for_a_different_server_name` and `loopback::tls12_resumption_requires_the_same_server_name` fail; name not stored in the ticket (`None` passed to `issue`): `loopback::tls12_resumption_by_ticket` and the new loopback test fail; name not stored in the cache (`None` to `insert`): `tls12_resumption_by_session_id`, `tls12_a_failed_connection_makes_the_server_forget_the_session` and the new test fail.

## Audit package W1-G (2026-12-25)

Changes from the audit, each with the mutation that its test caught. Where a section above says otherwise, this one is the later word.

* **Data after our `close_notify`.** `Server::close` on an established connection sets a flag and `on_record` then drops application data
  (RFC 5246 section 7.2.1: the side that closes need not wait, so the client may still have been sending). Before, such a record was a fatal
  `unexpected_message` after the `close_notify` and an error to the caller. The flag is set only when the handshake was complete: data
  before that stays `unexpected_message`, also under the keys of a client whose Finished has not arrived. Mutation: `self.closing = true`
  regardless, caught by `tls12_server::data_in_flight_when_the_server_closes_is_dropped` (the unfixed code failed the same test at its first
  `handle_input`). The DTLS 1.2 server (`dtls_server`) has its own record loop and was not looked at here.
  Review: a handshake record while `closing` is dropped too, before it reaches the reassembly buffer. A ClientHello that asks to renegotiate
  draws a `no_renegotiation` warning before the close, and one that crosses our `close_notify` drew a fatal `unexpected_message` after it
  (the engine is in `Closing` and has no arm for it). ChangeCipherSpec and alerts are handled as before. Mutation: the check in the
  `Handshake` arm replaced by `false`, caught by the same test at the `handle_input` after the close.
* **A renewed ticket keeps the session's creation time.** `Resumption12::renew` seals the `Found` it was given, `created_ms` included; `issue`
  is for a full handshake and stamps the caller's clock. Mutation: `created_ms: self.now_ms` in `renew`, caught by the unit test
  `tls12_server_resume::tests::a_renewed_ticket_keeps_the_creation_time_of_the_session` and by
  `loopback::tls12_a_renewed_ticket_keeps_the_age_of_the_session`.
  Review: the hint of a renewed ticket is `renewal_hint`, the smaller of the configured hint and the seconds left of `max_age_secs`
  (rounded up, at least 1; a configured 0 stays 0). `issue` sends the configured hint as before, also when it is longer than
  `max_age_secs`: that is the caller's pair of settings and was left alone. Mutation: `self.ticket_lifetime_hint_secs` in `renew`, caught by
  the unit test above and by `loopback::tls12_a_renewed_ticket_hints_at_what_is_left_of_the_session`.
* **MD5 and SHA-1 (RFC 9155; owner question Q9, the removal).** `usable_scheme` (not TLS 1.3 only, hash octet not 1 or 2) decides at four
  places: the scheme for the ServerKeyExchange, the list of the CertificateRequest, the check of a CertificateVerify and the validation of
  `client_auth` in `ServerHandshake::new`. A hello without `signature_algorithms` gets no ECDHE suite. Mutations, one run each: the
  ServerKeyExchange filter and the CertificateVerify check back to `tls13_only_scheme` (caught by
  `tls12_server::md5_and_sha1_never_sign_a_server_key_exchange` and by the CertificateVerify loop of
  `client_auth::tls12_md5_and_sha1_are_not_requested_and_such_a_certificate_verify_is_illegal_parameter`); the request filter (the same
  test, at the request); the configuration check (the same test, at its last assertion); `1 | 2` to `2` in `md5_or_sha1` (the
  ServerKeyExchange test, at an MD5 pair). There is no legacy switch: the crate's own signers never listed such a pair, so only a
  caller-written `Signer` or `client_auth` list is affected.
