# The handshake detail of `connect` and `cert HOST:PORT`

Branch `cli-handshake-detail`, 2026-12-25, on top of `cli-foundation`. What the two commands show beyond the negotiated
parameters, the core accessors that needed, and what was deliberately left as octets. `docs/cli.md` has the user's view
(the section "The handshake detail"); this note has the reading record, the decisions and the mutation table.

## What was read

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 6962 (Experimental, 2013-06, obsoleted by RFC 9162; `rfc_info`) §3.2 | read | `Version` (v1 is 0), `LogID` (32 octets, the SHA-256 of the log's key), `CtExtensions<0..2^16-1>`, the `SignedCertificateTimestamp` fields in order (version, id, `uint64` timestamp, extensions, the `digitally-signed` element), the timestamp in milliseconds since the epoch |
| RFC 6962 §3.3, §3.3.1 | read | the three ways an SCT reaches a client; `SerializedSCT<1..2^16-1>` in `sct_list<1..2^16-1>`; a client skips SCTs of a version it does not know; the certificate extension 1.3.6.1.4.1.11129.2.4.2 holds the list as an OCTET STRING; the ClientHello extension has empty `extension_data`; a server sends SCTs only to a client that sent the extension |
| RFC 6962 errata (`rfc_errata`) | read | one verified erratum, on §4.2 (the log API), not on what is used here |
| RFC 6962 §3.1, §3.4, §2.1.4 beyond one sentence, and the OCSP extension 1.3.6.1.4.1.11129.2.4.5 | not read | SCT verification is not built |
| RFC 9162 | not read | only its status as the successor (`rfc_info`); its `transparency_info` is another extension and is not offered |
| RFC 9846 §4.3 ¶5 to ¶10 and table 1 | read | where an extension may appear; a response without a request is `unsupported_extension`; table 1 lists only Recommended extensions, so `signed_certificate_timestamp` is absent from it |
| RFC 9846 §4.5.1 ¶7, ¶8 | read | the sender's certificate first; each following one should certify the one before it; a trust anchor may be left out; implementations should cope with extraneous certificates and other orders |
| RFC 9846 §4.5.1.1 | read | TLS 1.3 carries the OCSP response and the SCTs in extensions of the CertificateEntry; TLS 1.2 and below carry SCTs in a ServerHello extension |
| RFC 9846 §4.7.1 ¶8, ¶9, ¶11 | read | `ticket_lifetime` in seconds, `max_early_data_size` |
| RFC 9846 §4.2.4, §4.3.4, §4.3.7, §4.4.2 | headings only | the section numbers cited beside existing code were checked against the document's headings |
| RFC 5246 §4.7 ¶2, ¶3 | read | `DigitallySigned`: a `SignatureAndHashAlgorithm` and `opaque signature<0..2^16-1>` |
| RFC 5246 §7.4.1.4.1 ¶2 to ¶6 | read | the `HashAlgorithm` and `SignatureAlgorithm` values and their names |
| RFC 5246 §7.4.2 ¶9 | grep only | TLS 1.2 requires each certificate to certify the one before it |
| RFC 5077 §3.3 ¶3, ¶5 | grep only | `uint32 ticket_lifetime_hint` |
| RFC 5280 §7.1 ¶1 to ¶7 | read | name comparison is more than octet equality (string preparation, case folding); the comparison here is stricter and says so |
| IANA TLS ExtensionType Values (file updated 2026-11-30), values 18 and 28 | read | `signed_certificate_timestamp` (CH, CR, CT; not Recommended), `record_size_limit` (CH, EE) |
| IANA TLS ClientCertificateType Identifiers | read | the names of the values 1 to 6, 20 and 64 to 68 |
| Rec. ITU-T X.690 (02/2021) §8.1.2.2 to §8.1.2.5, §8.1.3.4, §8.1.3.5, §10.1, §10.2; X.680 (02/2021) §23.2 | read | the identifier octet of a primitive universal type, the short and long length forms, DER's minimal definite length, no constructed strings in DER, OCTET STRING is universal 4 |
| RFC 6960 (OCSP) | not read | no OCSP decoder is built |
| RFC 8449 (`record_size_limit`) | not read for this change | the tool does not offer the extension (the library has it since 2026-12-29) |

## What the core exposed and what was added

Already there: `tls13::Handshake::server_extensions` (EncryptedExtensions), `server_supported_groups`,
`certificate_status`; `tls12::Handshake::server_extensions` and `tls10::Client::server_extensions` (only the answers the
engine does not interpret); the stapled response through `Authenticator::on_certificate_status`; `named_group`.

Added, all read-only and none read back by an engine:

| Where | What |
|---|---|
| `tls::Client` | `server_hello_extensions`, `encrypted_extensions`, `hello_retry_request_extensions`, `certificate_entry_extensions`, `certificate_request_info`, `ticket_info`, `tickets_received` |
| `tls13::Handshake` | `server_hello_extensions`, `hello_retry_request_extensions`, `certificate_entry_extensions`, `certificate_request_info`, `ticket_info`, `tickets_received` |
| `tls12::Handshake` | `server_hello_extensions` (as received, before the resumption hook takes `session_ticket` out), `certificate_request_info`, `ticket_info` |
| `tls10::Client` | `server_hello_extensions` |
| `auth` | `CertificateRequestInfo` |
| `resume` | `TicketInfo` (three numbers; no ticket, nonce or `ticket_age_add`) |
| `tls::Config` | `with_signed_certificate_timestamps`, `signed_certificate_timestamps`: the one addition that changes a hello, off unless called |
| `tls13_server::ServerCredential`, `tls12_server::Credential` | the public field `sct_list` and `with_signed_certificate_timestamps`, so that the test peers can send a list to a client that asked |

Decisions:

1. **The SCT offer is a method on the built `Config`, not a field of `ConfigBuilder`.** `ConfigBuilder` is built with
   struct-update syntax in the tests and by callers, so a new field there is one more breaking change; `Config` has only
   private fields.
2. **The engines record, the command line interprets.** The accessors return `(type, extension_data)` lists; the SCT
   decoder, the names and the report are `tlskit-cli`'s. The core still parses no SCT and no OCSP response.
3. **TLS 1.2 `server_hello_extensions` is recorded before the extensions are checked**, so it is what the server sent,
   the extensions the engine consumes included. The older `server_extensions` is unchanged.
4. **Ticket facts are kept whether or not resumption is on**, bounded at 16 with a separate count.
5. **`sct_list` on the two server credentials is a public field**, like `ocsp_response` beside it.

## Decisions in the command line

1. **OCSP: decoded for display, judged by certpath** (replaces "octets, not a decoder", which held until the row was
   built). `certpath::ocsp::check_response` does the verification and gives no fields of a refused response, and its
   reader is private, so `tlskit_pki::ocsp::decode` walks the fields a report shows with the small DER reader of
   `tlskit-pki` (`der.rs`), and `judge` takes signature, binding and status from certpath alone. Which of the first two
   held on a refusal is read from the order of certpath's checks: the window comes after both, the `CertID` after the
   signature. The issuer is chosen by name and must have signed the certificate (`tlskit_pki::issuer`), or a server
   could send any key under the issuer's name.
2. **SCTs: verified only under named keys.** The list is TLS presentation language, read from RFC 6962 with
   `tlskit::wire`; `tlskit_pki::ct` rebuilds what was signed. A precert entry needs the issuer's key and the
   `TBSCertificate` without the SCT list; the precertificate signing certificate of section 3.1 needs nothing extra,
   since section 3.2 puts the final issuer into what is signed. The algorithm is shown as the two octets RFC 5246 names
   (`ecdsa+sha256 (0x0403)`), not as a TLS 1.3 `SignatureScheme`, which would imply a curve the SCT does not state.
3. **One DER header outside x509kit.** The certificate extension wraps the list in an OCTET STRING, and x509kit does
   not type this extension. `tlskit_pki::facts::octet_string_contents` reads exactly one primitive, definite, minimal
   header from X.690 and refuses everything else. It should become a typed extension of x509kit.
4. **Chain order by name only.** `facts::names` compares the encodings of subject and issuer. That is stricter than
   RFC 5280 §7.1, and it is not a signature check; every line says both. `out-of-order` and `unlinked` are told apart by
   walking the issuer path from the first certificate, which ends at the first self-issued one.
5. **`cert HOST:PORT` asks for the staple and the SCTs by default; `connect` and `expiry` do not.** Looking is what `cert`
   is for. With `--legacy-tls` the staple is asked for only on `--ocsp`: the TLS 1.0 and 1.1 engine does not read a
   `CertificateStatus` message, and a legacy server that answered the extension would be refused.
6. **Tickets are waited for, briefly.** A TLS 1.3 server sends them after the handshake. `cert` reads for up to
   `--ticket-wait` (250 ms) and stops 40 ms after the first ticket; `connect` reports what arrived during its exchange.
   A ticket raises no event, so the wait reads in 10 ms slices and looks at the engine's count (the first version waited
   for an event and always used the whole allowance; the test that times the wait found it).
7. **JSON: members of `observation` on `cert`, events on `connect`.** `cert --json` keeps its three events (a test of the
   foundation pins them); `connect` already streams events, so `detail` follows `handshake` and `tickets` precedes
   `result`.
8. **Record size limit: stated as absent.** The tool offers no `record_size_limit` and the facade has no switch for
   `max_fragment_length`, so the line says that none was negotiated and why.

## Not built

* An OCSP decoder and any judgement of a staple (open row).
* SCT signature verification, and SCTs carried inside an OCSP response (open row).
* A `record_size_limit` option of the tool (the library has the extension).
* The certificate request of a TLS 1.0 or 1.1 server (open row).
* The detail on `probe` and `dtls connect`.

## Unverified

* No third-party peer: the SCTs and the "OCSP response" of the tests are octets built in the test from the structure
  definitions, the servers are this workspace's own. That a real log's SCT or a real responder's response is shown
  correctly has not been observed.
* The wait for tickets is tuned (250 ms, 40 ms, 10 ms) without measurements against real servers.

## Mutations

One at a time, each restored (`mutate.py` and `mutations.txt` in the scratch directory of the branch's author).

| Mutation | Caught by |
|---|---|
| tls13: ServerHello extensions not recorded | `handshake_detail::a_tls13_handshake_reports_the_extensions_of_each_server_message` |
| tls13: HelloRetryRequest extensions not recorded | `handshake_detail::a_hello_retry_request_is_reported_with_the_group_and_the_cookie_it_carried` |
| tls13: CertificateEntry extensions not recorded | `handshake_detail::signed_certificate_timestamps_are_asked_for_only_on_request_and_arrive_with_the_tls13_certificate` |
| tls13: the request not recorded | `handshake_detail::a_request_for_a_client_certificate_is_reported_as_received` |
| tls13: tickets not counted; ticket facts not kept | `handshake_detail::session_ticket_facts_are_counted_without_resumption_and_carry_no_ticket` |
| facade: `with_signed_certificate_timestamps` sets nothing | the SCT tests of `handshake_detail` |
| facade: the TLS 1.2 hello omits the extension | `handshake_detail::timestamps_a_tls12_server_sends_unasked_are_an_unsupported_extension`, `a_tls12_handshake_reports_every_server_hello_extension_and_the_timestamps_in_it` |
| facade: the TLS 1.2 engine is not told the extension was offered | the same |
| facade: the extension is always offered | `handshake_detail::signed_certificate_timestamps_are_asked_for_only_on_request_and_arrive_with_the_tls13_certificate` |
| facade: `encrypted_extensions` returns the ServerHello list | `handshake_detail::a_tls13_handshake_reports_the_extensions_of_each_server_message` |
| tls12: ServerHello extensions not recorded | `handshake_detail::a_tls12_handshake_reports_every_server_hello_extension_and_the_timestamps_in_it` |
| tls12: request without CA names; without certificate types | `handshake_detail::a_request_for_a_client_certificate_is_reported_as_received` |
| tls13 server, tls12 server: the list is sent unasked | the SCT tests of `handshake_detail` |
| tls10: ServerHello extensions not recorded | `handshake_detail::a_legacy_handshake_reports_its_server_hello_extensions` |
| tls12: ticket facts not kept | `tlskit-cli/tests/detail::a_tls12_ticket_is_counted_when_the_client_asked_for_one` |
| pki: any tag accepted; a long form below 128; a leading zero length octet; trailing octets | `tlskit-pki/tests/facts::exactly_one_primitive_definite_minimal_octet_string_is_read` (the leading-zero case survived the first run: the test's only case also had the wrong contents length; a case with matching contents was added) |
| pki: an empty name is self-issued | `tlskit-pki/tests/facts::an_empty_subject_is_never_self_issued` |
| pki: an unreadable extension means "no list" | `tlskit-pki/tests/facts::the_embedded_sct_list_is_found_by_its_oid_and_unwrapped` |
| pki: no upper bound on the time | `tlskit-pki/tests/facts::a_millisecond_time_is_rendered_and_an_absurd_one_is_not` |
| pki: the OID's last arc changed | `tlskit-cli/tests/detail::a_certificate_file_gets_the_order_of_its_chain_and_its_embedded_timestamps` and others |
| sct: octets after the signature accepted; unknown version parsed as v1; no cap on entries; octets after the list accepted | `tlskit-cli/tests/detail::an_sct_list_is_decoded_entry_by_entry_and_its_bounds_hold` |
| detail: subject and issuer swapped in the link test; out-of-order reported as unlinked | `tlskit-cli/tests/detail::the_order_of_a_chain_is_judged_by_name_and_says_so` |
| detail: the path does not end at a self-issued certificate | the same (survived the first run; the case with a second copy of the root was added) |
| detail: the staple's `signature` is `verified` | `tlskit-cli/tests/detail::cert_of_a_tls13_server_reports_everything_it_sent_and_claims_nothing` |
| detail: a CA name is not escaped; the CA names are not bounded | `tlskit-cli/tests/detail::what_a_hostile_server_puts_in_these_fields_stays_bounded_and_harmless` |
| detail: the TLS 1.2 ServerHello is not searched for SCTs | `tlskit-cli/tests/detail::cert_of_a_tls12_server_reports_its_server_hello_and_its_request` |
| detail: the wait for tickets is not shortened after the first ticket | `tlskit-cli/tests/detail::cert_of_a_tls13_server_reports_everything_it_sent_and_claims_nothing` (the first version of the wait never ended early at all; the mutation "return at once after the first ticket" survived against it, and the timing assertion written in answer found the defect) |
| cert: SCTs asked only with `--sct`; the staple asked only with `--ocsp` | `tlskit-cli/tests/detail::a_server_that_prefers_another_group_and_sends_nothing_else_is_reported_as_such`, `the_staple_and_the_timestamps_are_asked_for_by_cert_and_only_on_request_by_connect` |
| cert: tickets never waited for | `tlskit-cli/tests/detail::cert_of_a_tls13_server_reports_everything_it_sent_and_claims_nothing` |
| connect: `--show` never waits for tickets; `result` has no `tickets` | `tlskit-cli/tests/detail::connect_reports_the_detail_after_the_handshake_and_the_tickets_at_the_end` |
| trust: the staple's octets are not kept | the `cert` tests of `tlskit-cli/tests/detail` |
| common: `--sct` does not reach the configuration | the same, and the `connect` test |

Not mutated: the 16384 octet cap on hex in the JSON, the 16 ticket and 16 staple caps of the records (no peer of the dev
set sends that many), and the 10 ms slice of the wait.
