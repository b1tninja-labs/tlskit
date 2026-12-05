# Conformance matrices

One tab-separated file per RFC: `id`, `level`, `role`, `statement` (a short paraphrase, never the RFC's words),
`status`, `tests`. `tests/compliance_sync.rs` reads every `*.tsv` here and fails when a row and the test suite disagree;
`ROADMAP.md` stays the plan (the `M-DTLS` table holds the open work and its ignored stubs).

| Status | Meaning | What the check requires |
|---|---|---|
| `ok` | A named test exists and would fail if the behaviour regressed | every named test exists, has `#[test]`, is not ignored |
| `partial` | Part is built and tested; the rest is a backlog row | the named tests are live |
| `open` | Not built | the first named test is an `#[ignore = "not implemented ..."]` stub |
| `na: reason` | Not this crate's job, or about a feature that is out of scope | no test |
| `deviation: Dn reason` | The crate does something else, on purpose, with a recorded decision | tests optional |

`id` is the section and paragraph of the RFC as `rfc_read` numbers them (`4.1-11a`: section 4.1, paragraph 11,
statement a). Umbrella paragraphs that only point at the rows below them (6347 4.1.1.1 paragraphs 5, 12 and 15) are not
rows. Test names are `module::name` for `tests/module.rs`, the form `ROADMAP.md` uses. Rows beginning `U` come from the
documents that update the main one (`U9146-3-4`: RFC 9146 section 3 paragraph 4).

## The documents (confirmed with `rfc_info`, 2026-12-05)

* **RFC 6347, DTLS 1.2** (2012-01): PROPOSED STANDARD, state OBSOLETE, obsoleted by RFC 9147. RFC 9147 specifies DTLS 1.3
  only, so **the DTLS 1.2 text still exists only in RFC 6347 and the documents that update it**. Updated by RFC 7507
  (fallback SCSV; itself OBSOLETE, obsoleted by RFC 8996), RFC 7905 (ChaCha20-Poly1305 in DTLS 1.2), RFC 8996 (BCP 195:
  no DTLS 1.0), RFC 9146 (Connection ID for DTLS 1.2) and RFC 10015 (no RSA or finite-field DH key exchange in
  (D)TLS 1.2). The list is from RFC 6347's own record; RFC 9146, 7507 and 8996 were also checked from their side
  (RFC 9146 `updates: RFC6347`, RFC 7507 `updates ... RFC6347`, RFC 8996 `updates ... RFC6347`); RFC 7905 and RFC 10015
  were not opened by `rfc_info`.
* **RFC 9147, DTLS 1.3** (2022-04): PROPOSED STANDARD, current. Updated by **RFC 9853** (2026-03, return routability
  check for DTLS 1.2 and 1.3, which also updates RFC 9146). One verified erratum (8100, editorial: the `ack` code point is
  now allocated, no behaviour) and eight reported ones (8047 KeyUpdate acknowledgement, 8048 `message_seq` wrap, 8050
  epoch limit, 8051, 8066 and 8067 legacy session id, 8107 ACK epoch, 8108 ACK of a higher epoch, 8141), all read; the
  rows say where an erratum changes the text.
* RFC 6347 has nine reported errata and none verified (read, `docs/notes/review-dtls.md`).

## Counts

| File | Rows | ok | partial | open | na | deviation |
|---|---|---|---|---|---|---|
| `rfc6347.tsv` (with the updates 7507, 7905, 8996, 9146, 10015) | 97 | 68 | 2 | 6 | 16 | 5 |
| `rfc9147.tsv` (with RFC 9853) | 171 | 0 | 12 | 146 | 13 | 0 |

## What the RFC 6347 pass found

No defect in the DTLS 1.2 engines. Every MUST of the document is `ok`, `na` with a reason or `deviation` with D4a; the
gaps are SHOULDs and caller-side duties. Three tests were missing and are added: the 48-bit sequence number is used up
and never wrapped (`compliance_dtls12::sequence_number_is_used_up_and_not_wrapped`, the old test lived in `src` where
no row can name it), an unproven epoch-0 `ClientHello` does not destroy an established association (section 4.2.8, MUST
NOT; `compliance_dtls12::an_unproven_client_hello_does_not_destroy_an_established_association`), and application data of
the new epoch that overtakes the client's Finished never reaches the server's caller (section 4.2.4 paragraph 28;
`dtls_server::epoch_one_application_data_before_the_finished_is_not_delivered`). One observation, no change: inside the
two-MSL hold a stray epoch-0 `ClientHello` is taken for a repeat of the client's last flight and makes the server resend
its own last flight to the sender, about 100 octets in answer to 200 or more, so it is no amplifier.

## Backlog (effort guesses, one person; every row is in `ROADMAP.md` with an ignored stub)

DTLS 1.2 (RFC 6347 and its updates):

| Order | Work | Effort | Row |
|---|---|---|---|
| 1 | server back-off to smaller records on unanswered retransmissions (4.1.1.1-17b) | S, half a day | `compliance_dtls12::server_backs_off_to_smaller_records_when_retransmissions_go_unanswered` |
| 2 | `set_pmtu` on a running engine for a caller who learns the PMTU later (4.1.1.1-7) | S, half a day | `compliance_dtls12::the_caller_can_lower_the_path_mtu_of_a_running_engine` |
| 3 | a caller-side association table for section 4.2.8 | M, 2 days | `compliance_dtls12::a_listener_swaps_an_association_only_after_the_newcomer_proves_reachability` |
| 4 | Connection ID for DTLS 1.2, RFC 9146 | M, 3 days | `compliance_dtls12::connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records` |

DTLS 1.3 (RFC 9147, owner goal 2026-12-05, D4b). The order is dependency first, then risk: the pieces that need no
handshake (framing, record layer) come first because they are testable alone and reuse the DTLS 1.2 parts (`dtls_frag`,
`ReplayWindow`, `dtls_cookie`, `dtls_timer`) and the TLS 1.3 key schedule (`hkdf` already holds the `dtls13` prefix).

| Order | Stage | Work | Effort | Stub (`tests/dtls13.rs`) |
|---|---|---|---|---|
| 1 | P1 | handshake framing and the transcript without DTLS fields (5.2, 5.5) | S, 1 day | `handshake_header_fragmentation_and_the_transcript_without_dtls_fields` |
| 2 | P1 | unified header and plaintext codecs (4, 4.3) | M, 2 days | `unified_header_and_plaintext_record_codec` |
| 3 | P1 | demultiplexing by the first octet (4.1) | S, half a day | `datagram_demultiplexing_by_first_octet` |
| 4 | P1 | epochs and record number reconstruction (4.2, 6.1) | M, 2 days | `epoch_counter_and_record_number_reconstruction` |
| 5 | P1 | record number encryption (4.2.3) | S, 1 day | `record_number_encryption_with_aes_and_chacha20` |
| 6 | P1 | ciphertext protection, header as additional data (4) | M, 2 days | `ciphertext_protection_with_the_header_as_additional_data` |
| 7 | P1 | replay windows and invalid records (4.5.1, 4.5.2) | S, 1 day | `per_epoch_replay_windows_and_invalid_record_handling` |
| 8 | P1 | AEAD usage and forgery limits (4.5.3) | S, 1 day | `aead_usage_limits_and_forgery_counters` |
| 9 | P2 | ACK, flights, retransmission state machine (5.8, 7) | L, 5 days | `ack_message_flights_and_the_retransmission_state_machine` |
| 10 | P2 | ClientHello fields, HelloRetryRequest cookie (5.1, 5.3) | M, 3 days | `cookie_exchange_through_hello_retry_request_and_the_client_hello_fields` |
| 11 | P2 | client and server handshake engines (5) | L, 8 days | `client_and_server_handshake_engines_over_datagrams` |
| 12 | P2 | KeyUpdate with acknowledgement (8) | M, 2 days | `key_update_with_acknowledgement_and_epoch_switch` |
| 13 | P2 | post-handshake messages (5.8.4) | M, 2 days | `post_handshake_messages_and_their_per_category_state_machines` |
| 14 | P2 | alerts, closure, new associations (5.10, 5.11) | S, 1 day | `alerts_closure_and_new_associations` |
| 15 | P2 | PMTU and record size back-off (4.4) | S, 1 day | `path_mtu_record_size_and_the_retransmission_back_off` |
| 16 | P3 | Connection IDs, RFC 9146 and section 9 | L, 5 days | `connection_ids_negotiation_new_connection_id_and_request_connection_id` |
| 17 | P3 | return routability check, RFC 9853 | M, 3 days | `return_routability_check_of_rfc_9853` |

About 40 days for DTLS 1.3 with the interop and mutation work each row carries, less if the TLS 1.3 handshake can be
shared behind a trait instead of copied (the largest unknown, row 11). The estimates are guesses, not measurements.

## Not read, not done

* RFC 9147 sections without a normative keyword (the figures of the handshake flights, section 6 examples, appendix A
  structures, appendix C pitfalls) were read only where a row needed them (sections 4 and 4.2.3 in full). The rows list
  every MUST, SHOULD and MAY paragraph that `rfc_read view=normative` returned; a statement phrased without a keyword is
  not a row.
* RFC 9853 beyond its normative paragraphs, RFC 7905 beyond section 2 (read earlier, `docs/notes/review-dtls.md`),
  RFC 7507 and RFC 10015 beyond their normative paragraphs.
* No third-party DTLS peer is in the dev set (`AGENTS.md` invariant 10): the evidence for every `ok` row is the crate's
  own client and server, the independent second reader of `tests/review_dtls.rs` and vectors. Interoperability with
  other stacks is in `docs/notes/interop.md`, not here.
