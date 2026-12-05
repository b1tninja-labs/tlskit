//! The ignored stubs of the DTLS 1.3 (RFC 9147) build plan: one per `ROADMAP.md` row of the M-DTLS section, each the first
//! test of its row and each named by the open rows of `docs/compliance/rfc9147.tsv`. DTLS 1.3 is not implemented (D4);
//! the stubs hold the place of the tests the implementation will bring. Fill a stub in when its row starts; never delete it.
//! Sources: `docs/compliance/README.md`.

#[test]
#[ignore = "not implemented: DTLS 1.3 handshake message framing (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn handshake_header_fragmentation_and_the_transcript_without_dtls_fields() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 record codecs (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn unified_header_and_plaintext_record_codec() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 demultiplexing by the first octet (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn datagram_demultiplexing_by_first_octet() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 epochs and record numbers (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn epoch_counter_and_record_number_reconstruction() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 record number encryption (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn record_number_encryption_with_aes_and_chacha20() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 ciphertext protection (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn ciphertext_protection_with_the_header_as_additional_data() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 anti-replay and invalid records (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn per_epoch_replay_windows_and_invalid_record_handling() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 AEAD usage limits (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn aead_usage_limits_and_forgery_counters() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 flights, ACK and retransmission (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn ack_message_flights_and_the_retransmission_state_machine() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 ClientHello fields and the cookie exchange through HelloRetryRequest (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn cookie_exchange_through_hello_retry_request_and_the_client_hello_fields() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 client and server handshake engines over datagrams (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn client_and_server_handshake_engines_over_datagrams() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 KeyUpdate with acknowledgement (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn key_update_with_acknowledgement_and_epoch_switch() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 post-handshake messages (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn post_handshake_messages_and_their_per_category_state_machines() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 alerts, closure and new associations (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn alerts_closure_and_new_associations() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 path MTU and record size (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn path_mtu_record_size_and_the_retransmission_back_off() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 Connection IDs (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn connection_ids_negotiation_new_connection_id_and_request_connection_id() {}

#[test]
#[ignore = "not implemented: RFC 9853 return routability check for DTLS 1.2 and 1.3 (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn return_routability_check_of_rfc_9853() {}
