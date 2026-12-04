# tlskit roadmap: the obligation matrix and the open decisions

Written 2026-12-04 (revised the same day with milestones, dependencies and the owner's decisions). `tlskit` is a Rust library crate, a sans-I/O TLS and DTLS implementation with no third-party
dependency; `PLAN.md` holds the design and the ladder. Rows are `Status | Obligation | Anchor | Test`, the grammar
`projecthub sync` reads for Rust projects, as in `rdpkit`. `tests/roadmap_rows.rs` enforces that every row names a test
that exists.

Status:

- `[ok]` the named test exists and passes.
- `[open]` not built; the named test is an `#[ignore = "not implemented: ..."]` stub under `tests/`. Fill the stub in
  when the row is built; never delete it.

## Row identity

A row's id is the first 80 normalised characters of its Obligation cell. Do not reword the start of a row that has an
issue; edit after the first 80 characters. When a row is partly built, leave the open row's start alone and put the
finished slice in a new `[ok]` row.

## Obligations

Rows are grouped by milestone; `projecthub sync` turns each row into one issue, so each row is one obligation with its
anchor (a specification section) and its test, and its dependencies are written at the end of the Obligation cell as
`Depends on:` followed by test names (a test name identifies a row). A milestone is a group of rows that can close
together; dependencies may point to an earlier milestone, never a later one.

Anchor convention: a section number is one the `primarysource` tool listed in the document's outline on 2026-12-04;
`docs/sources.md` says which sections were actually **read** (all others have an outline-confirmed number and unread
text). "Unverified" means the tool could not answer and the number is only a pointer. Nothing in the matrix is from
memory.

### M0 Spine

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `Alert` code points and `Error` type: the RFC 9846 §6 AlertDescription enumeration as a typed enum with `Unknown(u8)`, payloads that are fixed strings and never input data. Depends on: nothing. | RFC 9846 §6, §6.1, §6.2 (read); `src/error.rs`; `docs/notes/error.md` | `error::alert_code_points_match_the_rfc_9846_enumeration`; `error::every_octet_round_trips_and_unlisted_ones_are_unknown`; `error::only_close_notify_and_user_canceled_are_closure_alerts`; `error::error_text_names_the_rule_and_nothing_else` |

### M1 Primitives

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | SHA-1, one-shot and incremental, for HMAC-SHA-1 (CBC suites, only if kept, ROADMAP D2) and legacy RSA PKCS#1 v1.5 verification; never used to produce a signature. Depends on: nothing. | RFC 6234 §4, §5, §6; vectors from RFC 6234 §8.5 (test driver); FIPS 180-4 unverified | `hash::sha1_vectors` |
| [open] | SHA-224 and SHA-256, one-shot and incremental, against the published vectors. Depends on: nothing. | RFC 6234 §4.1, §5.1, §6.1, §6.2; FIPS 180-4 unverified | `hash::sha256_family_vectors` |
| [open] | SHA-384 and SHA-512, one-shot and incremental, against the published vectors. Depends on: nothing. | RFC 6234 §4.2, §5.2, §6.3, §6.4; FIPS 180-4 unverified | `hash::sha512_family_vectors` |
| [open] | Every hash gives the same digest however the input is split, including empty input and splits on and around the block boundary. Depends on: hash::sha1_vectors, hash::sha256_family_vectors, hash::sha512_family_vectors. | RFC 6234 §4 | `hash::incremental_matches_one_shot` |
| [open] | HMAC-SHA-224, -256, -384 and -512 against the RFC 4231 test cases, including keys longer than a block. Depends on: hash::sha256_family_vectors, hash::sha512_family_vectors. | RFC 4231 §4.2 to §4.8; RFC 6234 §7.1 | `hmac::hmac_sha2_rfc4231` |
| [open] | HMAC-SHA-1 against the RFC 2202 test cases. Depends on: hash::sha1_vectors. | RFC 2202 (status confirmed, section numbers not read) | `hmac::hmac_sha1_rfc2202` |
| [open] | HKDF-Extract and HKDF-Expand with SHA-256 and SHA-1 against the RFC 5869 test cases; an output longer than 255 hash lengths is refused. Depends on: hmac::hmac_sha2_rfc4231. | RFC 5869 §2.2, §2.3, Appendix A.1 to A.7 | `hkdf::hkdf_rfc5869_vectors` |
| [open] | TLS 1.3 HKDF-Expand-Label and Derive-Secret, checked against the RFC 8448 intermediate values. Depends on: hkdf::hkdf_rfc5869_vectors. | RFC 9846 §7.1; RFC 8448 §3 | `hkdf::expand_label_and_derive_secret` |
| [open] | TLS 1.2 PRF (P_hash) with SHA-256 and SHA-384, the main (master) secret, the extended main secret and the key block, the labels left as the specifications fix them. Depends on: hmac::hmac_sha2_rfc4231. | RFC 5246 §5, §6.3, §8.1; RFC 7627 §3, §4; RFC 9846 Appendix D | `prf::tls12_prf_sha256_sha384` |
| [open] | AES-128 and AES-256 block encrypt and decrypt against the FIPS 197 example vectors (AES-192 only if a suite needs it). Depends on: nothing. | FIPS 197 unverified (nist corpus did not answer) | `aes::aes_fips197_vectors` |
| [open] | AES-CBC encrypt and decrypt against the SP 800-38A vectors; built only if ROADMAP D2 keeps CBC suites. Depends on: aes::aes_fips197_vectors. | NIST SP 800-38A unverified | `aes::aes_cbc_sp800_38a` |
| [open] | AES-GCM seal and open with 96-bit nonces and 128-bit tags against the SP 800-38D vectors. Depends on: aes::aes_fips197_vectors. | NIST SP 800-38D unverified; RFC 5288 §3; RFC 5116 (status only) | `gcm::gcm_sp800_38d_vectors` |
| [open] | A flipped bit in the ciphertext, tag, nonce or additional data makes open fail and releases no plaintext. Depends on: gcm::gcm_sp800_38d_vectors, ct::ct_eq_and_select. | NIST SP 800-38D unverified; RFC 5288 §3 | `gcm::gcm_rejects_modified_input` |
| [open] | ChaCha20 quarter round, block function and stream against the RFC 8439 vectors. Depends on: nothing. | RFC 8439 §2.1.1, §2.2.1, §2.3.2, §2.4.2, Appendix A.1, A.2 | `chacha::chacha20_block_and_stream` |
| [open] | Poly1305 one-time authenticator and its key generation from the ChaCha20 block, against the RFC 8439 vectors. Depends on: chacha::chacha20_block_and_stream. | RFC 8439 §2.5.2, §2.6.2, Appendix A.3, A.4 | `chacha::poly1305_mac` |
| [open] | ChaCha20-Poly1305 AEAD seal and open against the RFC 8439 vectors, and rejection of a modified tag. Depends on: chacha::poly1305_mac, ct::ct_eq_and_select. | RFC 8439 §2.8.2, Appendix A.5; RFC 7905 §2 | `chacha::chacha20_poly1305_aead` |
| [open] | Constant-time equality over slices (unequal length is not equal) and constant-time select, used for every MAC, tag and Finished comparison. Depends on: nothing. | RFC 9846 Appendix F.4 (section number from outline; text unread); review | `ct::ct_eq_and_select` |
| [open] | Unsigned big-integer add, sub, mul, divrem, modular reduction and modular exponentiation, cross-checked by an independent in-test reference and by identities. Depends on: nothing. | review; `docs/notes/roadmap-rows.md` for the method | `bignum::arithmetic_and_modexp` |
| [open] | Bignum or field operations applied to a secret (ECDH scalar, inversion) do not branch or index on secret bits; verification-only uses on public values may be variable-time, and the limit is written in the module docs (ROADMAP D6). Depends on: bignum::arithmetic_and_modexp. | RFC 7748 §5.1; review | `bignum::secret_operations_are_constant_time` |
| [open] | RSASSA-PKCS1-v1_5 verification with SHA-256, -384 and -512 by strict re-encoding comparison (no lenient DigestInfo parse), public key given as modulus and exponent octets. Depends on: bignum::arithmetic_and_modexp, hash::sha256_family_vectors, hash::sha512_family_vectors. | RFC 8017 §5.2.2, §8.2.2, §9.2 | `rsa::pkcs1_v15_verify` |
| [open] | RSASSA-PSS verification (the TLS 1.3 rsa_pss_rsae and rsa_pss_pss schemes) with MGF1 and the salt length of the signature scheme. Depends on: bignum::arithmetic_and_modexp, hash::sha256_family_vectors, hash::sha512_family_vectors. | RFC 8017 §8.1.2, §9.1.2, Appendix B.2.1; RFC 9846 §4.3.3 | `rsa::pss_verify` |
| [open] | RSAES-PKCS1-v1_5 encryption of the 48-octet pre-master secret, compiled and reachable only through the explicit caller flag that allows RSA key exchange (decision D9); no decryption, no OAEP. Depends on: bignum::arithmetic_and_modexp. | RFC 8017 §7.2.1, §5.1.1; RFC 10015 §4, §5.4 (section numbers from outline; text unread) | `rsa::pkcs1_v15_encrypt_for_key_exchange` |
| [open] | X25519 against the RFC 7748 vectors, including the iterated vector and the Diffie-Hellman example. Depends on: bignum::secret_operations_are_constant_time. | RFC 7748 §5, §5.2, §6.1 | `x25519::rfc7748_vectors` |
| [open] | A peer value that gives an all-zero shared secret is refused, and the engine maps it to an illegal_parameter alert. Depends on: x25519::rfc7748_vectors. | RFC 7748 §6.1; RFC 9846 §7.4.2, §6 | `x25519::all_zero_shared_secret_rejected` |
| [open] | P-256 ECDH with the uncompressed-point encoding; a point off the curve, the point at infinity and a wrong-length encoding are refused. Depends on: bignum::secret_operations_are_constant_time. | RFC 9846 §7.4.2, §4.3.8; RFC 8422 §5.11 (obsolete, read through RFC 9846); FIPS 186-5 and SP 800-186 unverified | `p256::ecdh_and_point_validation` |
| [open] | P-384 ECDH with the same refusals as P-256. Depends on: bignum::secret_operations_are_constant_time. | RFC 9846 §7.4.2, §4.3.8; FIPS 186-5 and SP 800-186 unverified | `p384::ecdh_and_point_validation` |
| [open] | ECDSA verification over P-256 with SHA-256, DER and fixed-width signature forms, against published vectors; no signing. Depends on: p256::ecdh_and_point_validation, hash::sha256_family_vectors. | RFC 9846 §4.3.3; RFC 8422 §5.8 (obsolete); FIPS 186-5 unverified | `ecdsa::p256_verify` |
| [open] | ECDSA verification over P-384 with SHA-384 against published vectors. Depends on: p384::ecdh_and_point_validation, hash::sha512_family_vectors. | RFC 9846 §4.3.3; FIPS 186-5 unverified | `ecdsa::p384_verify` |
| [open] | A non-minimal DER signature, a zero or out-of-range r or s and trailing octets are refused. Depends on: ecdsa::p256_verify. | FIPS 186-5 unverified; X.690 DER (itu tool, not consulted) | `ecdsa::rejects_malleable_der` |

### M2 Record layer and Authenticator

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | TLS plaintext fragmentation to the record limit on send, TooLong on an over-limit record, and reassembly of a handshake message split across records on receive. Depends on: nothing. | RFC 9846 §5.1; RFC 5246 §6.2.1 | `record::record_limits_and_fragmentation` |
| [open] | TLS 1.2 record protection with AES-GCM and ChaCha20-Poly1305: explicit nonce, sequence number in the additional data, plaintext limit, bad_record_mac on any failure. Depends on: gcm::gcm_sp800_38d_vectors, chacha::chacha20_poly1305_aead, record::record_limits_and_fragmentation. | RFC 5246 §6.2.3; RFC 5288 §3; RFC 7905 §2 | `record::tls12_gcm_chacha_record` |
| [open] | TLS 1.2 CBC-HMAC record (MAC-then-encrypt) with a padding check that does not reveal which check failed; built only if ROADMAP D2 keeps CBC. Depends on: aes::aes_cbc_sp800_38a, hmac::hmac_sha1_rfc2202, hmac::hmac_sha2_rfc4231, record::record_limits_and_fragmentation. | RFC 5246 §6.2.3, Appendix F.4 and D.4 | `record::tls12_cbc_hmac_record` |
| [open] | TLS 1.3 record protection: inner content type, padding, per-record nonce from the sequence number, the ciphertext limit, traffic key and IV derivation, key limits. Depends on: gcm::gcm_sp800_38d_vectors, chacha::chacha20_poly1305_aead, hkdf::expand_label_and_derive_secret, record::record_limits_and_fragmentation. | RFC 9846 §5.1 to §5.5, §7.3 | `record::tls13_record_protection` |
| [open] | KeyUpdate in both directions: traffic secret ratchet, key and IV re-derivation, and the request flag. Depends on: record::tls13_record_protection. | RFC 9846 §4.7.3, §7.2 | `record::tls13_key_update` |
| [open] | DTLS 1.2 record header with epoch and 48-bit sequence number, the sequence number in the nonce and the MAC or additional-data input, epoch change at ChangeCipherSpec, and the transport mapping. Depends on: record::tls12_gcm_chacha_record. | RFC 6347 §4.1, §4.1.1, §4.1.2, §4.1.2.4, §4.3.1 | `record::dtls12_epochs_and_sequence` |
| [open] | DTLS anti-replay sliding window of at least 64 records: duplicate and too-old records dropped silently, the window advanced only after authentication, invalid records discarded without an alert. Depends on: record::dtls12_epochs_and_sequence. | RFC 6347 §3.3, §4.1.2.6, §4.1.2.7 | `record::dtls_replay_window` |
| [open] | The Authenticator trait gets the certificate chain as opaque octets, the signature scheme, the signed content and the signature, and returns accept or reject with the alert to send; the crate parses no X.509 and verifies no certificate signature. Depends on: nothing. | RFC 9846 §4.5.1, §4.5.2; RFC 5246 §7.4.2, §7.4.3 (outline) | `auth::authenticator_receives_chain_and_signed_data` |
| [open] | A rejecting Authenticator ends the handshake with the alert it names (bad_certificate, unknown_ca, certificate_expired and the rest) and no application data is accepted. Depends on: auth::authenticator_receives_chain_and_signed_data. | RFC 9846 §6.2 | `auth::rejection_aborts_with_the_right_alert` |

### M3 TLS 1.2 client

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | TLS 1.2 ClientHello encode (supported_versions, signature_algorithms, supported_groups, ec_point_formats, server_name, extended_main_secret) and ServerHello decode with the extension rules, no compression, no renegotiation. Depends on: record::record_limits_and_fragmentation. | RFC 5246 §7.4.1 and §7.4.2 (outline); RFC 8422 §5.1, §5.2; RFC 9846 §1.4, §4.2.2, §4.3.1, §4.3.3; RFC 7627 §5.1 | `tls12::client_hello_and_extensions` |
| [open] | ServerKeyExchange for ECDHE: curve and point decode, the signed-parameters content, hand-off of the signature to the Authenticator, ClientKeyExchange with an ephemeral X25519, P-256 or P-384 share. Depends on: tls12::client_hello_and_extensions, x25519::rfc7748_vectors, p256::ecdh_and_point_validation, p384::ecdh_and_point_validation, auth::authenticator_receives_chain_and_signed_data. | RFC 5246 §7.4.3, §7.4.7; RFC 8422 §5.4, §5.7, §5.10; RFC 9846 §1.4 | `tls12::server_key_exchange_ecdhe` |
| [open] | Main secret (or extended main secret), key block, ChangeCipherSpec and Finished in both directions with the verify_data comparison in constant time; transcript hash kept to the Finished. Depends on: prf::tls12_prf_sha256_sha384, record::tls12_gcm_chacha_record, tls12::server_key_exchange_ecdhe. | RFC 5246 §6.3, §7.1, §7.4.9, §8.1; RFC 7627 §3, §4; RFC 9846 Appendix D | `tls12::finished_and_key_derivation` |
| [open] | A TLS 1.2 client handshake to completion over ECDHE with AES-GCM or ChaCha20-Poly1305, ECDSA or RSA server authentication, driven by a scripted peer built from the crate's own encoders, application data both ways, close_notify. Depends on: tls12::finished_and_key_derivation, auth::rejection_aborts_with_the_right_alert. | RFC 5246 §7.3; RFC 5289 §3; RFC 7905 §2; RFC 9846 §1.4 | `tls12::client_handshake_ecdhe_gcm` |
| [open] | The extended main secret extension is offered, and a server that omits it is refused unless the caller allows it. Depends on: tls12::client_handshake_ecdhe_gcm. | RFC 7627 §5.2, §5.4 (obsoleted by RFC 9846; section numbers from outline); RFC 9846 §1.4, Appendix D | `tls12::extended_main_secret_required` |
| [open] | The TLS 1.3 downgrade sentinel in ServerRandom, the version fields and supported_versions are enforced when a 1.3-capable client is answered by a 1.2 server. Depends on: tls12::client_hello_and_extensions. | RFC 9846 §4.2.3, §1.4, Appendix E.1 | `tls12::downgrade_sentinel_and_version_checks` |
| [open] | No TLS 1.2 suite using RSA key transport or finite-field Diffie-Hellman is offered or accepted by default; RSA key transport is offered only when the caller sets an explicit flag, and DH is never (decision D9). Depends on: tls12::client_handshake_ecdhe_gcm, rsa::pkcs1_v15_encrypt_for_key_exchange. | RFC 10015 §1, §4, §5.4 (abstract read; sections from outline, text unread); RFC 5246 §7.4.7, §8.1.1 | `tls12::rsa_key_exchange_refused_unless_flag` |
| [open] | TLS 1.2 alert send and receive: warning and fatal levels, close_notify handling, every fatal alert ends the connection and forgets the keys, an unknown alert is an error. Depends on: tls12::client_handshake_ecdhe_gcm. | RFC 5246 §7.2, §7.2.1, §7.2.2; RFC 9846 §6 | `tls12::alerts_and_fatal_closure` |

### M4 TLS 1.3 client

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | TLS 1.3 ClientHello encode: legacy fields, supported_versions, signature_algorithms, supported_groups, key_share for the first group, server_name, psk_key_exchange_modes. Depends on: record::tls13_record_protection, x25519::rfc7748_vectors. | RFC 9846 §4.2.2, §4.3.1, §4.3.3, §4.3.7, §4.3.8, §4.3.9, §B.3.1 | `tls13::client_hello_encode` |
| [open] | ServerHello decode, the (EC)DHE shared secret and the full key schedule to the handshake and application traffic secrets. Depends on: tls13::client_hello_encode, hkdf::expand_label_and_derive_secret. | RFC 9846 §4.2.3, §7.1, §7.4.2 | `tls13::server_hello_and_key_schedule` |
| [open] | EncryptedExtensions, Certificate and CertificateVerify decode in order, the CertificateVerify content built from the transcript hash and handed with the signature to the Authenticator. Depends on: tls13::server_hello_and_key_schedule, auth::authenticator_receives_chain_and_signed_data. | RFC 9846 §4.4.1, §4.5, §4.5.1, §4.5.2 | `tls13::encrypted_extensions_and_certificate_flow` |
| [open] | Server Finished verification in constant time, client Finished, application traffic keys installed only afterwards, application data both ways. Depends on: tls13::encrypted_extensions_and_certificate_flow. | RFC 9846 §4.5.3, §7.1 | `tls13::finished_and_completion` |
| [open] | TLS_AES_128_GCM_SHA256 first, then TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256, groups x25519, secp256r1 and secp384r1, and the signature scheme list offered. Depends on: tls13::finished_and_completion, p256::ecdh_and_point_validation, p384::ecdh_and_point_validation, ecdsa::p256_verify, rsa::pss_verify. | RFC 9846 §9.1, §B.4, §4.3.3, §4.3.7 | `tls13::suites_and_groups` |
| [open] | HelloRetryRequest handling: transcript replacement by the message_hash, the cookie echo, selected group, one retry only and refusal of a second. Depends on: tls13::finished_and_completion. | RFC 9846 §2.1, §4.1, §4.2.4, §4.3.2; RFC 8448 §5 | `tls13::hello_retry_request` |
| [open] | close_notify, every error alert fatal, an unexpected post-handshake message refused, and a KeyUpdate request answered. Depends on: tls13::finished_and_completion, record::tls13_key_update. | RFC 9846 §6, §6.1, §6.2, §4.7.3 | `tls13::alerts_close_and_post_handshake` |
| [open] | 0-RTT is neither offered nor accepted (decision D5). Depends on: tls13::finished_and_completion. | RFC 9846 §2.3, §4.3.10, §8 | `tls13::early_data_is_not_sent` |
| [open] | A CertificateRequest is answered with an empty Certificate or a refusal according to caller policy; client authentication is not implemented in the first ladder. Depends on: tls13::finished_and_completion. | RFC 9846 §4.4.2, §4.5.1; RFC 8448 §6 | `tls13::client_certificate_unsupported` |
| [open] | Driving the TLS 1.3 client with the RFC 8448 simple 1-RTT private inputs and fixed randomness reproduces every transcript octet and every intermediate secret in the trace. Depends on: tls13::finished_and_completion, hkdf::expand_label_and_derive_secret. | RFC 8448 §2, §3 | `traces::rfc8448_simple_1rtt_byte_for_byte` |
| [open] | The RFC 8448 HelloRetryRequest trace reproduces byte for byte. Depends on: tls13::hello_retry_request, traces::rfc8448_simple_1rtt_byte_for_byte. | RFC 8448 §5 | `traces::rfc8448_hello_retry_request_byte_for_byte` |
| [open] | The RFC 8448 compatibility-mode trace (legacy session id and the middlebox ChangeCipherSpec) reproduces byte for byte. Depends on: traces::rfc8448_simple_1rtt_byte_for_byte. | RFC 8448 §7; RFC 9846 Appendix E.4 | `traces::rfc8448_compatibility_mode_byte_for_byte` |

### M5 DTLS 1.2 client

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | DTLS handshake header with message_seq, fragment offset and length; fragmentation of a message to fit the datagram and reassembly of fragments that arrive out of order or twice. Depends on: record::dtls12_epochs_and_sequence. | RFC 6347 §4.2.2, §4.2.3, §3.2.2, §3.2.3 | `dtls::handshake_message_format_and_reassembly` |
| [open] | DTLS 1.2 client handshake: ClientHello, HelloVerifyRequest and the retry with the cookie, then the TLS 1.2 flights with DTLS record framing, ChangeCipherSpec epoch change and Finished. Depends on: dtls::handshake_message_format_and_reassembly, record::dtls_replay_window. | RFC 6347 §4.2.1, §4.2.5, §4.2.6, §4.2.8; RFC 5246 §7.4 | `dtls::client_handshake_with_cookie` |
| [open] | Flight retransmission driven by a deadline the engine reports and the time the caller passes in; the engine never reads a clock, and the timer back-off is bounded. Depends on: dtls::client_handshake_with_cookie. | RFC 6347 §4.2.4, §3.2.1 | `dtls::retransmission_with_caller_clock` |
| [open] | The datagram size limit is a caller setting; handshake fragments and application records never exceed it. Depends on: dtls::handshake_message_format_and_reassembly. | RFC 6347 §4.1.1, §4.2.3 | `dtls::path_mtu_and_record_size` |
| [open] | DTLS alert handling: alerts are records of the current epoch, an invalid record is discarded, and a fatal alert ends the association. Depends on: dtls::client_handshake_with_cookie. | RFC 6347 §4.2.7, §4.1.2.7 | `dtls::alerts_over_datagrams` |
| [open] | DTLS 1.0 (RFC 4347, Historic) is not offered or accepted; it is added only if a live peer is shown to need it (decision D4). Depends on: dtls::client_handshake_with_cookie. | RFC 4347 (status read); RFC 6347 §8; RFC 10015 abstract (states the deprecation by RFC 8996) | `dtls::dtls10_is_not_offered` |
| [open] | DTLS 1.3 is not implemented in this ladder and a ClientHello never offers it. Depends on: dtls::client_handshake_with_cookie. | RFC 9147 (status read only) | `dtls::dtls13_is_a_later_decision` |

### M6 Exporter and resumption

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | The TLS 1.2 keying material exporter with and without a context value. Depends on: prf::tls12_prf_sha256_sha384, tls12::client_handshake_ecdhe_gcm. | RFC 5705 §4; RFC 9846 §7.5, Appendix D | `exporter::tls12_exporter_rfc5705` |
| [open] | The TLS 1.3 exporter from the exporter secret; an absent context and an empty context give the same value; the early exporter is not exposed. Depends on: tls13::finished_and_completion. | RFC 9846 §7.5; RFC 5705 §4 | `exporter::tls13_exporter` |
| [open] | NewSessionTicket decode and the caller-held ticket record (ticket, lifetime, age add, resumption secret, suite, server name), with a redacting Debug. Depends on: tls13::finished_and_completion. | RFC 9846 §4.7.1, §7.1 | `resume::tls13_new_session_ticket_storage` |
| [open] | TLS 1.3 PSK resumption: pre_shared_key extension with the obfuscated ticket age and the binder, the psk_dhe_ke mode, fallback to a full handshake when the server declines. Depends on: resume::tls13_new_session_ticket_storage. | RFC 9846 §2.2, §4.3.9, §4.3.11, §7.1 | `resume::tls13_psk_resumption` |
| [open] | TLS 1.2 abbreviated handshake by session id or session ticket, with the extended main secret rules. Depends on: tls12::extended_main_secret_required. | RFC 5246 §7.3; RFC 7627 §5.3; RFC 5077 (obsoleted by RFC 9846; status read) | `resume::tls12_session_resumption` |
| [open] | The RFC 8448 resumption trace reproduces byte for byte up to the early data, which this client never sends (decision D5); the trace as published includes 0-RTT, so the comparison covers the flights that do not depend on it. Depends on: resume::tls13_psk_resumption. | RFC 8448 §4 | `traces::rfc8448_resumption_byte_for_byte` |

### M7 Server roles

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | TLS 1.3 server: ClientHello decode, selection, ServerHello, the certificate flight signed through a caller-supplied signer, Finished; first as the test peer for the loopback rows, supported API only if decision D3 says so. Depends on: tls13::finished_and_completion. | RFC 9846 §4, §7.1, Appendix A.2 | `tls13::server_handshake` |
| [open] | TLS 1.2 server over ECDHE with AEAD suites, the test peer for the loopback rows. Depends on: tls12::client_handshake_ecdhe_gcm. | RFC 5246 §7.3, §7.4; RFC 8422 §5.4 | `tls12::server_handshake` |
| [open] | DTLS 1.2 server with a stateless HelloVerifyRequest cookie and the flight retransmission, the test peer for the loopback rows. Depends on: dtls::client_handshake_with_cookie. | RFC 6347 §4.2.1, §4.2.4 | `dtls::server_handshake_with_cookie` |
| [open] | The crate's own TLS 1.3 client and server complete a handshake and exchange data through in-memory queues, including HelloRetryRequest and PSK resumption. Depends on: tls13::server_handshake, resume::tls13_psk_resumption, tls13::hello_retry_request. | RFC 9846 §2, §2.1, §2.2 | `loopback::tls13_client_server_loopback` |
| [open] | The crate's own TLS 1.2 client and server complete a handshake and exchange data, with and without the extended main secret and resumption. Depends on: tls12::server_handshake, resume::tls12_session_resumption. | RFC 5246 §7.3 | `loopback::tls12_client_server_loopback` |
| [open] | The DTLS 1.2 client and server complete a handshake across a simulated channel that drops, duplicates and reorders datagrams. Depends on: dtls::server_handshake_with_cookie, dtls::retransmission_with_caller_clock. | RFC 6347 §3.2.1, §3.2.2, §4.2.4 | `loopback::dtls12_loopback_with_loss_and_reorder` |

### M8 Hardening

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Every message and record decoder, fed truncated, extended and bit-flipped transcripts, returns an Error and never panics or allocates beyond a stated bound (the mutation sweep of rdpkit's robustness suite). Depends on: tls13::finished_and_completion, tls12::client_handshake_ecdhe_gcm, dtls::client_handshake_with_cookie. | rdpkit tests/robustness.rs as the model (sibling project) | `robustness::decoders_survive_corruption` |
| [open] | The handshake engines and the record layer, driven with mutated peer flights and loopback transcripts, fail closed with an alert and leave no usable keys. Depends on: loopback::tls13_client_server_loopback, loopback::tls12_client_server_loopback, loopback::dtls12_loopback_with_loss_and_reorder. | RFC 9846 §6.2; rdpkit tests/robustness_2.rs as the model | `robustness::engines_survive_corruption` |
| [open] | No Debug output, Display text or Error payload contains a key, secret, ticket, pre-master or plaintext octet; key and secret types have redacting Debug and are zeroised on drop where Rust allows. Depends on: tls13::finished_and_completion. | RFC 9846 Appendix C.1 (section number from outline; text unread); `AGENTS.md` invariant 5 | `robustness::no_secret_in_debug_or_error` |
| [open] | A reviewed list of every place a secret value reaches a branch, an index or a comparison, kept in a note, with the primitives marked constant-time or variable-time (decision D6). Depends on: bignum::secret_operations_are_constant_time, aes::aes_fips197_vectors, gcm::gcm_rejects_modified_input. | RFC 7748 §5.1; RFC 9846 Appendix F.4; review | `robustness::secret_dependent_branches_reviewed` |
| [open] | Each derived constant table (S-box, round constants, curve parameters, SHA constants) is checked against an independent second computation, as rdpkit's second_reader suites do. Depends on: hash::sha512_family_vectors, aes::aes_fips197_vectors, p384::ecdh_and_point_validation. | rdpkit tests/second_reader.rs as the model; the specifications' own tables | `robustness::second_reader_of_derived_constants` |

## Decisions

**Decided (owner, 2026-12-04):**

- **D0, first-party code.** No third-party dependency, dev-dependencies included. Primitives are written inside `tlskit`
  unless the owner later splits them into sibling crates (then a path dependency, per `PORTFOLIO.md`).
- **D9, RSA key transport.** Refused by default. TLS 1.2 RSA key exchange is offered only behind an explicit caller
  flag; finite-field Diffie-Hellman is never offered. RFC 10015 (2026-07, status current, confirmed with `rfc_info`)
  deprecates both for (D)TLS 1.2; its abstract was read, its sections were not (see `docs/sources.md`). Rows:
  `rsa::pkcs1_v15_encrypt_for_key_exchange`, `tls12::rsa_key_exchange_refused_unless_flag`. No RSA decryption and no
  OAEP. RDP Standard Security's RSA lives in `rdpkit::security`, not here.
- **D4, DTLS.** DTLS 1.2 first. DTLS 1.0 (RFC 4347, status HISTORIC, obsolete) only if a live peer is shown to need it.
  DTLS 1.3 (RFC 9147) is a later decision.

**Default, owner may veto** (the plan works to these until told otherwise):

- **D1, the name.** `publish = false` stays until the owner decides to publish; the portfolio records the name free on
  crates.io on 2026-12-04.
- **D2, TLS 1.2 CBC-HMAC suites.** Default is AEAD only (AES-GCM, ChaCha20-Poly1305). The CBC rows
  (`aes::aes_cbc_sp800_38a`, `record::tls12_cbc_hmac_record`) are built only if a peer that must be reachable offers
  nothing else. Which peers `rdpkit` must reach is the owner's knowledge; no Windows version was looked up for this plan.
- **D3, server roles.** Built after the clients (M7) as the test peer for the loopback rows. Whether they become a
  supported API or stay test support is open.
- **D5, 0-RTT.** Never offered or accepted.
- **D6, side channels.** Secret-scalar and secret-key operations (X25519, ECDH, AES, GCM, ChaCha20) are constant-time in
  this crate's own code; public-value operations (verification, bignum on public data) may be variable-time. Rust does
  not guarantee the compiler keeps constant time; how much assurance beyond review and tests is wanted is the owner's.
- **D7, EdDSA.** Ed25519 (RFC 8032) left out of the first ladder; adding it needs Edwards-curve arithmetic.
- **D8, where X.509 lives.** The crate parses no certificate. The `Authenticator` receives the chain, the signed data
  and the signature and checks them itself; the crate exports verify primitives (`rsa`, `ecdsa`) for it. Whether a
  shared X.509 sibling should exist or `rdpkit`'s `x509` module serves is open.

## Follow-ups

- Read the text of each anchor section through `primarysource` when its row starts, and move it from outline-confirmed
  to read in `docs/sources.md`.
- The `nist_*` corpus did not answer on 2026-12-04 (see `docs/sources.md`); FIPS 180-4, 197, 186-5 and SP 800-38A and D
  are read from the pinned PDFs under `D:
eference` when a row needs them, and the note says so.
- `projecthub sync` is not run: the repository has no remote and no issues yet.
