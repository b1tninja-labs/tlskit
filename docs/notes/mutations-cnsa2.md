# Mutation record: ML-DSA in the handshake and the CNSA 2.0 presets (2026-12-06)

One mutant at a time against committed code, the named test run with a 120 s cap, the file restored from git. All 57 were killed; none timed out. Tests are in `tests/tls13_mldsa.rs` and `tests/cnsa2.rs` unless named otherwise.

| # | Mutant | Killed by |
|---|---|---|
| 01 | TLS 1.3 client drops the ML-DSA code points from the CertificateVerify set | `every_parameter_set_signs_both_certificate_verifies` |
| 02 | the same in the TLS 1.3 server | `every_parameter_set_signs_both_certificate_verifies` |
| 03 | the same in DTLS 1.3 | `dtls13_fragments_ml_dsa_87_certificates_and_signatures` |
| 04 | the signer uses a non-empty FIPS 204 context | `every_parameter_set_signs_both_certificate_verifies` |
| 05 | the signer signs for any scheme | `the_signer_signs_for_its_own_scheme_only` |
| 06 | the hedged signer signs deterministically | `the_signer_signs_for_its_own_scheme_only` |
| 07 | ML-DSA-87 is given the code point of ML-DSA-65 | `every_parameter_set_signs_both_certificate_verifies` |
| 08 | the facade's TLS 1.2 list keeps ML-DSA | `tls12_never_negotiates_ml_dsa` |
| 09 | a TLS 1.2 ceiling with only ML-DSA builds | `tls12_never_negotiates_ml_dsa` |
| 10 | the TLS 1.2 server may select ML-DSA | `tls12_never_negotiates_ml_dsa` |
| 11 | the TLS 1.2 CertificateRequest lists ML-DSA | `tls12_never_negotiates_ml_dsa` |
| 12 | the TLS 1.2 server accepts an ML-DSA CertificateVerify | `a_tls12_server_refuses_an_ml_dsa_certificate_verify` |
| 13 | a TLS 1.2 request with only ML-DSA is accepted | `tls12_never_negotiates_ml_dsa` |
| 14 | a default list gains mldsa87 | `ml_dsa_is_in_no_default_list` |
| 15 | the client retires epoch 2 with its final flight outstanding (the old code) | `dtls13_fragments_ml_dsa_87_certificates_and_signatures` |
| 16 | the timer retransmission restarts at the first gap | `a_flight_longer_than_one_transmission_arrives_without_any_ack` |
| 17 | the client does not repeat its ACK | `dtls13_fragments_ml_dsa_87_certificates_and_signatures` |
| 18 | the DTLS 1.3 client accepts any listed CertificateVerify scheme (the old code) | `a_dtls13_client_refuses_a_certificate_only_scheme_in_certificate_verify` |
| 19 | DTLS 1.3 does not know the ML-KEM groups | `the_dtls13_presets_interoperate_and_offer_only_the_profile` |
| 20 | the DTLS 1.3 server uses the client half of the KEM | `the_dtls13_presets_interoperate_and_offer_only_the_profile` |
| 21 | the preset client also lists x25519 | `the_preset_client_hello_offers_the_profile_and_nothing_else` |
| 22 | the preset client answers a request with an empty Certificate | `the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all` |
| 23 | the preset client signs with any credential | `the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all` |
| 24 | the facade does not tell the engine it is a preset | `the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all` |
| 25 | a ticket with early_data is accepted | `the_preset_client_aborts_a_ticket_that_offers_early_data` |
| 26 | received tickets are not marked | `a_preset_session_resumes_with_ml_kem_1024` |
| 27 | unmarked tickets are offered | `the_preset_client_offers_only_tickets_a_preset_connection_received` |
| 28 | the preset client also lists AES-128 | `the_preset_client_fails_against_any_weaker_server` |
| 29 | the preset client also lists mldsa65 | `the_preset_client_fails_against_any_weaker_server` |
| 30 | the preset server ignores early_data | `the_preset_server_aborts_a_client_hello_with_early_data` |
| 31 | with_early_data is accepted | `a_later_call_cannot_weaken_the_preset_server` |
| 32 | psk_ke resumption is accepted | `a_later_call_cannot_weaken_the_preset_server` |
| 33 | external PSKs are accepted | `a_later_call_cannot_weaken_the_preset_server` |
| 34 | tickets are not sealed under the preset's context | `the_preset_server_opens_only_its_own_tickets` |
| 35 | one context with and without client certificates | `the_preset_server_opens_only_its_own_tickets` |
| 36 | TLS 1.2 is allowed beside the preset | `a_later_call_cannot_weaken_the_preset_server` |
| 37 | the constructor accepts any signer | `a_later_call_cannot_weaken_the_preset_server` |
| 38 | the engine is not told it is a preset server | `a_later_call_cannot_weaken_the_preset_server` |
| 39 | optional client authentication is accepted | `the_dtls13_presets_fail_closed` |
| 40 | another scheme in the certificate request is accepted | `the_dtls13_presets_fail_closed` |
| 41 | the preset's request is the default one | `the_presets_interoperate_with_mutual_authentication` |
| 42 | the preset server also lists x25519 | `the_preset_server_accepts_only_the_profile` |
| 43 | the DTLS preset client answers with an empty Certificate | `the_dtls13_presets_fail_closed` |
| 44 | the DTLS preset client signs with any credential | `the_dtls13_presets_fail_closed` |
| 45 | set_certificate_request_policy takes effect | `the_dtls13_presets_fail_closed` |
| 46 | with_psks takes effect | `the_dtls13_presets_fail_closed` |
| 47 | the DTLS preset server ignores early_data | `the_dtls13_preset_server_aborts_a_client_hello_with_early_data` |
| 48 | the DTLS preset server takes any signer | `the_dtls13_presets_fail_closed` |
| 49 | the DTLS preset client keeps a ticket with early_data | `dtls13_handshake::tests::a_cnsa2_client_aborts_a_ticket_that_offers_early_data (unit test)` |
| 50 | no seed consistency check | `tlskit-pki: inconsistent_keys_are_refused` |
| 51 | no publicKey check | `tlskit-pki: inconsistent_keys_are_refused` |
| 52 | a certificate key admits another set's scheme | `tlskit-pki: the_other_parameter_sets_and_the_scheme_each_certificate_key_admits` |
| 53 | --insecure is allowed with --cnsa2 | `tlskit-cli: flags_that_would_change_the_preset_are_usage_errors` |
| 54 | connect takes a non-ML-DSA-87 key | `tlskit-cli: the_preset_needs_ml_dsa_87_keys` |
| 55 | listen ignores --cnsa2 when building the server | `tlskit-cli: connect_and_listen_run_the_preset_with_and_without_a_client_certificate` |
| 56 | connect ignores --cnsa2 when building the offer | `tlskit-cli: connect_and_listen_run_the_preset_with_and_without_a_client_certificate` |
| 57 | an ML-DSA listener does not request ML-DSA client certificates | `tlskit-cli: ml_dsa_keys_serve_and_authenticate_without_the_preset` |

## Not mutated

The `Debug` redaction of the new types (checked by `tests/noleak.rs`), the names in `probe` and `inspect`, the help texts.

## API changes against the published 0.1.0

* `tlskit`: additions only in this change (`cnsa2`, `tls::Cnsa2Builder`, `Config::cnsa2` and `is_cnsa2`, three methods and two constructors of `tls::ServerTls13`, `signer::MlDsaSigner`, the DTLS `Cnsa2Config` types and constructors). `main` already carries an incompatible one from the ML-DSA primitive (`PublicKeyMaterial::MlDsa`). Behaviour is stricter in two places: the DTLS 1.3 client refuses certificate-only schemes in a `CertificateVerify`, and a TLS 1.2 server refuses a client certificate request that only ML-DSA could answer.
* `tlskit-pki`: **incompatible**, new variants `key::PrivateKey::MlDsa` and `spki::PublicKey::MlDsa` of exhaustive enums.
* `tlskit-cli` (library): **incompatible**, new public field `common::ClientSettings::cnsa2`.
