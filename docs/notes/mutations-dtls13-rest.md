# Mutation record: DTLS 1.3 beyond the 1-RTT handshake

One mutant at a time, applied to the working tree, the named test command run (cap 120 s plus build), the file restored from a copy. "Killed"
means a test failed. Run 2026-12-06 in the worktree `dtls13rest`.

## 1. PSK, resumption and 0-RTT

| Mutant | Killed by |
|---|---|
| binder key label always `res binder` | `dtls13_rest::the_binder_and_the_early_traffic_keys_agree_with_an_independent_computation` |
| resumption PSK label `resumption` altered | `dtls13_rest::the_resumption_psk_of_a_received_ticket_agrees_with_an_independent_derivation` |
| `c e traffic` label altered | `dtls13_rest::the_binder_and_the_early_traffic_keys_agree_with_an_independent_computation` |
| no binder prefix after a HelloRetryRequest | `dtls13_rest::a_resumption_after_a_hello_retry_request_binds_the_binder_to_the_retry_transcript` (and two more) |
| replay defence ignored | `dtls13_rest::a_hello_retry_request_ends_early_data_and_a_replayed_client_hello_gets_none` |
| server does not count early data against its limit | `dtls13_rest::the_server_enforces_max_early_data_size_and_retires_epoch_1` |
| epoch 1 never retired | `dtls13_rest::the_server_enforces_max_early_data_size_and_retires_epoch_1` |
| binder not verified | `dtls13_rest::a_bad_binder_is_refused_before_any_state_when_the_cookie_exchange_is_skipped` (and one more) |
| ticket context shared with TLS | `tls13_server_resume::tests::a_dtls_ticket_is_not_a_tls_ticket_and_the_other_way_round` |
| client's `max_early_data_size` bound off by one | `dtls13_rest::the_server_enforces_max_early_data_size_and_retires_epoch_1` |
| client offers early data after a retry | `dtls13_rest::a_hello_retry_request_ends_early_data_and_a_replayed_client_hello_gets_none` |
| server accepts early data after a retry | `dtls13_psk::tests::early_data_is_accepted_only_when_every_condition_holds` |
| server accepts early data for a PSK that is not first | same |
| server ignores the ALPN protocol / the suite of the PSK | same |
| freshness window widened; ticket's size not capped by the policy | same |
| replay defence not asked last | `dtls13_psk::tests::the_replay_defence_has_the_last_word` |
| `pre_shared_key` not required to be last / no modes required | `dtls13_psk::tests::the_offer_must_end_the_extensions_and_come_with_its_modes` |
| `key_share` not required for psk_dhe_ke only | `dtls13_psk::tests::the_client_checks_the_servers_selection` |
| expired ticket still offered; hash not filtered after a retry | `dtls13_psk::tests::the_offer_is_checked_against_the_configuration` |
| ticket age not refreshed for the second ClientHello | `dtls13_rest::psk_resumption_external_psks_and_the_label_prefix` |
| ticket not spent | `dtls13_rest::single_use_tickets_defend_early_data_and_psk_ke_needs_both_sides_to_allow_it` |
| psk_ke taken instead of psk_dhe_ke / without the server's permission | `dtls13_rest::single_use_tickets_defend_early_data_and_psk_ke_needs_both_sides_to_allow_it` and the sweeps |

Survivor (documented): the client's check that `selected_identity` is 0 when the server supplies `early_data` (`psk_first`). The crate's own server
never produces the failing case and no scripted server with early data exists; the rule is unverified by test.
