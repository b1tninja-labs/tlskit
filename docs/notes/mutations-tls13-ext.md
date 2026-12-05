# Mutation record: the TLS 1.3 extensions of M12

One mutant at a time, each applied to the source file named, the named test binaries run with a 120 s cap, the file restored (`git diff` read).
A row says what was broken and which test killed it. Run with `cargo test --test tls13_server --test compliance_rfc9846`.

## B10: required server name, `unrecognized_name`, credential selection (`src/tls13_server.rs`)

| Mutant | Killed by |
|---|---|
| `require_server_name` ignored | `compliance_rfc9846::server_cannot_require_server_name` |
| `UnrecognizedNamePolicy::Continue` behaves as `Abort` | `compliance_rfc9846::server_cannot_require_server_name` |
| the name is acknowledged although the selector said it was not used | `tls13_server::an_unrecognised_name_aborts_or_continues_without_an_acknowledgement`, `tls13_server::a_caller_hook_chooses_the_credential_and_its_failures_are_fatal` |
| `NameSelector` ignores the schemes the client offered | `tls13_server::the_selector_honours_the_offered_signature_schemes` |
| the `*.` wildcard matches an empty label | `tls13_server::a_wildcard_name_serves_one_label_only` |
| the selector is asked at every ClientHello | `tls13_server::the_selector_is_asked_once_across_a_hello_retry_request`, `tls13_server::a_caller_hook_chooses_the_credential_and_its_failures_are_fatal` |
| the index the selector returns is not range-checked | `tls13_server::a_caller_hook_chooses_the_credential_and_its_failures_are_fatal` |
| the Certificate message always sends credential 0 | `tls13_server::the_selector_picks_the_chain_by_server_name` and two more |
| the name pool ignores the name | `tls13_server::the_selector_picks_the_chain_by_server_name` and two more |
| an unrecognised name is served by the default credential under `Abort` | `tls13_server::a_wildcard_name_serves_one_label_only`, `tls13_server::an_unrecognised_name_aborts_or_continues_without_an_acknowledgement` |
