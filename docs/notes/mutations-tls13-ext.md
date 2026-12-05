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
| the name pool ignores the name | `tls13_server::the_selector_honours_the_offered_signature_schemes`, `tls13_server::the_selector_picks_the_chain_by_server_name` and one more |
| a name nobody serves does not abort in the selector under `Abort` | `tls13_server::a_wildcard_name_serves_one_label_only`, `tls13_server::an_unrecognised_name_aborts_or_continues_without_an_acknowledgement` |
| a catch-all credential is not used for a name | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` (and the catch-all tests) |
| the catch-all credential acknowledges nothing | `tls13_server::a_credential_without_names_is_the_catch_all` |

## B6: `signature_algorithms_cert` (`src/tls13.rs`, `src/tls13_server.rs`, `src/auth.rs`)

Run with `cargo test --test tls13_server --test compliance_rfc9846 --test client_auth`.

| Mutant | Killed by |
|---|---|
| the client never sends the extension | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the client sends it even when the two lists are equal | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the client does not check its certificate list (obsolete scheme, SHA-1 order, empty) | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the server ignores the client's extension | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| `chain_fit` does not refuse a SHA-1 chain | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` (and the server case e) |
| `chain_fit` takes one accepted scheme for all (`any` for `all`) | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` (a chain of two schemes) |
| `chain_fit` treats an unstated chain as a fallback | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the server has no fallback chain | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| a malformed `signature_algorithms_cert` is tolerated by the server | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the client ignores its credentials' `chain_signature_schemes` | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the client reads a CertificateRequest's list as `signature_algorithms` | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the client has no fallback chain | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the facade does not add the `SignatureAlgorithmsCert` entry to its extension list | `tls_facade::the_facade_sends_signature_algorithms_cert_only_when_the_lists_differ` |

## B8: certificate status (`src/tls13.rs`, `src/tls13_server.rs`, `src/auth.rs`, `src/tls13_client.rs`)

Run with `cargo test --test compliance_rfc9846 --test review13 --test tls13_server`.

| Mutant | Killed by |
|---|---|
| the client's `status_request` body is wrong (one octet short) | `compliance_rfc9846::certificate_status_not_implemented` |
| the server staples to a client that did not ask | `compliance_rfc9846::certificate_status_not_implemented` |
| the server staples on the second entry instead of the first | `compliance_rfc9846::certificate_status_not_implemented` |
| the server writes the wrong status type | `compliance_rfc9846::certificate_status_not_implemented` |
| the server accepts a request with an empty ResponderID | `compliance_rfc9846::certificate_status_not_implemented` |
| the client does not call `on_certificate_status` | `compliance_rfc9846::certificate_status_not_implemented`, `review13::client_certificate_status_rules` |
| the client sends `bad_certificate` for a refusal instead of the Authenticator's alert | `compliance_rfc9846::certificate_status_not_implemented` |
| the client accepts an empty OCSPResponse | `review13::client_certificate_status_rules` |
| the client accepts a status type other than ocsp | `review13::client_certificate_status_rules` |
| the client ignores trailing octets after the response | `review13::client_certificate_status_rules` |
| the client reports the event before the Authenticator has accepted | `review13::client_certificate_status_rules` is not enough: `compliance_rfc9846::certificate_status_not_implemented` (the refusal case has no event) |
| the credential's OCSP length is not validated | `compliance_rfc9846::certificate_status_not_implemented` |
