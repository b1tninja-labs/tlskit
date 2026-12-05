# TLS 1.3 extensions of M12: server names and credentials, `signature_algorithms_cert`, certificate status, raw public keys, the combined server

Branch `tls13ext` (2026-12-05). Modules `src/tls13_server.rs`, `src/tls13.rs`, `src/tls13_client.rs`, `src/tls13_msg.rs`, `src/auth.rs`
and `src/tls.rs`. Tests: `tests/tls13_server.rs`, `tests/compliance_rfc9846.rs` and the files named in the ROADMAP rows. Mutation record:
`docs/notes/mutations-tls13-ext.md`. No third-party code, no `unsafe`. RFC 9846 is the current TLS 1.3 (`rfc_info`); every claim below was read
through `rfc_read` with the line ranges of `docs/sources.md`.

## B10: required `server_name`, `unrecognized_name`, and the credential selector

Read: RFC 9846 9.2 paragraphs 7 and 8 (a server MAY require `server_name` and SHOULD answer its absence with `missing_extension`; this already
existed as `ServerConfig::require_server_name`, whose ROADMAP row had been left open without a test, and is now covered at the record level);
RFC 9846 4.5.1.2 paragraphs 6, 7, 8 and 11 (`server_name` guides certificate selection; chains are signed with algorithms the peer advertised when
possible; a fallback chain otherwise; a sender with several certificates chooses by those criteria); RFC 6066 3 paragraphs 7, 13 and 14 (an
unrecognised name: a fatal `unrecognized_name` or continue, a warning-level alert is NOT RECOMMENDED; the server that uses the name SHALL acknowledge
it with an empty `server_name`).

Decisions:

* The engine had one chain in `ServerConfig::certificate_chain` and one `Signer`. It now holds `Vec<ServerCredential<S>>`; `new`/`new_with_groups`
  build a one-element list (the chain is moved out of the config, the config's `server_names` become that credential's names), so every earlier
  caller sees the old behaviour. `new_with_credentials` takes the list and installs `NameSelector`; `with_credential_selector` replaces it.
* `CredentialSelector::select(&CredentialRequest, &[CredentialInfo]) -> Result<CredentialChoice, Alert>` is the SNI-callback hook: the request
  carries the name and the client's `signature_algorithms` (and later the other extensions the choice may depend on), the candidates their names and
  signer schemes. It is not generic over the signer, so it is a plain `Box<dyn ... + Send>`.
* One call per connection: the choice is made at the first ClientHello that needs a certificate (not for a PSK-only hello) and kept across a
  HelloRetryRequest, because the second ClientHello must repeat every extension but the key share, cookie, `early_data`, padding and PSK (4.2.2).
* `NameSelector`: the credentials whose names serve the client's name (exact, case-insensitive, or `*.` for exactly one label); else the catch-all
  credentials (no names: they serve any name, as the earlier empty `server_names` did); if every credential is named and none matches, the policy
  decides (`Abort`: fatal `unrecognized_name`; `Continue`: all the credentials, nothing acknowledged); then the first of those whose scheme the
  client lists, else `handshake_failure` (a name that matches only a chain the client cannot verify is not served another chain silently). The empty `server_name` acknowledgement is sent only when the name was used (`CredentialChoice::name_used`).
* A fatal alert only: this server never sends a warning-level `unrecognized_name`.
* The allow-list `ServerConfig::server_names` keeps its meaning without a selector and now follows `unrecognized_name` too.

Not done: SNI from a resumption ticket is the existing session logic (unchanged); IDNA comparison of names is not done (names are compared as ASCII,
RFC 6066 3 paragraph 10 asks for the RFC 5890 comparison and the engine accepts only ASCII names, `parse_server_name`).

## B6: `signature_algorithms_cert`

Read: RFC 9846 4.3.3 (L1799-1967: paragraph 1, the extension applies to signatures in certificates and `signature_algorithms` also applies to them when
it is absent; paragraph 2, TLS 1.2 implementations SHOULD process it and an implementation with one policy MAY omit it; paragraphs 7 and 8, the legacy
SHA-1 values go last and a server MUST NOT offer a SHA-1 signed certificate unless no valid chain exists without one), 4.5.1.2 paragraphs 7 to 11, 9.2
(mandatory to implement), 4.3 table 1 (CH and CR only; a server sends it only in a CertificateRequest, `ext::IN_CERTIFICATE_REQUEST`).

Decisions:

* The crate parses no certificate, so the signature algorithms of a chain are *declared* by the caller
  (`ServerCredential::chain_signature_schemes`, `ClientCredential::chain_signature_schemes`; a trust anchor or self-signed certificate at the end is
  not listed, 4.3.3 paragraph 8). Empty means not stated and the chain always fits. This is the one honest way to implement 4.5.1.2 paragraph 7 here.
* `auth::chain_fit` has three answers: `Fits` (every declared scheme accepted), `Fallback` (not every one, no SHA-1 involved or SHA-1 advertised) and
  `Refused` (SHA-1 in the chain and neither SHA-1 scheme advertised: 4.5.1.2 paragraph 8 MUST NOT). A selector takes the first `Fits`, else the first
  `Fallback`; the server answers `unsupported_certificate` (the default certificate alert of 4.5.1.2 paragraph 10) when only refused chains can sign,
  and `handshake_failure` when no credential's scheme is offered.
* The client sends the extension only when `Config::signature_algorithms_cert` is set and differs from `signature_algorithms`; the entry
  `ClientExtension::SignatureAlgorithmsCert` is not in the default list, so no existing ClientHello changes by a byte; `Config::with_signature_algorithms_cert`
  adds it. The facade has `ConfigBuilder::certificate_signature_schemes`.
* The server's CertificateRequest already carried the extension when its list holds a scheme a CertificateVerify may not use (B1); a client now reads
  it (an odd length or an empty list is `decode_error`) and ranks its credentials by it.
* TLS 1.2: the combined client's ClientHello carries the extension (a server may ignore it, the TLS 1.2 rows are RFC 5246 text); the TLS 1.2 engines do
  not read it, row 4.3.3-p2-s1 stays `partial`.
