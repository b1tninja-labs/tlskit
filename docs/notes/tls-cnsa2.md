# CNSA 2.0 in the TLS 1.3 and DTLS 1.3 handshake (2026-12-06)

Fourth step of the plan of `docs/notes/cnsa2.md`: ML-DSA as a handshake signature, the CNSA 2.0 presets, and the command line over them. The key exchange (`MLKEM1024`) is `docs/notes/tls-mlkem.md`, the primitive `docs/notes/mldsa.md`.

## What was read

| Source | Status | Facts used |
|---|---|---|
| `draft-becker-cnsa2-tls-profile-07` (A. Becker, M. Jenkins, 2026-12-06, expires 2027-06-09; Independent Submission, intended Informational, RFC Editor "blocked: Stream Hold"), read in the browser pane at `https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/`; `rfc_search` does not know it | **Internet-Draft, work in progress**, no IETF consensus; read in full | sections 4 to 13: `TLS_AES_256_GCM_SHA384`, `MLKEM1024` (0x0202), `mldsa87` (0x0906), SHA-384, empty ML-DSA context, no HashML-DSA; section 5 a session MUST fail when interoperation with non-compliant peers is not intended; 6 TLS 1.3 only; 7 the suite and group first, only they accepted by a server, the key share first; 8 X.509 only, a requested client certificate is answered or the server aborts; 9 external PSKs only with `tls_cert_with_extern_psk` (RFC 9973), never `psk_ke`, at least 256 bits; 10 resumption with `psk_dhe_ke` and the same groups; 11 certificate status by CRL distribution points or OCSP; 12 no `early_data`; 13 DTLS 1.3 the same |
| `draft-ietf-tls-mldsa-06` (2026-09-11; RFC Editor queue, "blocked: Stream Hold"), read again in the browser pane, same revision as in `docs/notes/mldsa.md` | **Internet-Draft, work in progress**; read in full | section 3: the code points and AlgorithmIdentifiers; 3.2: `CertificateVerify` by FIPS 204 Algorithm 2 with the empty context, the end-entity certificate's key MUST have the matching identifier. Defined for TLS 1.3; it says nothing that would allow TLS 1.2 |
| RFC 9881 (PROPOSED STANDARD, current) `rfc_read` sections 5, 6, 8.2 | read | the three private key forms (`seed`, `expandedKey`, `both`), the seed consistency check and the MUST reject of a mismatch; key usage bits (not checked by this crate) |
| RFC 9147 (current) `rfc_read` sections 5.1, 7.1 | read for the DTLS findings below | the three-times limit (SHOULD) and the cookie default; when to send an ACK; the client's final flight is the one that must be acknowledged |
| RFC 9973 (PROPOSED STANDARD, 2026-07, current) | **outline only** (`rfc_read RFC9973`); not implemented | the extension the draft requires for an external PSK |

Not read: `draft-jenkins-cnsa2-pkix-profile` again (read for `cnsa2.md` at -08), the CNSA 2.0 FAQ, NIST SP 800-90C.

**Difference from `docs/notes/cnsa2.md`**, which records revision -06 of the TLS profile: the current revision is -07. The rules that note lists still hold. What -07 states that the note does not: external PSKs cite RFC 9973 (the note says "8773bis"), and PSK-only authentication is not compliant except for resumption; a server selects only the profile's suite, group and scheme from a client that offers more; a requested client certificate may not be answered with an empty Certificate; the FIPS 203 checks abort with `illegal_parameter`, other decapsulation failures with `internal_error` (which `tls13_kem` already does). I did not compare -06 and -07 text against text.

## ML-DSA as a handshake signature

* `valid_in_certificate_verify` of the TLS 1.3 client and server and of DTLS 1.3 admits 0x0904 to 0x0906; `signer::MlDsaSigner` (hedged by default, deterministic on request) is the server's and the client's signer. Verification was already in `sigverify`.
* **Listed only.** No default list of any engine has the schemes.
* **Never below TLS 1.3.** The TLS 1.2 client engine already refuses a configuration that lists them; the facade removes them from every TLS 1.2 list (and a TLS 1.2 ceiling with nothing else is `NoSignatureScheme`); the TLS 1.2 and DTLS 1.2 server never selects one even when its signer claims it, leaves them out of its `CertificateRequest` and refuses a `CertificateVerify` that names one. The combined TLS 1.3 and 1.2 `ClientHello` still lists them, as it lists the TLS 1.3 groups.
* **Sizes.** An ML-DSA-87 certificate is about 7.5 KB and its signature 4627 octets. TLS needed no change: handshake messages are bounded at 256 KiB and split into records. DTLS 1.3 reassembles messages of up to 128 KiB (`Limits`), but a handshake with large flights **did not complete**; three defects, found by the tests of this change and present before it:
  1. `dtls13_client` retired the epoch 2 receive keys as soon as it sent its final flight, because the "main flight done" flag was already set by the implicit acknowledgement of the ClientHello. It could then not read the server's ACKs, and a client flight longer than ten records never completed (any large client chain, RSA too).
  2. `dtls13_flight` restarted a partly sent message at the same offset on every timer expiry, so without ACKs a message longer than ten records never got through, against its own documentation.
  3. With the cookie exchange off (not the default), one lost datagram of a server flight larger than three times the ClientHello deadlocked: the server may not send, and the client, its ClientHello acknowledged, had no reason to. The client now repeats its ACK, backing off, at most `max_retransmits` times while the server's flight is incomplete. RFC 9147 permits ACKs; it does not prescribe this repetition.
* **DTLS 1.3 now also does ML-KEM** (all six groups): the profile needs `MLKEM1024` and the engines knew only the classical groups. A ClientHello with a 1568-octet share is two fragments at 1200.
* **A fourth defect, found while reading:** the DTLS 1.3 client accepted a `CertificateVerify` with any listed scheme, including the PKCS #1 v1.5 ones that RFC 9846 section 4.3.3 forbids there. Fixed.

## The presets

`tlskit::cnsa2` documents what they enforce and what they cannot. Decisions:

* **No setter instead of a checked setter.** The preset types (`tls::Cnsa2Builder`, `dtls13_client::Cnsa2Config`, `dtls13_server::Cnsa2Config`, the private fields of `tls::ServerTls13`) have no field for anything the profile fixes. This is why the presets are separate types and not values of `ConfigBuilder` or the DTLS `Config`, whose public fields could be changed afterwards without the engine knowing.
* **Engine methods that could weaken** return an error (`with_early_data`, `with_resumption` with `allow_psk_ke`) or, where they return no `Result` (`with_external_psks`, `with_psks`, `with_client_auth`, `set_certificate_request_policy`), make the connection's next input fail with `internal_error`.
* **A peer** that offers more than the profile is negotiated down to it (a server selects only the profile; section 7 words it so). A peer that lacks any part of it gets no connection. A client's `early_data` and a server's ticket with `early_data` abort with `illegal_parameter` (the draft names no alert).
* **Order of the peer's lists is not checked** (the draft's "MUST be first" binds a compliant peer; a connection that ends on the profile's algorithms has them whatever the order).
* **No external PSK**, because RFC 9973 is not implemented. This is conformant (the draft makes the PSK optional) but it is a gap.
* **Resumption** in TLS only. A `Ticket13` is marked when a preset connection receives it, and the preset client offers only marked ones; a ticket stored through `from_parts` (the CLI session file, a caller's own persistent store) loses the mark and is not offered. The preset server seals under its own context, and a different one when it requires a client certificate, so a ticket of another server under the same key does not open. DTLS presets neither offer nor accept tickets.
* **Not enforced** is anything about certificates: see the module documentation. `certpath` has `AlgorithmProfile::Cnsa2`.

## The command line and keys

`connect --cnsa2` and `listen --cnsa2` build the library presets and refuse the flags that would change them (`--insecure` among them: pin the server). `tlskit-pki` loads ML-DSA PKCS #8 keys in all three forms with the RFC 9881 section 8.2 check, and ML-DSA certificate keys; both needed only what `pemkit` and `x509kit` already have on their `main`. **Neither is released with it**: the published `pemkit` 0.1.0 and `x509kit` 0.1.0 do not have the post-quantum types this uses, so `tlskit-pki` cannot be published until both are, with a version bump here to require them. A listener with an ML-DSA key serves TLS 1.3 only and lists the ML-DSA schemes in its certificate request. The `dtls` commands speak DTLS 1.2 only and have no preset flag.

## Evidence

`tests/tls13_mldsa.rs`, `tests/cnsa2.rs` (with `tests/mldsa_support`), `tlskit-pki/tests/mldsa.rs`, `tlskit-cli/tests/cnsa2.rs`; mutation record `docs/notes/mutations-cnsa2.md`; the one-off OpenSSL 3.5.6 runs in `docs/notes/interop.md`. The ACVP and Wycheproof evidence for ML-DSA itself is `docs/notes/mldsa.md`.

## Not built or not verified

* RFC 9973 (certificates with an external PSK).
* Resumption in the DTLS presets; DTLS 1.3 (and so a `--cnsa2` flag) in the `dtls` commands; DTLS 1.3 interoperation with any other implementation.
* Large DTLS flights under loss finish, but with many redundant retransmissions (each ACK that brings news resends up to ten records of what is still missing): in the simulated network about ten times the datagrams of a lossless run. Not tuned.
* Nothing new was measured for timing. Signing through `MlDsaSigner` is the `mldsa` code whose argument is in `docs/notes/mldsa.md`.
* `tlskit-pki` and `tlskit-cli` changed incompatibly against 0.1.0 (`docs/notes/mutations-cnsa2.md`, "API changes"): a release needs a minor version.
