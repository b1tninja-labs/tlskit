# CNSA 2.0 in the TLS 1.3 and DTLS 1.3 handshake (2026-12-06)

Fourth step of the plan of `docs/notes/cnsa2.md`: ML-DSA as a handshake signature, the CNSA 2.0 presets, and the command line over them. The key exchange (`MLKEM1024`) is `docs/notes/tls-mlkem.md`, the primitive `docs/notes/mldsa.md`.

## What was read

| Source | Status | Facts used |
|---|---|---|
| `draft-becker-cnsa2-tls-profile-07` (A. Becker, M. Jenkins, 2026-12-06, expires 2027-06-09; Independent Submission, intended Informational, RFC Editor "blocked: Stream Hold"), read in the browser pane at `https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/`; `rfc_search` does not know it | **Internet-Draft, work in progress**, no IETF consensus; read in full | sections 4 to 13: `TLS_AES_256_GCM_SHA384`, `MLKEM1024` (0x0202), `mldsa87` (0x0906), SHA-384, empty ML-DSA context, no HashML-DSA; section 5 a session MUST fail when interoperation with non-compliant peers is not intended; 6 TLS 1.3 only; 7 the suite and group first, only they accepted by a server, the key share first; 8 X.509 only, a requested client certificate is answered or the server aborts; 9 external PSKs only with `tls_cert_with_extern_psk` (RFC 9973), never `psk_ke`, at least 256 bits; 10 resumption with `psk_dhe_ke` and the same groups; 11 certificate status by CRL distribution points or OCSP; 12 no `early_data`; 13 DTLS 1.3 the same |
| `draft-ietf-tls-mldsa-06` (2026-09-11; RFC Editor queue, "blocked: Stream Hold"), read again in the browser pane, same revision as in `docs/notes/mldsa.md` | **Internet-Draft, work in progress**; read in full | section 3: the code points and AlgorithmIdentifiers; 3.2: `CertificateVerify` by FIPS 204 Algorithm 2 with the empty context, the end-entity certificate's key MUST have the matching identifier. Defined for TLS 1.3; it says nothing that would allow TLS 1.2 |
| RFC 9881 (PROPOSED STANDARD, current) `rfc_read` sections 5, 6, 8.2 | read | the three private key forms (`seed`, `expandedKey`, `both`), the seed consistency check and the MUST reject of a mismatch; key usage bits (not checked by this crate) |
| RFC 9147 (current) `rfc_read` sections 5.1, 7.1 | read for the DTLS findings below | the three-times limit (SHOULD) and the cookie default; when to send an ACK; the client's final flight is the one that must be acknowledged |
| RFC 9973 (PROPOSED STANDARD, 2026-07, current; obsoletes RFC 8773) | outline only in the first step; **read in full for the section "An external PSK beside certificates" below** | the extension the draft requires for an external PSK |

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
* **External PSK** only beside certificates (below).
* **Resumption** over TLS (below for DTLS). A `Ticket13` is marked when a preset connection receives it, and the preset client offers only marked ones; a ticket stored through `from_parts` (the CLI session file, a caller's own persistent store) loses the mark and is not offered. The preset server seals under its own context, and a different one when it requires a client certificate, so a ticket of another server under the same key does not open.
* **Not enforced** is anything about certificates: see the module documentation. `certpath` has `AlgorithmProfile::Cnsa2`.

## An external PSK beside certificates (RFC 9973, branch `cnsa-psk`, 2026-12-12)

Read with `rfc_read` (sections 1 to 8), `rfc_info` (current, obsoletes RFC 8773) and `rfc_errata` (none). IANA TLS ExtensionType Values (`iana_lookup tls-extensiontype-values 33`, registry file updated 2026-11-30): 33 `tls_cert_with_extern_psk`, ClientHello and ServerHello, reference RFC 9973. The draft was checked again: revision -07 is still the latest (dated 2026-12-06, expires 2027-06-09, "Awaiting Reference Checker"), read first-hand by a web fetch of `https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.txt` (`primarysource` holds no copy of it); it is **work in progress**.

What the RFC asks and where it is:

| RFC 9973 | Behaviour here |
|---|---|
| section 4: with `key_share`, `supported_groups`, `psk_key_exchange_modes`, `pre_shared_key`; never with `early_data` (`illegal_parameter`) | every server, whether or not it uses external PSKs: `missing_extension`, `illegal_parameter`. A client that opted in cannot offer early data |
| section 4: the server answers with the extension, `key_share` and `pre_shared_key` | the client requires all three: no extension is `handshake_failure`, one without the other two `missing_extension` |
| section 5: `Empty`, in the two hellos only, repeated after a HelloRetryRequest | a body is `decode_error`; in EncryptedExtensions, CertificateRequest, Certificate entries or NewSessionTicket `illegal_parameter` |
| section 5.1: `psk_dhe_ke` listed and selected; every PSK external, a resumption PSK is `illegal_parameter`; a bad binder `illegal_parameter` | the client lists `psk_dhe_ke` alone and no ticket; the server aborts when an identity opens as a ticket of its own, and maps the binder failure (without the extension it stays `decrypt_error`) |
| section 5.2: certificate authentication as usual | Certificate, CertificateVerify, CertificateRequest and post-handshake authentication, which an external PSK alone excludes |
| section 7: at least 128 bits; never the sole basis of authentication | 16 octets on both sides (32 in a preset); a server's certificate PSKs are never used without the extension |

Decisions:

* **Required, not offered, on the client.** `PskConfig::with_certificate`, `PskOffer::with_certificate`, `ConfigBuilder::external_psks_with_certificate`: a server that does not take the PSK up ends the handshake. A client that configured the PSK as a second factor is not downgraded to the certificate alone.
* **The server chooses.** `ExternalPskConfig::certificate` is `Off` (the old behaviour: PSK instead of a certificate), `Preferred` (both when offered, certificate alone otherwise) or `Required` (`ExternalPskConfig::with_certificate`).
* **No resumption with it.** The RFC forbids a resumption PSK in the same ClientHello and allows one in a later connection; the client here keeps no ticket of such a connection and refuses a store beside the PSK, so that every connection uses the external PSK. A server that requires the PSK issues none.
* **TLS 1.3 and DTLS 1.3 only**: the client refuses to offer TLS 1.2 or DTLS 1.2 beside it.
* **Which PSK.** The first identity, in the client's order, that the store knows, has the suite's hash and is long enough. The suite is chosen before the PSK, as before: a server with SHA-384 PSKs should list SHA-384 suites first.
* **Not built:** the importer of RFC 9258; a PSK that stands in for one side's certificate only; raw public keys beside a PSK are allowed by section 5.2 and follow from the code, but no test combines them.

## Resumption in the DTLS 1.3 presets (the same branch)

`Client::new_cnsa2_with_psks` takes a `PskOffer`: it refuses `early_data`, `psk_ke` and an external PSK without certificates, drops a ticket that no DTLS preset client received, and asks for tickets. `Client::new_cnsa2` is unchanged (no PSK, no ticket). The mark on a `Ticket13` now names the transport, so a ticket of a TLS preset connection is not offered over DTLS or the reverse (their PSKs are derived under different label prefixes). `Server::with_psks` on a preset takes resumption without `psk_ke` and external PSKs beside certificates; anything else makes the first datagram fail. Its tickets have ticket contexts of their own (with and without a required client certificate), bound when the first datagram arrives so that the order of the builder calls does not matter. The draft's section 10 and section 13 are the rules; it has no DTLS-specific one.

## The command line and keys

`connect --cnsa2` and `listen --cnsa2` build the library presets and refuse the flags that would change them (`--insecure` among them: pin the server). `tlskit-pki` loads ML-DSA PKCS #8 keys in all three forms with the RFC 9881 section 8.2 check, and ML-DSA certificate keys; both needed only what `pemkit` and `x509kit` already have on their `main`. **Neither is released with it**: the published `pemkit` 0.1.0 and `x509kit` 0.1.0 do not have the post-quantum types this uses, so `tlskit-pki` cannot be published until both are, with a version bump here to require them. A listener with an ML-DSA key serves TLS 1.3 only and lists the ML-DSA schemes in its certificate request. The `dtls` commands speak DTLS 1.2 only and have no preset flag.

## Evidence

`tests/rfc9973.rs` (the extension outside the presets), `tests/tls13_mldsa.rs`, `tests/cnsa2.rs` (with `tests/mldsa_support`), `tlskit-pki/tests/mldsa.rs`, `tlskit-cli/tests/cnsa2.rs`; mutation record `docs/notes/mutations-cnsa2.md`; the one-off OpenSSL 3.5.6 runs in `docs/notes/interop.md`. The ACVP and Wycheproof evidence for ML-DSA itself is `docs/notes/mldsa.md`.

## Not built or not verified

* Any interoperation for RFC 9973 or the DTLS preset resumption: no implementation to hand has either (`docs/notes/interop.md`).
* DTLS 1.3 (and so a `--cnsa2` flag) in the `dtls` commands; DTLS 1.3 interoperation with any other implementation.
* Large DTLS flights under loss finish, but with many redundant retransmissions (each ACK that brings news resends up to ten records of what is still missing): in the simulated network about ten times the datagrams of a lossless run. Not tuned.
* Nothing new was measured for timing. Signing through `MlDsaSigner` is the `mldsa` code whose argument is in `docs/notes/mldsa.md`.
* `tlskit-pki` and `tlskit-cli` changed incompatibly against 0.1.0 (`docs/notes/mutations-cnsa2.md`, "API changes"): a release needs a minor version.
