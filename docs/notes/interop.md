# Interoperability with real implementations

Until this note, every peer of the crate's clients and servers was written by the same hands as the engines, so a shared
misreading of an RFC would have been invisible. This round drives the crate against implementations it shares no code with.
Everything ran on loopback (127.0.0.1) only; no external host was contacted.

## Peers and versions

| Peer | Version | Role |
|---|---|---|
| OpenSSL `s_server` / `s_client` (Git for Windows, `usr/bin/openssl.exe`) | OpenSSL 3.5.6 (7 Apr 2026) | TLS 1.2/1.3 and DTLS 1.2, both roles |
| Python `ssl` module | Python 3.14.3, linked against OpenSSL 3.0.18 | both roles, 1 MB transfers |
| .NET `SslStream` over Windows SChannel | Windows PowerShell 5.1.26100.9818, .NET Framework 4.8.10008.0, Windows 10.0.26300 | both roles (TLS 1.2 and TLS 1.3) |
| `curl.exe` (Schannel backend) | curl 8.19.0 | client of the crate's servers |

Test certificates and keys (self-signed ECDSA P-256, ECDSA P-384 and RSA-2048, made by that openssl) and the SChannel server
certificate (`New-SelfSignedCertificate` in `Cert:\CurrentUser\My`, removed by the script afterwards; no elevation needed)
lived in a scratch directory outside the repository; nothing secret is committed.

## Harness (kept outside the repository)

A separate cargo project, `D:/temp/claude/interop` (`tlskit = { path = ... }`, `std` only: `TcpStream`, `UdpSocket`,
`std::process`), with `util.rs` (xorshift randomness seeded from the std hasher, a 40-line DER walker that takes the leaf
public key out of the certificate the server sent, an Authenticator that checks the signature with `tlskit::sigverify`
against that key and records scheme and verdict), `client_cases.rs` (facade `tls::Client`), `server_cases.rs`
(`tls13_server`/`tls12_server` driven by the same loop), `dtls_cases.rs` (`dtls::Client`, `dtls_server::Server`, plus a UDP relay
that drops chosen datagrams), `resume_cases.rs` (`tls13::Client`/`tls12::Client` resumption), `schannel_cases.rs` and the helper
scripts `xfer_server.py`, `xfer_client.py`, `schannel_server.ps1`, `schannel_client.ps1`. It was not committed: it is about 2,000
lines and would be a second, unmaintained build in the tree. Run: `cargo run -- client|server|dtls|resume|schannel [name-filter]`
from that directory; each case prints `PASS`/`FAIL` and a failing case leaves the hex of both directions in `out/*.transcript`.
The transfer protocol is `"<n>:"` plus `n` octets from the client, then 1,000,000 octets of a fixed pattern from the server,
then `close_notify`.

## Results (final run, on main after the merge of the strict record version policy)

| Direction | Peer | Cases | Result |
|---|---|---|---|
| tlskit client, TLS 1.3: 3 suites x 3 groups (ECDSA P-256), RSA-PSS, ECDSA P-384, HelloRetryRequest (server only P-256; client X25519 first, and a 3-group list), no common group, no common suite (server alert), 1.2-only server (fallback), 1.3-only client vs 1.2-only server | OpenSSL s_server | 18 | all pass; `close_notify` seen at the end of every `-www` exchange |
| tlskit client, TLS 1.2: ECDHE-ECDSA and ECDHE-RSA with AES-128/256-GCM, ChaCha20-Poly1305 and the four CBC suites, X25519/P-256/P-384, extended master secret on, tolerated, off, and a server without it (client policy Required must refuse) | OpenSSL s_server | 72 | all pass |
| tlskit client, 1 MB each way, TLS 1.3 (3 suites; ECDSA and RSA-PSS) and TLS 1.2 (GCM, ChaCha, CBC; ECDSA and RSA), clean `close_notify` | Python ssl | 13 | all pass |
| tlskit clients resuming: TLS 1.3 ticket (`psk_dhe_ke`), TLS 1.2 ticket, TLS 1.2 session id | OpenSSL s_server | 3 | all pass; second connection resumed, no Authenticator call |
| tlskit server TLS 1.3: 3 suites, 3 groups, ECDSA P-256/P-384, RSA-PSS, HelloRetryRequest from a P-256-only server, HRR with cookie; OpenSSL verified the chain against the test CA and checked the host name | OpenSSL s_client | 10 | all pass (1 MB down, 4 KB up) |
| tlskit server TLS 1.2: ECDSA and RSA keys, GCM and ChaCha, three groups, EMS on/off, EMS required vs a client without it | OpenSSL s_client | 17 | all pass (RSA keys sign PKCS#1 v1.5 and PSS through `rsa`) |
| tlskit server, 1 MB each way, certificate verified | Python ssl | 6 | all pass |
| tlskit server: TLS 1.2 GCM (ECDSA and RSA) and TLS 1.3 (ECDSA and RSA-PSS), 1 MB each way | SChannel client | 6 | all pass |
| tlskit server, HTTP GET of 1 MB, TLS 1.2 and TLS 1.3, ECDSA and RSA | curl.exe (Schannel) | 4 | all pass |
| tlskit client vs SChannel server, TLS 1.2 (GCM, CBC, ECDSA and RSA) and TLS 1.3 (AES-128/256-GCM), each suite alone and the full list, 1 MB each way | .NET SslStream | 20 + 4 expected refusals | all pass |
| `dtls::Client`: ECDSA/RSA, GCM and ChaCha, EMS tolerated, server `-mtu 400` and `-mtu 300` (Certificate fragmented across datagrams), client pmtu 400/300, cookie exchange (HelloVerifyRequest seen every time), loss: first server datagram, first client datagram, two datagrams of the server flight, the client Finished flight, the server's last flight (retransmissions 1 to 2) | OpenSSL s_server -dtls1_2 (plain and `-listen`) | 30 | all pass |
| `dtls_server::Server`: ECDSA and RSA, GCM and ChaCha, EMS on/off, cookie on/off, `-mtu 300` and `-mtu 256` on the client | OpenSSL s_client -dtls1_2 | 28 | all pass |

## Defects found in tlskit

None. No case failed for a reason in the crate. The failures met on the way were all harness or peer behaviour, listed next.

## Peer quirks and harness errors (classified, none is a crate defect)

* **ECDSA certificate and groups (harness bug, peer right).** OpenSSL answers `handshake_failure` when a TLS 1.2 client lists only
  X25519 or P-384 and the server certificate is P-256: RFC 8422 section 5.3 says the certificate's key MUST respect the client's
  choice of curves, and a server that cannot MUST NOT choose an ECC suite. The harness client now always lists P-256 with an
  ECDSA P-256 server. The crate's `tls12_server` does not parse the certificate, so it cannot make this check (an observation,
  not a defect: the server role is a test peer).
* **`s_server -rev` is not available with DTLS** ("Can't use -rev with DTLS"): harness bug, the DTLS cases read `s_server`'s
  stdout instead.
* **Git-for-Windows `s_client` loses stdin** when more than about 8 KB sit in the pipe, or when stdin is a file: it then
  sends `close_notify` straight after the handshake. The 1 MB upload to the crate's servers is therefore made by the Python client; `s_client`
  uploads 4,000 octets and downloads 1 MB.
* **.NET Framework `SslStream.Close` sends no `close_notify`** on SChannel (TCP FIN only). The crate reports `TruncatedClose`, which
  is the correct reading; the harness accepts it for SChannel after the full 1 MB arrived.
* **SChannel has no ChaCha20-Poly1305 suite:** a client offering only ChaCha is refused by dropping the connection, without an alert
  (the 4 "expected refusal" cases).
* **`tls12_server` and `dtls_server` do not offer CBC suites** ("cbc suites in the tls 1.2 server" is `Unsupported`): by design
  (the server roles are AEAD-only test peers); not run.
* `tls::Client::extended_main_secret()` is `None` once the server's `close_notify` has closed the connection (it answers from
  `is_established`); the harness records it at `HandshakeComplete`. A wart of the accessor, not a protocol fault.
* After the server's `close_notify`, the TLS 1.2 client closes at once (`close()` is then `Invalid`), the TLS 1.3 client still
  accepts `close()`. Harmless difference.

## What the strict record version policy met

The default `RecordVersionPolicy::Strict` was in force in the final run for the clients and servers above, against OpenSSL,
Python and SChannel (TLS 1.2 and 1.3, both roles) and for DTLS against OpenSSL: no peer sent or rejected a header the policy
forbids. `docs/notes/record-version.md` and the ROADMAP row call it "untested against Windows SChannel"; it has now been exercised
against SChannel in both roles for TLS 1.2 and TLS 1.3 (SChannel as server with the client, SChannel as client with the crate's server).

## Not run

* Servers' resumption (`tls13_server_resume`, `tls12_server_resume`) against `s_client -sess_out/-sess_in`.
* TLS 1.3 `KeyUpdate` initiated by a peer, post-handshake messages other than tickets, ALPN against a peer that selects one.
* The crate's TLS 1.2 CBC suites on the server role, and any DTLS CBC (not implemented).
* A server that sends a fatal alert after the handshake (OpenSSL gives no way to trigger one on demand; only handshake-time alerts
  were seen: `handshake_failure` for no common suite or group, `protocol_version` for a version mismatch).
* Cross-checking against other TLS libraries (rustls, GnuTLS, NSS, BoringSSL): none installed.
* A real Windows RDP server (SChannel was exercised through `SslStream`, which is the same TLS stack, but no RDP framing).

## Mutation check

No regression test was added because there was no defect, so no mutation was run. The harness results are not part of
`cargo test` (no third-party peer may run at test time).

## Round two (2026-12-04)

Loopback only again. Peers: OpenSSL 3.5.6 (7 Apr 2026, Git for Windows) `s_server`/`s_client`, Python 3.14.3 `ssl` (OpenSSL 3.0.18),
.NET Framework 4.8 `SslStream` over SChannel (Windows PowerShell 5.1, Windows 10.0.26300), curl 8.19.0 (round one). Code under test: main at
`2b3f519` (facade `tls::Client`, `tlskit-cli`) plus the CLI naming fix below. The round-two harness is again outside the repository
(`D:/temp/claude/interop/r2/*.py`, about 900 lines of Python orchestration, plus three subcommands in the round-one cargo project:
`interop r2 sni|export|dtlsbackoff`). It drives the real `tlskit` binary (`listen`, `connect`, `probe`, `inspect`, `cert`, `dtls`) wherever the
CLI can express the case, a TCP/UDP relay that logs both directions (and can corrupt or drop), and the Rust harness only where an engine accessor
is needed (server-side SNI/ALPN, exporter, DTLS back-off with a floor below the CLI's default).

### Results

| Area | Peer | Cases | Result |
|---|---|---|---|
| tlskit **servers** resume (`tlskit listen`): TLS 1.3 ticket, TLS 1.2 ticket, TLS 1.2 session id; ECDSA and RSA | `s_client -sess_out` then `-sess_in` | 6 | all pass (second connection `Reused`) |
| Peer-initiated KeyUpdate to the tlskit TLS 1.3 server: `K` (update_requested) x5, `k` x2, echo checked after each | `s_client -no_ign_eof` stdin commands | 1 (7 updates) | pass; the server answered each `K` with its own KeyUpdate and the data after every update was echoed |
| Peer-initiated KeyUpdate to the tlskit client (OpenSSL server in its own console, `K`/`k` typed through the console input) | `s_server` | 1 (3 updates) | pass: three data lines delivered after the updates, exit 0 |
| TLS 1.2 renegotiation attempt against the tlskit server (`R`, with `-legacy_renegotiation`; without it `s_client` silently does nothing) | `s_client` | 1 | pass: the server's reply is a (protected) warning `no_renegotiation`; `s_client` then closes with its own fatal `handshake_failure` |
| Server-initiated TLS 1.2 renegotiation (HelloRequest, `r`/`R` at the `s_server` console) against the tlskit client | `s_server` | 4 | the client answers with a protected 26-octet alert record at once; OpenSSL then raises `SSL_R_NO_RENEGOTIATION` and closes with a fatal `handshake_failure`, which the client reports. Consistent with a warning `no_renegotiation`; the alert body is encrypted in the capture and was not decrypted |
| Post-handshake fatal alert **from the peer** (a relay flips one bit of the next protected record, so OpenSSL answers `bad_record_mac`): tlskit client vs `s_server`, tlskit server vs `s_client`; TLS 1.2 and 1.3 | both | 4 | all pass: `peer sent a fatal alert: bad_record_mac`, client exit 1, server logs the alert |
| HelloRetryRequest, OpenSSL as the restricting server: P-256 only (client leads with X25519), P-384 only (3 groups), P-384 only with a client lacking P-384 | `s_server -groups` | 3 | pass; HRR seen on the wire (ServerHello with the HRR key_share, second ClientHello with the same random), the last case ends in `handshake_failure` |
| Client certificate request: `-verify 1` (optional) and `-Verify 1` (required); TLS 1.2 and 1.3 | `s_server` | 4 | optional: handshake and data (empty Certificate sent); required: the server rejects (`certificate_required` in 1.3, `handshake_failure` in 1.2), client exit 1 |
| ALPN: the server prefers `http/1.1` over the client's `h2,http/1.1`; no overlap (alert `no_application_protocol`); TLS 1.2 and 1.3 | `s_server -alpn` | 4 | pass |
| ALPN and SNI as seen by the tlskit servers (`tls13_server`: `server_name()`, `client_alpn()`, `alpn()`; `tls12_server`: `client_server_name()`), with and without SNI and ALPN, ECDSA and RSA | `s_client -servername -alpn` | 12 | pass; the 1.3 server selects `http/1.1` and `s_client` reports it; no ALPN and no SNI read as `None` |
| OCSP stapling and SCT extensions | | 0 | **not exercisable**: the clients send no `status_request` and no `signed_certificate_timestamp`, so OpenSSL has nothing to answer (stapling was not configured on the server and not checked on the wire). Unsolicited ones would need a scripted peer |
| `tlskit probe` against servers restricted to one version/suite/group/sigalg (TLS 1.2 P-256 + `ECDSA+SHA256`, TLS 1.3 AES-256 + X25519, TLS 1.3 ChaCha + P-384 on an RSA certificate, TLS 1.2 ChaCha + X25519 + `RSA+SHA256`, both versions unrestricted) and a closed port (exit 4) | `s_server -www` | 6 | all report exactly the accepted set (versions, suites, groups, signature schemes per version) |
| Facade combined hello (`tlskit connect` defaults) against TLS 1.2-only, TLS 1.3-only and dual servers; ECDSA P-256, P-384, RSA | `s_server`; Python `ssl` (RSA/ECDSA, same three) | 15 | all pass, version chosen by the server, signature verified under the leaf key |
| CLI TLS 1.2 CBC suites (0xc023/0xc024) | Python `ssl` (`@SECLEVEL=0`) | 2 | pass |
| Facade resumption through `--session-file`: 1.3 ticket, 1.2 ticket, combined hello, 1.2 session id; ECDSA and RSA; a stored 1.3 ticket meeting a 1.2-only server and a stored 1.2 session meeting a 1.3-only server (full handshakes expected) | `s_server -www` (one process per pair so the ticket key is shared) | 9 | all pass |
| `--keylog` vs the server's `-keylogfile`, same session: TLS 1.3 (ECDSA, RSA) five labels, TLS 1.2 `CLIENT_RANDOM` | `s_server` | 4 | label sets equal and every secret equal byte for byte |
| Exporter, facade client (`export_keying_material`, three label/context combinations incl. absent vs empty context), TLS 1.3 and 1.2 | `s_server` | 2 (+2 oracle checks) | equal to an independent Python HKDF/PRF derivation from the secrets OpenSSL logged; the derivation itself equals `s_client -keymatexport` for the same session in both versions (no OpenSSL-side exporter was available against a tlskit **server**: the servers expose none) |
| `tlskit inspect` on captures made by the harness relay (TLS 1.2, TLS 1.3: SNI, ALPN, groups, suites, the leaf fingerprint equal to `tlskit cert`, `--json` one valid object, hex text input, truncated captures) and on every datagram of a DTLS handshake with `s_server -mtu 300` | relay | 3 | pass |
| `tlskit cert` (PEM and DER; P-256, P-384, RSA) vs `openssl x509`: SHA-256, SPKI SHA-256, serial | OpenSSL | 6 | pass |
| `tlskit dtls listen` (also `-mtu 256` on the client) | `s_client -dtls1_2` | 2 | pass |
| `dtls::Client` record-size back-off: a relay drops client datagrams above 100 octets (the 130-octet ClientHello), pmtu 1200, floor 60: nine retransmissions at 130, then fragments of 75 octets; handshake completes, signature verified; same with `s_server -mtu 300`; with the floor at 400 the budget is spent (`handshake retransmission budget spent`, correct); control run without drops: no retransmission | `s_server -dtls1_2` | 5 | all as expected |
| SChannel **server** with `tlskit connect`: RSA and ECDSA throwaway certificates, TLS 1.2, TLS 1.3 and both; default list, each version alone, AES-256-GCM, the CBC pair; 1 MB received, pattern checked | .NET `SslStream` | 16 | all pass (exit 5 each time: SChannel closes TCP without `close_notify`, as in round one). Versions/suites seen: TLS 1.2 ECDHE-RSA-AES256-GCM and -CBC-SHA384, ECDHE-ECDSA-AES256-GCM and -CBC-SHA384, TLS 1.3 AES-256-GCM; `rsa_pss_rsae_sha256` under TLS 1.2 on an RSA certificate; with both versions allowed SChannel picked TLS 1.3 |
| SChannel **client** to `tlskit listen`, ECDSA and RSA, TLS 1.2 and 1.3, 100 KB echoed | .NET `SslStream` | 4 | pass (the 100,007 octets came back; the script's pattern check is for the other protocol and reads false) |
| Certificate store | | | `Cert:\CurrentUser\My` held no `CN=tlskit-interop*` entry before, after the server runs and after the client runs (checked three times) |

### Strict record version policy: every combination checked

`RecordVersionPolicy::Strict` (the default) was in force in every run above. No peer ever caused a record-version refusal, and no run printed one.
Combinations: tlskit **client** (TLS 1.2 and 1.3, plus the combined hello) against OpenSSL `s_server` (TLS 1.2-only, TLS 1.3-only, both; ECDSA P-256/P-384,
RSA), Python `ssl` server (same three, ECDSA and RSA, plus CBC), SChannel server (TLS 1.2, 1.3, both; RSA and ECDSA); tlskit **servers** (`listen`: TLS 1.2
and 1.3, ECDSA and RSA) against `s_client` (including KeyUpdate, renegotiation, resumption, bad-record alerts) and the SChannel client; DTLS 1.2 client and
server against `s_server`/`s_client` (plain, `-mtu` small, retransmission with back-off). That includes TLS 1.3 records after KeyUpdate and the
compatibility ChangeCipherSpec.

### Defects found

No protocol defect. One cosmetic defect in `tlskit-cli` (fixed here): `names::suite` and `names::extension` knew only the AEAD suites and not
`session_ticket`, so `tlskit connect`, `dtls connect`, `probe`'s table and `inspect` printed `unknown_suite(0xc024)` and `unknown_extension(35)` for a suite
the engine had negotiated and an extension it sends itself (and `--suites` could only take the CBC suites as hex). Found by the SChannel run (SChannel
chose a CBC suite) and by `inspect` on an OpenSSL ClientHello. Fix: the eight CBC suites with the names `tlskit::record_tls12` gives them, and
`session_ticket` as extension 35 (`names.rs`); regression test
`formats::inspect_names_the_cbc_suites_and_session_ticket_of_an_openssl_hello` on the captured ClientHello (provenance in `oracles.md`). Mutation: restoring
the old `names.rs` makes the test fail (see below).

### Peer quirks and harness errors (none a crate defect)

* **`s_server` in its default (interactive) mode never completes a handshake when its stdin is a pipe or a file** (Git for Windows build); `-www`/`-rev`
  work. The `K`/`k`/`r`/`R` console commands therefore ran in a server started with `CREATE_NEW_CONSOLE`, keys injected with `WriteConsoleInputW`
  (`conin.py`); its output went to `-msgfile`.
* **`s_client`'s `K`/`k`/`R` commands discard the rest of the stdin chunk they arrived in**, so the line after a command is lost when the writes coalesce;
  the harness spaces them by a second (a first run that looked like a tlskit failure, "8 of 9 lines echoed", was this).
* `s_client` needs `-no_ign_eof` (and not `-quiet`) to read commands; its `R` does nothing without `-legacy_renegotiation` even though the crate's
  TLS 1.2 server sends `renegotiation_info`.
* OpenSSL turns a client's warning `no_renegotiation` answer to its HelloRequest into its own fatal `handshake_failure`.
* `s_server -dtls1_2` serves one association; a second client from another port gets nothing, so each DTLS case starts a fresh server. A UDP socket on
  Windows reports ICMP port-unreachable as `ConnectionResetError` on the next `recvfrom`, which killed the first relay thread until it was told to continue.
* OpenSSL's `-keymatexport` hashes with the session's PRF/HKDF hash (SHA-384 for the default AES-256 suite): the first derivation mismatch was the harness
  using SHA-256.
* The .NET `SslStream.Close` sends no `close_notify` (exit 5 with all data), as in round one.

### Not run, and why

* The `RecordVersionPolicy::Lenient` and any non-default policy against peers; unsolicited OCSP staples and SCTs (see above); a TLS 1.3 `KeyUpdate` the
  other way from SChannel or Python (neither can trigger one); `post_handshake_auth` and early data (not implemented by the crate).
* The server-side exporter (the servers have none) and DTLS CBC (not implemented), the TLS 1.2 CBC suites in the crate's own server roles, other TLS
  libraries (rustls, GnuTLS, NSS, BoringSSL: not installed), a real RDP server.
* The CLI's `--keylog` was compared with a server log only for clients; a server-side key log is not offered by `tlskit listen`.

### Mutation check

One mutant, `tlskit-cli/src/names.rs` restored to its state on main (no CBC names, no `session_ticket`): `formats::inspect_names_the_cbc_suites_and_session_ticket_of_an_openssl_hello`
fails with `missing TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 (0xc024)`; with the fix it passes. The round-two harness results themselves are not part of `cargo test`.

## Windows Server 2025 (Schannel) and `psk_key_exchange_modes` (2026-12-05, from the rdpkit lab probe)

A read-only probe from the rdpkit session against a lab RDP guest (its table is kept by that session outside this repository): the
facade's default TLS 1.3 hello (no session store) lacked `psk_key_exchange_modes`; Windows logged Schannel 36880 (handshake
completed) and sent alert 80 (`internal_error`) in the same millisecond after our Finished. With the extension added
there was no alert and the server sent a `NewSessionTicket`. RFC 9846 section 4.3.9 (read through `rfc_read`) requires the extension only
beside `pre_shared_key`, so this is a peer's behaviour, not a conformance finding. The facade now always lists `psk_dhe_ke` (`[1, 1]`
on the wire). Test: `tls_facade::resumption_is_off_by_default_and_a_store_alone_enables_nothing` (mutation: removing the push in
`Client::combined_extensions` fails it). The plain `tls13::Client` default hello is unchanged (its tests pin a hello without the
extension); a caller of the engine directly adds `ClientExtension::PskKeyExchangeModes(vec![1])` to `Config::extensions`.

Confirmed 2026-12-05 by the rdpkit session against the real Windows Server 2025 guest: `tools/rdpconnect` built on this change, with its own resumption
workaround switched off, reached the Active state (TLS 1.3, suite 0x1302, CredSSP v6, no errors, the desktop drawn at 1024x768).

## Legacy TLS 1.0 and 1.1 (2026-12-05, one time, outside `cargo test`)

Peer: OpenSSL 3.5.6 (7 Apr 2026, Git for Windows `usr/bin/openssl.exe`, MSYS). **What worked with no provider or build change:** `s_server -tls1` or `-tls1_1` (TLS 1.0 and 1.1 are
compiled in), `-cipher '<suite>@SECLEVEL=0'` (the `@SECLEVEL=0` suffix is what lowers the security level for TLS 1.0, 1.1 and SHA-1 signatures; without it OpenSSL 3 refuses the version),
`-www` for an HTTP answer. No legacy provider was needed (it is for MD2, RC4-40 and the like, not for these suites). Certificates: `openssl req -x509 -newkey rsa:2048` and
`-newkey ec -pkeyopt ec_paramgen_curve:prime256v1`, `-subj /CN=localhost` (set `MSYS2_ARG_CONV_EXCL=*` in Git Bash or the `/CN` is mangled to a path). The client was a scratch program
outside the repository (a `tlskit` and `tlskit-pki` path dependency, `std::net::TcpStream`; its Authenticator verified the `ServerKeyExchange` signature through `sigverify` with the key
read from the certificate by `tlskit-pki`).

| Peer role | Offer | Result |
|---|---|---|
| `s_server -tls1`, RSA cert | engine, `0xC013` `0xC014` `0x002F` `0x0035` | handshake, EMS agreed, `GET /` answered, `close_notify`; signature verified (`MD5 \|\| SHA-1`, 256 octets) |
| `s_server -tls1`, EC cert | engine, `0xC009` `0xC00A` | same, ECDSA over SHA-1 verified |
| `s_server -tls1_1`, RSA and EC certs | engine, all six suites | same, TLS 1.1 |
| `s_server -tls1` / `-tls1_1` | facade, floor 1.0, ceiling 1.3 / 1.2 / 1.1 | `LegacyProtocol(Tls10 or Tls11)` first, data, close. With ceiling 1.3 it needed `0x0302` and `0x0301` in `supported_versions`: before that was added OpenSSL answered `protocol_version`, because it picks only from that extension (RFC 9846 section 4.2.1) |
| `s_server -tls1_2`, `-tls1_3` | facade, floor 1.0 | TLS 1.2 or 1.3 negotiated, no warning event |
| `s_server -tls1`, client floor 1.1 | engine | refused (`server version outside the offered range`) |
| `s_client -tls1` / `-tls1_1` against `tls10_server` | `ECDHE-RSA-AES128-SHA`, `ECDHE-RSA-AES256-SHA`, `ECDHE-ECDSA-AES128-SHA`, `AES128-SHA`, `AES256-SHA` | handshake completes, data both ways, `close_notify` |

OpenSSL sends an empty application record before the data of a TLS 1.0 write (its own BEAST countermeasure); the engine accepts it (a zero-length application record is legal, RFC 2246
section 6.2.1 is not among the sections read: observed, not derived). The extended master secret was agreed in every run. Not run: Windows (Schannel) 7 or Server 2008 R2 guests (the RDP peer
class this exists for; the owner's lab), other TLS libraries, 3DES.

## External PSKs and 0-RTT with OpenSSL (2026-12-05, one time, outside `cargo test`)

Peer: `C:\Program Files\Git\usr\bin\openssl.exe`, OpenSSL 3.5.6 (7 Apr 2026). Harness: a throw-away Rust integration test over
`std::net` TCP (kept outside the repository, deleted after the run) that drove `tls13::Client` and `tls13::Server` against
`openssl s_server` and `openssl s_client` started as child processes (killed by the handle that started them). The server
certificate was made for the key `[0x42; 32]` (`openssl ec` over a hand-built SEC1 DER, `openssl req -x509`, 2 days). All four
runs below passed on the first attempt; nothing here is part of the test suite, and no third-party peer is in the dev set
(`AGENTS.md` invariant 10).

| # | Direction | Command line (abridged) | Result |
|---|---|---|---|
| A1 | tlskit client, external PSK, `psk_dhe_ke` | `s_server -tls1_3 -psk 4242..42 -psk_identity interop-identity -nocert -ciphersuites TLS_AES_128_GCM_SHA256` | connected, `accepted_psk = External`, group X25519, suite 0x1301, "hello from tlskit..." printed by `s_server` |
| A2 | same, client lists `psk_ke` only | adds `-allow_no_dhe_kex` | connected, **no key_share** (`named_group = None`), data delivered: OpenSSL accepts `psk_ke` with an external PSK |
| A3 | same, client lists both modes | `-allow_no_dhe_kex` | connected with X25519 (`psk_dhe_ke` preferred by OpenSSL too) |
| B1, B2 | OpenSSL client, tlskit server with a `MemoryPskStore` | `s_client -tls1_3 -psk 4242..42 -psk_identity interop-identity` (also with `-allow_no_dhe_kex`) | connected, `accepted_psk = External`, X25519, "ping from openssl" received, "pong from tlskit" printed |
| C | tlskit client 0-RTT to `s_server -early_data -max_early_data 16384` | run 1: full handshake, 2 tickets stored, ticket carries `early_data` (16384, suite 0x1301); run 2: `PskConfig::early_data`, `send_early_data` before any server byte | `early_data_status = Accepted`, resumed, early exporter available; `s_server` printed "early hello from tlskit" then "after the handshake" |
| D | OpenSSL client 0-RTT to the tlskit server (`EarlyDataPolicy` with `SingleUseTickets` and a ledger) | run 1: `s_client -sess_out sess.pem` (full handshake); run 2: `s_client -sess_in sess.pem -early_data early.txt` | `early_data_accepted`, `poll_early_data` returned "early hello from openssl", then "second connection" as application data |

What it shows: the `ext binder` label, the zero (EC)DHE input of `psk_ke`, the 0-value `obfuscated_ticket_age`, `early_data` in
both directions, `EndOfEarlyData` and the transcript that includes it all agree with an independent implementation. What it does not
show: OpenSSL's replay handling (it was not attacked), HelloRetryRequest with 0-RTT, ALPN mismatch, an OpenSSL server that
rejects early data. Those paths are covered only by the crate's own tests.
