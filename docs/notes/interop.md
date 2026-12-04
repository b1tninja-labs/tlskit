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
