# DTLS 1.3 beyond the 1-RTT handshake: PSK, resumption and 0-RTT, client certificates, dual stack, associations, Connection ID, RRC

Branch `dtls13rest`, 2026-12-06. Files: `src/dtls13_psk.rs` (PSK, resumption, early data), changes in `src/dtls13_client.rs`,
`src/dtls13_server.rs`, `src/dtls13_handshake.rs`, `src/dtls13_flight.rs` and `src/tls13_server_resume.rs` (ticket context, a DTLS ticket
issuer). Tests: `tests/dtls13_rest.rs` (over `tests/dtls13_support`) and the unit tests of `dtls13_psk` and `tls13_server_resume`.
Mutations: `docs/notes/mutations-dtls13-rest.md`. Evidence, stated plainly: no third-party DTLS 1.3 peer exists in the dev set
(Git's OpenSSL 3.5.6 has no `-dtls1_3`, `docs/notes/dtls13-handshake.md`), so there is no interoperability claim; the evidence is the crate's
own roles over a simulated network, scripted peers and independent computations written in the tests from the RFC text, and hostile-datagram
sweeps under `catch_unwind`.

## 1. PSK, resumption and 0-RTT (RFC 9147 sections 5.1, 5.6, 5.9, 6.1)

### Sources read (through `primarysource`, 2026-12-06)

| Source | Cite line | What |
|---|---|---|
| RFC 9147 (PROPOSED STANDARD, current, updated by RFC 9853) section 5.1 paragraphs 13 to 15 | RFC 9147 lines 1095-1125 | the cookie exchange SHOULD run for every handshake; MAY be skipped on resumption or PSK with a known address; a server SHOULD send at most three times what the client sent before the address is valid; clients MUST be ready for a cookie exchange every time; an invalid cookie is `illegal_parameter` |
| sections 5.2 paragraphs 4 to 8 to 5.6 | RFC 9147 lines 1182-1346 | the transcript has no DTLS fields; `message_seq` and `next_receive_seq`; HelloVerifyRequest is not used; a dual-stack client MUST be ready for a DTLS 1.2 server; the DTLS 1.3 ClientHello and ServerHello; fragment overlap rules; **EndOfEarlyData is omitted from the wire and from the transcript** and servers SHOULD NOT accept epoch 1 indefinitely |
| section 5.7 figures 7 to 10 | RFC 9147 lines 1400-1500 | the flights of a full handshake, a PSK handshake (no certificate flight), the zero-RTT handshake (early data in epoch 1 with the ClientHello), and NewSessionTicket |
| section 5.9 | RFC 9147 lines 1732-1740 | the label prefix is `dtls13`; the ticket PSK, the binder keys and the early secret use it too |
| section 6.1 | RFC 9147 lines 1853-1966 | epoch 1 protects early data under keys from `client_early_traffic_secret` and is skipped when none is offered; epochs 2 and 3 |
| section 11 paragraphs 8 to 11 | RFC 9147 lines 2405-2432 | DTLS replay detection and TLS's 0-RTT replay protection are orthogonal; invalid records should not end the connection |
| `rfc_errata RFC9147 status=all` | | 8107 (no ACK in epoch 1; this engine never uses epoch 1 for ACKs) |
| RFC 9846 (PROPOSED STANDARD, current) section 4.3.10 | RFC 9846 lines 2336-2458 | the early_data extension: first PSK, ticket age check, accept/ignore/HelloRetryRequest, the checks of suite and ALPN, no automatic resend |
| section 4.3.11 to 4.3.11.3 | RFC 9846 lines 2459-2642 | `pre_shared_key` last; binders; `selected_identity` checks; ticket age; the binder transcript with a retry |
| section 4.7.1 paragraph 11 | RFC 9846 lines 3284-3296 | `max_early_data_size`: more than that SHOULD be `unexpected_message` |

Not read this session (relied on the TLS 1.3 implementation and its notes, `docs/notes/psk-early.md`, written from RFC 9846): section 4.2.9
(`psk_key_exchange_modes`), 4.7.1 other paragraphs (ticket lifetime and nonce), section 8 (the replay defences: the `AntiReplay` and ledger code
is reused unchanged), appendix F.1 (no certificate with a PSK). They are exercised here but their text is not re-read: **unverified in this note**.

### Design

* **The PSK derivations are written with the `dtls13` prefix beside the TLS code** (`dtls13_psk::resumption_psk`, `binder`,
  `early_traffic_secret`), because `resume::psk_binder_for` and `resumption_psk` hard-code `tls13 `. The shared parts are the types
  (`Ticket13`, `ExternalPsk`, `PskStore`), the extension codecs (`OfferedPsks`, `decode_offered_psks`) and, on the server, the ticket sealing,
  `AntiReplay`, ledger and `EarlyDataPolicy` of `tls13_server_resume`.
* **A DTLS ticket is not a TLS ticket.** `Resumption13::issue_in(dtls = true, ..)` derives the PSK under the DTLS prefix and seals under the
  context `tlskit dtls13 ticket v1`; `open_in` mirrors it (unit test `a_dtls_ticket_is_not_a_tls_ticket_and_the_other_way_round`).
* **Everything is opt-in.** The client offers nothing unless given a `PskOffer` (`Client::new_with_psks`); `request_tickets` lists
  `psk_key_exchange_modes` so that a server may send tickets (a client that lists no mode gets none); early data needs `PskOffer::early_data`
  and a first PSK whose parameters allow it. The server ignores `pre_shared_key` unless `Server::with_psks` was called, and refuses early data unless
  `ServerPsk::early_data` is set.
* **Early data is epoch 1.** The client installs epoch-1 send keys from `client_early_traffic_secret` over the whole first ClientHello, sends
  with `Client::send_early_data` (no retransmission: it is application data, and the bound is `max_early_data_size`), and learns the outcome from
  `Event::EarlyDataAccepted` or `EarlyDataRejected`. A HelloRetryRequest ends it (RFC 9846 4.3.10 paragraph 9). The server installs epoch-1 receive keys
  before epochs 2 and 3 (epochs only increase), delivers `Event::EarlyData`, and retires epoch 1 with epoch 2 when the hold time ends.
* **Replay and the cookie.** Because RFC 9846 allows no early data after a HelloRetryRequest, a server that always runs the cookie exchange never
  accepts 0-RTT. `ServerPsk::skip_cookie_for_psk` is the choice RFC 9147 5.1 paragraph 14 gives: the binder is verified first (without spending the ticket or
  recording the ClientHello), then the handshake proceeds under the three-times limit. The ClientHello recording (`AntiReplay`) happens once per
  association, in `accept_hello`; a retransmitted ClientHello of the same association is a duplicate of a message already delivered and records nothing.
* **psk_ke** is listed only on request (`allow_psk_ke`); the server uses it only when no usable key share came, and both sides allow it
  (otherwise it asks for a share with a HelloRetryRequest). `Hash.length` zero octets replace the (EC)DHE secret.
* **Tickets**: the server sends `Resumption13::tickets` `NewSessionTicket` flights after the client's Finished verified (the resumption secret
  covers `ClientHello..client Finished`); the client keeps up to eight as `Ticket13` (`Client::take_tickets`), age measured from receipt.
  `Event::NewSessionTicket` still reports each message.

### Decisions and deviations

* An invalid epoch-1 record is dropped silently, not answered with `bad_record_mac` (RFC 9846 4.3.10 paragraph 15): RFC 9147 section 4.5.2
  and 11 paragraph 9 say a DTLS endpoint does not terminate on invalid records.
* A server that receives more than `max_early_data_size` ends with `unexpected_message` (RFC 9846 4.7.1 says SHOULD).
* The client's check "`selected_identity` is 0 when the server supplies `early_data`" (RFC 9846 4.3.11 paragraph 10) is in the engine but the
  crate's own server cannot produce the failing case; it has no independent test (a scripted server with early data is not built).
* The ticket age of the first ClientHello is fixed at the time it was built; a long handshake with many retransmissions can exceed the server's
  age window. The second ClientHello after a HelloRetryRequest gets a fresh age.

### Evidence

`tests/dtls13_rest.rs`: resumption over lossless, lossy/reordering/duplicating and 120-octet networks, with and without the cookie exchange
(binders over the retry transcript); a ticket under another key, a bent ticket, a wrong PSK (decrypt_error); external PSKs (unknown identity falls
back to a certificate, wrong secret is decrypt_error); 0-RTT accepted, bounded on both sides, rejected without a policy or after a retry, refused
for a replayed ClientHello through a store shared by two server instances, refused by a freshly started recorder, single-use tickets through a
shared ledger; twelve loss/reorder/duplicate seeds; an independent computation of the binder (label `ext binder`), `client_early_traffic_secret`
and the epoch-1 record, and of the resumption PSK (a scripted server with its own transcript and schedule sends the ticket); sweeps of every octet of
the resumption ClientHello, the early record and the server flight damaged three ways under `catch_unwind`.
