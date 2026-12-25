# Connection IDs for DTLS 1.2 (RFC 9146)

Branch `dtls12-cid`. Code: `src/record_dtls.rs` (the `tls12_cid` record, both halves), `src/record_tls12.rs` (the additional
data and MAC header, `Aad`), `src/tls12.rs` and `src/tls12_server.rs` (the `connection_id` extension in the hellos),
`src/dtls.rs` and `src/dtls_server.rs` (the options and the hand-over to the record layers), `src/dtls_assoc.rs` (lookup by CID
and the peer address rule). Tests: `tests/dtls12_cid.rs`, and the headline test of the matrix row in
`tests/compliance_dtls12.rs`. The DTLS 1.3 Connection IDs are `docs/notes/dtls13-rest.md` section 5; this note is the DTLS 1.2
format only.

## Sources

| Source | Status | What was read |
|---|---|---|
| RFC 9146 (PROPOSED STANDARD, 2022-03, current, updates RFC 6347, updated by RFC 9853; `rfc_errata`: none) | read in full through `rfc_read` (lines 102-610): sections 1 to 10 | section 3 (the extension, paragraphs 4 to 12), 4 (the record, Figures 1 to 3), 5 to 5.3 (the three MAC and additional data forms), 6 (peer address update), 7 (the example, Figure 4), 8, 9 and 10 (IANA: `connection_id` 54, `tls12_cid` 25; `iana_search tls12_cid`: TLS ContentType 25, dtls: Y, RFC 9146) |
| RFC 9853 (return routability check for DTLS 1.2 and 1.3, PROPOSED STANDARD, 2026-03) | `rfc_read RFC9853` outline only for this work (the DTLS 1.3 reading is in `docs/notes/dtls13-rest.md` section 6) | that DTLS 1.2 has an `rrc` subprotocol of its own, which is not built (below) |
| RFC 6347 sections 4.1.2.1, 4.1.2.6, 4.1.2.7 | read for the DTLS 1.3 work and the DTLS 1.2 notes (`docs/notes/dtls.md`) | the 13-octet header, the MAC and additional data this record replaces, the replay window, silent discard |

## What is built

* **The extension** (`connection_id`, 54; section 3). `dtls::Config::connection_id` (client) and
  `dtls_server::Config::connection_id` (server) are `Option<Vec<u8>>`, `None` by default, and with `None` nothing on the wire
  or in any state changes. `Some(cid)` on the client puts `ConnectionId { opaque cid<0..2^8-1> }` in both `ClientHello`s (the one
  with the cookie repeats it, as section 4.2.1 of RFC 6347 requires of every field); `Some(cid)` on the server answers it with
  its own value, and only when the client sent the extension. An answer to a client that did not offer is
  `unsupported_extension` (the client's existing rule for any extension it did not offer); a malformed one is `decode_error`. An empty
  value is the offer of an endpoint that will send with a CID and wants none (paragraphs 4 and 6). `connection_ids()` on both
  engines is `Some((own, peer))` once the extension was exchanged (each may be empty), `None` otherwise.
* **The record** (sections 3 paragraphs 9 to 12, 4 and 5). `DtlsSender::set_connection_id` and `DtlsReceiver::set_connection_id`
  switch the protected epochs. A record of epoch 1 and up is then `outer_type 25, version, epoch, sequence_number, cid, length,
  enc_content` with `enc_content` the encryption of `DTLSInnerPlaintext` (content, real type, zeros). The additional data of the
  AEAD suites and the MAC header of CBC (section 5.1) are `0xff * 8, 25, cid_length, 25, version, epoch, sequence_number, cid,
  length_of_DTLSInnerPlaintext`; `record_tls12::Aad` builds either that or the RFC 5246 form, and the RFC 6347 form is unchanged
  byte for byte for a record without a CID (paragraph 2 of section 5: MUST NOT be applied to such a record). The version in it is the
  record's own `{254,253}`.
  `DtlsSender::set_cid_padding(n)` appends `n` zero octets to the inner plaintext (section 4, `zeros`); the receiver strips them by
  finding the last octet that is not zero. `record_len` and `max_plaintext_len` count the CID, the real type and the padding, and
  the inner plaintext stays within 2^14.
* **Receive rules** (section 3 paragraph 11, section 6 paragraph 6). A receiver that issued a non-empty CID frames a datagram by
  the type of each record (a type 25 record has the CID between the sequence number and the length), discards a protected record
  without the type as invalid (`DiscardReason::ConnectionIdMismatch`), discards a `tls12_cid` record in epoch 0 or where no CID
  was issued, and on a CID that is not its own discards the record **and the rest of the datagram** (`WrongConnectionId`: the
  records after it belong to the association that CID names; the DTLS 1.3 receiver does the same). Every discard is silent. A
  record in the new format goes through the replay window of its epoch like any other, so a replay of one is dropped.
  A datagram holding the `ChangeCipherSpec` and the `Finished` is framed correctly because the engines hand the CIDs to the
  record layers as soon as the hello that negotiates them was processed, before the epoch 1 keys exist (the first version did not,
  and the client's `Finished` was dropped as malformed: `tests/dtls12_cid.rs` found it).
* **Newest record** (section 6 paragraph 2, second condition). `DtlsReceiver::received_newest_record` and the engines' own say that the
  last datagram carried a protected record that authenticated and was newer, by epoch and then sequence number, than every one
  before. It is computed for any protected record, with or without a CID, because the table's rule below needs it for the
  address the old association is held at as well.
* **Lookup and address update** (`dtls_assoc::AssociationTable::with_connection_id_len`). The table routes a datagram whose
  first record is type 25 by its CID, not by the source address (section 3 paragraph 11). The CID is `len` octets (nothing in the
  record says how long it is, section 4); a CID that no association issued is `Delivery::Ignored`, because a record with a CID
  cannot start an association. A record from another address than the association's goes to the engine, which authenticates it and
  delivers its data (paragraph 4 of section 6); the table keeps sending to the old address and records the new one as a
  **candidate** only when the engine reports the record as newest and established. `candidates()` lists `(current, candidate)`;
  `confirm_address(candidate)` makes the association the candidate's, and is the application's statement that it has shown the new
  address to receive (condition three). A newer record from the old address, or another candidate, supersedes a candidate; a
  replayed or reordered record is delivered but never makes one. `confirm_address` is refused when another association is held
  at that address. Two live associations must not share a CID; the later one is not reachable by it.

## Decisions

* **Opt-in per config field, no change in `tls12::Config`.** `tls12::Config` is shared with TLS, where the extension does not
  exist; the DTLS engines add the extension themselves (`tls12::Handshake::new_dtls_with_cid` is `pub(crate)`). The new public
  fields are `dtls::Config::connection_id` and `dtls_server::Config::connection_id`, both on structs that are not
  `non_exhaustive`, hence the CHANGELOG table.
* **The table implements the third condition of section 6 as the application's proof**, not as a protocol of its own. RFC 9146
  leaves the strategy open (paragraph 5 of section 6 names an application ping-pong or RFC 9853). Built in: nothing is sent to an
  unproven address, and nothing the engine sends is redirected. Not built: RFC 9853's `rrc` for DTLS 1.2 (an extension and a
  content type of its own; the open row and the ignored test `dtls12_cid::rrc_for_dtls12_proves_a_new_address_without_the_application`).
  A caller that challenges the candidate itself should keep to the rule RFC 9853 section 5 gives for the DTLS 1.3 check, three
  times the octets received from it (an anti-amplification measure, not an RFC 9146 rule).
* **The CID is not a secret.** It is on the wire, so `Debug` of the configs may show it; the keys behind the records stay redacted.
* **No change to the dual-stack engines** (`dtls_dual`): the combined hello is built there; the DTLS 1.3 `connection_id` it may
  carry is not an offer for DTLS 1.2, and the DTLS 1.2 engine it hands the association to is started without one
  (`dtls::Client::continue_after_client_hello` offers nothing; a `dtls_server::Server` inside `dtls_dual::Server` answers if
  its own `Config::connection_id` says so).

## Not built

* **Section 5.2, encrypt-then-MAC with the CID.** The record layer has no encrypt-then-MAC (RFC 7366) at all, so there is
  nothing to bind the CID to. Ignored test `dtls12_cid::the_cid_mac_of_section_5_2_for_encrypt_then_mac_cbc`.
* **CBC suites in the engines.** The DTLS 1.2 engines offer and accept AEAD suites only (existing rule, `docs/notes/dtls.md`). The
  CBC MAC of section 5.1 is built in the record layer and tested there with keys built by hand
  (`dtls12_cid::the_cbc_mac_of_section_5_1_covers_the_cid_and_the_inner_plaintext`), and no engine reaches it.
* **Resumption and renegotiation with a new CID** (paragraph 8 of section 3: negotiated afresh): the DTLS 1.2 engines have neither.
* **RFC 9853 for DTLS 1.2** (above).

## Evidence

There is no third-party DTLS 1.2 peer with RFC 9146 in the development set, so no interoperability is claimed. The evidence is the
crate's own client and server over the whole handshake (including the cookie exchange and a `ChangeCipherSpec` that shares a
datagram with the `Finished`), the record layer checked against additional data and a MAC written out in the test from the RFC's field
list with `cryptokit`'s AES-GCM, AES, CBC and HMAC and not through the record layer, hostile and truncated datagrams, and the table
driven with a client that moves between addresses. Layout errors that both ends share would not be caught by the crate's own roles
alone; the independent recomputation is what covers that. The mutation record is in `docs/notes/mutations-dtls12-cid.md`.
