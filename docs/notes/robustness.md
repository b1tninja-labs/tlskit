# Robustness: panic freedom and fail-closed sweeps

Branch `robustness`. File: `tests/robustness.rs` (rows `robustness::decoders_survive_corruption` and
`robustness::engines_survive_corruption`, M8). No dependency: a xorshift64* PRNG in the test, `catch_unwind` around every call,
a per-input time limit (20 s debug, 5 s release).

## Sources read

Protocol facts only through `primarysource`; search hits only (sections not read in full):

- RFC 9846 §5.1 paragraph 3 (cite: `RFC 9846§5.1¶3`): implementations MUST verify that messages preceding a key change align with
  a record boundary. Basis of the known-defect row.
- RFC 9846 Appendix E paragraph 3 (cite: `RFC 9846§Appendix E¶3`): `legacy_record_version` MUST be ignored.
- RFC 5246 §E.1 paragraph 9 (cite: `RFC 5246§E.1¶9`, status OBSOLETE): a server accepts any {03,XX} record version in a
  ClientHello. Nothing found that says a TLS 1.2 client must ignore the minor octet of later plaintext records: the crate
  ignores it (unverified policy, owner decision if stricter checking is wanted).
- Not read: everything else; the sweeps assert crate-internal documented bounds, not protocol rules.

## What is swept

Decoders (seeds from the crate's encoders and the scripted servers): `wire::Reader`/`Writer`, `tls12_msg` decoders and the
ClientHello encoder, `HandshakeBuffer`, `tls13::MessageBuffer`, TLS and DTLS header parsers, `Tls12Receiver` (all 14 suites,
plaintext too), `Tls13Receiver` (3 suites), `DtlsReceiver` (replay: a datagram accepted twice, a window moving on a failed
record), `ReplayWindow`, `dtls_frag` (bounds after every fragment, fragment/reassemble round trip), `dtls_cookie`, `resume`
(NST, Ticket12, offered PSKs round trip, extreme clocks), `exporter`, `sigverify` (all 65 536 scheme codes, hostile keys),
`rsa`, `ecdsa` (DER strictness), `p256`/`p384` (a corrupted point is never accepted), `x25519` (low order points),
`bignum`, AEAD/KDF/CBC padding primitives.
Mutations: truncate at every length, flip every bit, 0x00/0xff at every octet, insert/delete an octet everywhere, 16 and 24 bit
windows forced to 0x0000/0xffff/0xffffff/0x8000, swapped words, duplicated ranges, appended octets, several-at-once, then random
strings of length 0..4096 and seed prefixes plus noise.

Engines (TLS 1.2 `Handshake` and `Client`, TLS 1.3 `Handshake` and `Client`): the valid flight is replayed from a script, then
each message is byte-mutated and the message list is mutated structurally (delete, duplicate, reorder, insert, stop early, append,
random sequences). Invariants: after an error every call errors and the engine is closed; at most one fatal alert; no
`Established`/`Complete`/`HandshakeComplete` after a failure; TLS 1.3 secrets are gone; no action after the alert; a corrupted
flight never reaches Established (the accepted prefix must equal the genuine flight; stream form modulo the record version octets);
the client queues no output after its first error. DTLS engine and servers: open rows (stubs).

## Sizes

Debug `cargo test`: spread sample, about 40 s wall for the engines (the longest). Release, or `TLSKIT_ROBUSTNESS=full`: every
position and 100 000 random inputs per entry point (about 95 s in release). No test is `#[ignore]`d for speed because
`tests/roadmap_rows.rs` allows an ignored test only as the first test of an open row.
Memory: bounded through public accessors; `unsafe` is forbidden so no counting allocator.

## Findings

1. `RsaPublicKey::verify_pss` panicked (debug: overflow; release: wrapped, then out of range index) for a huge `salt_len`
   (`hlen + salt_len + 2`). Fixed in `src/rsa.rs` line 258 with saturating adds (error, not panic). Not peer-reachable (the caller
   passes the salt length); regression in `public_key_code_survives_hostile_input`.
2. `tls13::Client` queues `Event::HandshakeComplete` in the call that fails because a partial handshake message is buffered at the
   final key change (`src/tls13_client.rs` `pump`: `SetReadKeys` sets `dead`, the following `Complete` action still pushes the event).
   Reproducer `client13_reports_complete_after_a_failed_key_change`, open row. One-line fix: skip `Action::Complete` when `self.dead`.
   Not fixed here (file owned by another agent).
3. Observations, not defects: `tls13::MessageBuffer::push` has no cap of its own (its `next_message` refuses a header over 256 KiB, the
   engines use the capped `HandshakeBuffer`); `Uint::mod_exp_secret` always runs the modulus width (about 26 s debug at 16 384 bits,
   caller-controlled); a HelloRequest (ignored, not hashed) may be smuggled anywhere in a TLS 1.2 flight by design.

## Mutation checks of the harness (each reverted)

- panic planted in `tls12_msg::decode_server_hello` for a 90 octet body: caught as `[append] PANIC ... on 90 octets`;
- `tls13::Handshake::fail` no longer clearing secrets: caught (`a failed engine still holds secrets`);
- `tls12::Handshake::guarded` no longer refusing a closed engine: caught (`6 alerts queued`);
- `tls13::Client::handle_input` no longer refusing after death: caught (`input accepted after a failure`);
- `verify_pss` fix reverted: caught by the sweep (overflow) before the explicit regression was added.
Self test `harness_catches_a_planted_panic` covers the sweep, the time limit and the fail-closed driver.
