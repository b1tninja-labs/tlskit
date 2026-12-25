# Mutation record: Connection IDs for DTLS 1.2

2026-12-19, branch `dtls12-cid`. Each mutant was applied to the source, `cargo test -p tlskit --no-fail-fast --test dtls12_cid
--test compliance_dtls12` was run, the failing tests were read, and the source was restored from a copy (compared with `cmp` after).
Sources, decisions and what is not built: `docs/notes/dtls12-cid.md`.

| # | Mutant | Killed by |
|---|---|---|
| M1 | the CID octets left out of the additional data (`Aad::Cid`) | `dtls12_cid::the_cid_is_in_the_record_header_and_in_the_additional_data`, `the_cbc_mac_of_section_5_1_covers_the_cid_and_the_inner_plaintext`, `an_inner_plaintext_that_is_all_padding_or_has_no_type_is_dropped` (each of them rebuilds the data from the RFC's field list) |
| M2 | `seq_num_placeholder` of 0x00 instead of 0xff | the same three |
| M3 | the receiver does not compare the CID of a `tls12_cid` record | `compliance_dtls12::connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records` (and, run on, the engines' wrong-CID test) |
| M4 | a protected record without the CID type accepted where a CID is expected | `dtls12_cid::the_receiver_enforces_the_record_format_in_each_epoch` |
| M5 | `received_newest_record` true for every record | `dtls12_cid::a_replayed_or_reordered_record_does_not_move_the_address` |
| M6 | the server never answers `connection_id` | `compliance_dtls12::connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records` and six tests of `tests/dtls12_cid.rs` |
| M7 | what the engine sends goes to the candidate address before it is proven | `dtls12_cid::an_address_change_is_refused_without_proof_and_accepted_with_it`, and the compliance test |
| M8 | the padding not looked for (the last octet taken as the real type) | `dtls12_cid::record_sizes_account_for_the_cid_the_type_and_the_padding`, `the_cbc_mac_of_section_5_1_covers_the_cid_and_the_inner_plaintext`, `the_cid_is_in_the_record_header_and_in_the_additional_data` |
| M9 | the client never hands the negotiated CIDs to its record layers | the compliance test, then seven tests of `tests/dtls12_cid.rs` |
| M10 | a `tls12_cid` record does not enter the replay window | `dtls12_cid::a_record_with_the_wrong_cid_or_none_is_dropped_silently_and_a_replay_with_it`, `a_replayed_or_reordered_record_does_not_move_the_address` |
| M11 | a record with another CID does not end the datagram | `dtls12_cid::the_receiver_enforces_the_record_format_in_each_epoch` |

One defect was found by the first run of the tests and not by a mutant: the server's receive side learned the CID only when the
epoch 1 keys were installed, which is after the `ChangeCipherSpec` that shares a datagram with the client's `Finished` was read, so
that `Finished` was framed as a record without a CID and dropped, and the handshake stalled. Both engines now hand the CIDs to the
record layers as soon as the hello that negotiates them was processed. Every test of `tests/dtls12_cid.rs` that runs a handshake
covers it.
