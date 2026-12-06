# Mutation record: `lms` and `xmss` (2026-12-06)

One mutant at a time, applied to the source, `cargo test -p tlskit --test <file>` run with a 120 s cap, source restored. "Killed" names the tests that failed.
A test that cannot fail is not a test: every rule of the modules below has a mutant here, and a survivor is listed as one (and then fixed, or explained).

## `lms` verification (`src/lms.rs`, `tests/lms.rs`)

37 mutants. Three first survived and were fixed by sharper tests: `q > 2^h` instead of `>=` (every bad `q` is also rejected by the root mismatch, so only the
error text shows the check: the test asserts the error), the LMS/LM-OTS hash mismatch (the signature typecode check fired first: the test now mutates the key,
whose parse refuses it with that error), and the `absorb` of SHAKE truncating long inputs (no independent vector has a SHAKE message longer than 55 octets: the
test `every_lm_ots_parameter_set_verifies_what_an_independent_maker_signs_including_long_messages` signs 700-octet messages with a second implementation of
Algorithms 1 and 3 written in the test from `sha2` and `sha3`, for all 16 parameter sets). One mutant, `ls: 15 - v w`, did not compile (it overflows for `w = 8`
at compile time); `ls: 16 - v w + 1` stands in for it.

| Mutant | Result |
|---|---|
| D_PBLC 0x8080 -> 0x8081 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| D_MESG 0x8181 -> 0x8182 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| D_LEAF 0x8282 -> 0x8283 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| D_INTR 0x8383 -> 0x8384 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| typecode table: LMOTS_SHAKE_N32_W2 0x0A -> 0x0B | killed by parameter_tables_match_the_rfc_tables (18 s) |
| typecode table: LMS_SHAKE_M24_H10 0x15 -> 0x16 | killed by parameter_tables_match_the_rfc_tables (19 s) |
| typecode table: LMS_SHA256_M24_H5 hash SHA-256/192 -> SHA-256 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, parameter_tables_match_the_rfc_tables, parsed_public_keys_expose_their_parameter_sets_and_reencode, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (19 s) |
| p: u + v -> u + v - 1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, an_hss_chain_that_changes_the_hash_function_between_levels_is_refused, parameter_tables_match_the_rfc_tables, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (2 s) |
| checksum digit sum + 1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| checksum counts one digit fewer | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (18 s) |
| coef bit position (shift by w) | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (33 s) |
| coef byte index i*w/8 -> i/8 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (20 s) |
| chain runs to max-1 steps | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (21 s) |
| chain starts at a+1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (18 s) |
| chain index j encoded as u16 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (22 s) |
| node parity inverted | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| leaf node number without 2^h | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| ls shift: 16 - v w -> 16 - v w + 1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, parameter_tables_match_the_rfc_tables, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| interior hash uses node_num not parent | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (20 s) |
| path length h -> h-1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, an_hss_chain_that_changes_the_hash_function_between_levels_is_refused, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (3 s) |
| q bound > instead of >= | killed by structural_rules_refuse_what_the_standards_refuse (18 s) |
| LM-OTS typecode of signature not compared | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, structural_rules_refuse_what_the_standards_refuse (12 s) |
| LMS typecode of signature not compared | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, structural_rules_refuse_what_the_standards_refuse (19 s) |
| level count not compared with Nspk + 1 | killed by structural_rules_refuse_what_the_standards_refuse (19 s) |
| L above 8 accepted | killed by structural_rules_refuse_what_the_standards_refuse (19 s) |
| HSS chaining: every level verified under the top key | killed by rfc8554_appendix_f_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (18 s) |
| HSS: signed message is the next key without its last octet | killed by rfc8554_appendix_f_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| mixed hash functions across levels allowed | killed by an_hss_chain_that_changes_the_hash_function_between_levels_is_refused (18 s) |
| LMS/LM-OTS hash mismatch allowed | killed by structural_rules_refuse_what_the_standards_refuse (18 s) |
| trailing octets after the signature allowed | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, structural_rules_refuse_what_the_standards_refuse (9 s) |
| root compared on 1 octet only | killed by a_wrong_message_or_key_is_refused, hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic (5 s) |
| exact key length not required | killed by structural_rules_refuse_what_the_standards_refuse (18 s) |
| randomizer C taken from the wrong offset | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| message hash without q | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| OTS public key hash without q | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| chain hash i not hashed as u16 (u8) | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| SHAKE output taken from SHAKE128-like rate (absorb nothing for SHAKE) | killed by every_lm_ots_parameter_set_verifies_what_an_independent_maker_signs_including_long_messages (19 s) |

## `xmss` verification (`src/xmss.rs`, `tests/xmss.rs`), state at the verification commit

44 mutants, run against `tests/xmss.rs` alone. The third-party vectors (RFC 9802 Appendix B and C) are at leaf index 0, so the mutants that touch only a leaf index
above 0 survive until the signer's round trips exist (below, "after the signer"). Three padding mutants and the SHAKE output length survived the first run (no outside
vector uses SHA2-512, a 192-bit family or SHAKE) and are killed by `the_keyed_functions_match_a_direct_computation_for_every_family`, which compares every keyed function of every
family with a direct computation from the standards' text. One mutant is equivalent: `SHA-256/192 not truncated` (the 32 octets are produced but only the first 24 are ever read).

| Mutant | Result |
|---|---|
| identifier table: XMSS-SHA2_10_192 0x0D -> 0x0E | killed by parameter_tables_match_the_standards (7 s) |
| identifier table: XMSS-SHAKE_16_256 family SHAKE128 -> SHAKE256 | killed by parameter_tables_match_the_standards (7 s) |
| identifier table: XMSSMT-SHA2_60/6_256 d 6 -> 3 | killed by parameter_tables_match_the_standards, signature_sizes_match_the_rfc_8391_tables (6 s) |
| padding of the 192-bit families 4 -> 32 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (8 s) |
| padding of SHA2-512 64 -> 32 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (7 s) |
| checksum term w - 1 - d -> w - d | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| checksum shifted by 3 instead of 4 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| checksum digits in the wrong order | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| base_w nibbles swapped | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| chain starts one step late | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| chain hash address is the chain address word | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| chain key and mask: key uses mask word 1 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rand_hash: second mask word 2 -> 1 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rand_hash: right mask not applied | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| tweak F 0 -> 1 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| tweak H 1 -> 0 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| tweak H_msg 2 -> 7 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| tweak PRF 3 -> 8 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| address type OTS 0 -> 3 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| address type L-tree 1 -> 3 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| address type hash tree 2 -> 3 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (12 s) |
| ltree: the odd node is not carried up | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| ltree: height not incremented | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| ltree: tree index not set | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rootFromSig: parity inverted | killed by a_wrong_message_or_key_is_refused, hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split, structural_rules_refuse_what_the_standard_refuses, the_scheme_is_part_of_the_verification (2 s) |
| rootFromSig: parity taken from the wrong bit | SURVIVED at the verification commit: no vector at leaf index above 0 (6 s) |
| rootFromSig: tree height field not set | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rootFromSig: OTS address is not the leaf index | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, structural_rules_refuse_what_the_standard_refuses (5 s) |
| H_msg key: index as 4 octets in a zero field | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| H_msg key: root and r swapped | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| index beyond 2^h accepted | killed by structural_rules_refuse_what_the_standard_refuses (7 s) |
| signature length not exact | killed by structural_rules_refuse_what_the_standard_refuses (6 s) |
| public key length not exact | killed by structural_rules_refuse_what_the_standard_refuses (6 s) |
| XMSS^MT leaf index: layer 0 takes the tree bits | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| XMSS^MT tree index: not shifted | SURVIVED at the verification commit: no vector at leaf index above 0 (8 s) |
| XMSS^MT layer address not set | killed by rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| XMSS^MT tree address not set | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| XMSS^MT next layer keeps the message instead of the root | killed by rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| XMSS^MT next leaf: tree bits not masked | SURVIVED at the verification commit: no vector at leaf index above 0 (6 s) |
| XMSS^MT tree index not shifted for the next layer | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| final comparison on 1 octet | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic (5 s) |
| SHAKE finalisation with the wrong length (first run) | SURVIVED in the first run (no outside vector uses SHAKE); killed once the keyed-function test existed, see the two SHAKE rows below |
| identifier table: XMSSMT-SHAKE256_60/12_192 0x38 -> 0x39 | killed by parameter_tables_match_the_standards (7 s) |
| padding of SHAKE256/256 32 -> 4 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (8 s) |
| len2: floor(lg(len1 (w-1)) / 4) + 1 -> without + 1 | killed by parameter_tables_match_the_standards, rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, signature_sizes_match_the_rfc_8391_tables, streaming_verifier_equals_the_one_shot_for_every_split, structural_rules_refuse_what_the_standard_refuses (2 s) |
| SHAKE256 finalisation one octet short | killed by the_keyed_functions_match_a_direct_computation_for_every_family (7 s) |
| SHAKE128 finalisation one octet short | killed by the_keyed_functions_match_a_direct_computation_for_every_family (7 s) |
| SHA-256/192 not truncated | equivalent mutant: the engine then produces 32 octets and only the first 24 are ever read (6 s) |
