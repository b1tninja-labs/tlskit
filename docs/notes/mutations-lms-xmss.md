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
