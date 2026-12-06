# Mutation record: `mldsa` (2026-12-06)

One mutant at a time on `src/mldsa.rs` (and, for the last block, `src/sigverify.rs` and `src/auth.rs`), applied to a separate worktree at commit `46a2183`, the tests run with a 120 s cap, the file restored from git after each (`git diff` clean afterwards), by a script outside the repository (`D:	emp\claude\wt13\mldsa-toolsun_mutants.py`, mutants in `mutants.py`). The suite is `cargo test --lib mldsa::` (the unit tests of the module: arithmetic, the operation trace, the hint decoder, the bounds of an attempt) and `cargo test --test mldsa` (ACVP, Wycheproof, the API rules, `sigverify`), debug build (overflow checks on); the two mutants of the `wipe` and `Debug` rules also run `cargo test --test noleak`. A mutant that does not compile (a compile-time assertion of the constants) counts as killed by the build.

**115 mutants: 3 SURVIVED, 110 killed, 2 killed (does not compile).**

| # | Rule | Mutant | Result | Killed by (first three) | s |
|---|---|---|---|---|---|
| 1 | q | modulus q 8380417 -> 8380419 | killed (does not compile) | build | 1 |
| 2 | zeta | root 1753 -> 1757 | killed | mldsa::tests::zetas_follow_the_definition_and_appendix_b, mldsa::tests::ntt_multiplication_is_the_ring_product, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret | 6 |
| 3 | QINV | QINV -> QINV+2 | killed (does not compile) | build | 1 |
| 4 | d | dropped bits d 13 -> 12 | killed | mldsa::tests::power2round_matches_the_definition_for_every_input, mldsa::tests::parameter_sizes_are_table_2, mldsa::tests::verify_core_checks_both_lengths_itself | 6 |
| 5 | gamma2 | ML-DSA-65 gamma2 (q-1)/32 -> (q-1)/88 | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify | 7 |
| 6 | gamma2 | ML-DSA-44 gamma2 (q-1)/88 -> (q-1)/32 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 5 |
| 7 | gamma2 | ML-DSA-87 gamma2 (q-1)/32 -> (q-1)/88 | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify | 11 |
| 8 | beta | ML-DSA-44 beta 78 -> 77 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed | 8 |
| 9 | beta | ML-DSA-65 beta 196 -> 195 | killed | wycheproof_verify, acvp_siggen_fips204_expanded_keys, wycheproof_sign_seed_and_noseed | 8 |
| 10 | beta | ML-DSA-87 beta 120 -> 119 | killed | wycheproof_verify, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 7 |
| 11 | omega | ML-DSA-44 omega 80 -> 79 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_verify, wycheproof_sign_seed_and_noseed | 8 |
| 12 | omega | ML-DSA-65 omega 55 -> 54 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 21 |
| 13 | omega | ML-DSA-87 omega 75 -> 74 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 9 |
| 14 | tau | ML-DSA-44 tau 39 -> 38 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 5 |
| 15 | tau | ML-DSA-65 tau 49 -> 48 | killed | acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify, acvp_siggen_fips204_expanded_keys | 5 |
| 16 | tau | ML-DSA-87 tau 60 -> 59 | killed | acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify, acvp_siggen_fips204_expanded_keys | 7 |
| 17 | eta | ML-DSA-44 eta 2 -> 4 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_sign_seed_and_noseed, acvp_keygen_matches_for_every_parameter_set | 6 |
| 18 | eta | ML-DSA-65 eta 4 -> 2 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_keygen_matches_for_every_parameter_set | 5 |
| 19 | gamma1 | ML-DSA-44 gamma1 2^17 -> 2^19 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_verify, wycheproof_sign_seed_and_noseed | 5 |
| 20 | gamma1 | ML-DSA-65 gamma1 2^19 -> 2^17 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 21 | lambda | ML-DSA-65 c~ length 48 -> 32 | killed | mldsa::tests::parameter_sizes_are_table_2, acvp_sigver_accepts_and_refuses_as_expected, sizes_are_table_2_and_keys_and_signatures_have_them | 5 |
| 22 | lambda | ML-DSA-87 c~ length 64 -> 48 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 7 |
| 23 | (k,l) | ML-DSA-65 l 5 -> 4 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_keygen_matches_for_every_parameter_set | 5 |
| 24 | (k,l) | ML-DSA-87 k 8 -> 7 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 7 |
| 25 | OID | id-ml-dsa arc 19 -> 20 | killed | sizes_are_table_2_and_keys_and_signatures_have_them | 10 |
| 26 | Power2Round | rounding of the tie up instead of down | killed | mldsa::tests::power2round_matches_the_definition_for_every_input, acvp_keygen_matches_for_every_parameter_set, the_context_is_at_most_255_octets_and_is_part_of_the_signature | 5 |
| 27 | Decompose | gamma2=(q-1)/32 multiplier 1025 -> 1024 | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::decompose_matches_the_definition_for_every_input, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret | 7 |
| 28 | Decompose | gamma2=(q-1)/88 multiplier 11275 -> 11274 | killed | mldsa::tests::decompose_matches_the_definition_for_every_input, wycheproof_verify, acvp_sigver_accepts_and_refuses_as_expected | 5 |
| 29 | Decompose | the fold of 44 to 0 removed | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::decompose_matches_the_definition_for_every_input, every_modified_signature_octet_group_is_refused | 6 |
| 30 | Decompose | a0 not centred | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::decompose_matches_the_definition_for_every_input, mldsa::tests::verify_core_checks_both_lengths_itself | 7 |
| 31 | UseHint | r0 > 0 -> r0 >= 0 | killed | wycheproof_verify | 11 |
| 32 | UseHint | decrement without wrap | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 5 |
| 33 | MakeHint | sign of z flipped in the signer | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, every_modified_signature_octet_group_is_refused | 7 |
| 34 | hint count | omega check > -> >= | SURVIVED |  | 12 |
| 35 | hint count | omega check removed | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, wycheproof_sign_seed_and_noseed | 8 |
| 36 | norm check z | z bound gamma1 - beta -> gamma1 - beta + 1 | killed | wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 37 | norm check z | z check removed | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, the_context_is_at_most_255_octets_and_is_part_of_the_signature | 5 |
| 38 | norm check r0 | r0 bound gamma2 - beta -> + 1 | killed | acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 12 |
| 39 | norm check r0 | r0 check removed | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, acvp_siggen_fips204_expanded_keys, wycheproof_sign_seed_and_noseed | 7 |
| 40 | norm check ct0 | ct0 bound gamma2 -> gamma2 + 1 | SURVIVED |  | 12 |
| 41 | norm check ct0 | ct0 check removed | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, wycheproof_sign_seed_and_noseed | 10 |
| 42 | norm check z (verify) | verify z bound + 1 | killed | wycheproof_verify | 12 |
| 43 | norm check z (verify) | verify z check removed | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 12 |
| 44 | norm helper | norm_violation: >= to > | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys | 7 |
| 45 | SampleInBall | sign of the coefficient flipped | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys | 8 |
| 46 | SampleInBall | start of the loop N - tau -> N - tau + 1 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 47 | SampleInBall | rejection byte <= i -> < i | killed | wycheproof_verify, acvp_siggen_fips204_expanded_keys, wycheproof_sign_seed_and_noseed | 7 |
| 48 | SampleInBall | the swap c[i] = c[j] removed | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 7 |
| 49 | RejNTTPoly | top bit of the third octet kept | killed | acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed, wycheproof_verify | 11 |
| 50 | RejNTTPoly | accept z <= q | killed | wycheproof_verify, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 6 |
| 51 | CoeffFromHalfByte | eta=2 accept z < 16 | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_sign_seed_and_noseed, acvp_keygen_matches_for_every_parameter_set | 7 |
| 52 | CoeffFromHalfByte | eta=4 accept z < 10 | killed | acvp_keygen_matches_for_every_parameter_set, private_key_import_checks_everything_it_can, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 53 | CoeffFromHalfByte | eta=2 value 2 - (z mod 5) -> (z mod 5) - 2 | killed | wycheproof_sign_seed_and_noseed, acvp_keygen_matches_for_every_parameter_set, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 54 | ExpandA | column and row octets swapped | killed | wycheproof_sign_seed_and_noseed, acvp_keygen_matches_for_every_parameter_set, wycheproof_verify | 6 |
| 55 | ExpandS | index of s2 r + l -> r | killed | acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 6 |
| 56 | ExpandMask | counter kappa + r -> r | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, mldsa::tests::verify_core_checks_both_lengths_itself | 7 |
| 57 | ExpandMask | kappa += l -> += 1 | killed | wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 6 |
| 58 | ExpandMask | mask value gamma1 - bits -> bits | killed | wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 6 |
| 59 | KeyGen | domain separation: l octet dropped | killed | wycheproof_sign_seed_and_noseed, acvp_keygen_matches_for_every_parameter_set, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 6 |
| 60 | KeyGen | k and l swapped | killed | acvp_keygen_matches_for_every_parameter_set, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 6 |
| 61 | tr | tr = H(pk, 64) -> 32 octets absorbed | killed | private_key_import_checks_everything_it_can, acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed | 6 |
| 62 | mu | sign: tr not absorbed | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature, wycheproof_sign_seed_and_noseed, sign_and_verify_round_trip_deterministic_and_hedged | 5 |
| 63 | mu | verify: tr not absorbed | killed | wycheproof_verify, every_modified_signature_octet_group_is_refused, the_context_is_at_most_255_octets_and_is_part_of_the_signature | 10 |
| 64 | rho2 | rnd not absorbed in rho'' | killed | wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys, sign_and_verify_round_trip_deterministic_and_hedged | 6 |
| 65 | rho2 | K not absorbed in rho'' | killed | wycheproof_sign_seed_and_noseed, private_key_import_checks_everything_it_can, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 6 |
| 66 | c~ | commitment hash without mu | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, every_modified_signature_octet_group_is_refused | 4 |
| 67 | c~ | verify: commitment hash without mu | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 5 |
| 68 | context | pure domain octet 0 -> 1 | killed | external_mu_is_the_hash_of_tr_and_the_formatted_message, wycheproof_verify, wycheproof_sign_seed_and_noseed | 7 |
| 69 | context | pure: context length octet omitted | killed | external_mu_is_the_hash_of_tr_and_the_formatted_message, wycheproof_verify, wycheproof_sign_seed_and_noseed | 7 |
| 70 | context | context limit 255 -> 256 (pure) | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature, wycheproof_verify, wycheproof_sign_seed_and_noseed | 9 |
| 71 | context | context limit 255 -> 254 (pure) | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature, acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 10 |
| 72 | context | context limit 255 -> 256 (prehash) | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature | 9 |
| 73 | HashML-DSA | domain octet 1 -> 0 | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 10 |
| 74 | HashML-DSA | OID not included | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 11 |
| 75 | HashML-DSA | SHA-512 OID last arc 3 -> 4 | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, hash_ml_dsa_is_separate_from_pure_and_has_the_oids_of_the_registry | 10 |
| 76 | HashML-DSA | SHAKE128 output 32 -> 16 octets | killed | acvp_siggen_fips204_tr1_seed_and_expanded_keys, acvp_siggen_fips204_expanded_keys | 11 |
| 77 | HashML-DSA | SHAKE256 output 64 -> 32 octets | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 10 |
| 78 | deterministic | sign_deterministic rnd zero -> one | killed | external_mu_is_the_hash_of_tr_and_the_formatted_message, sign_and_verify_round_trip_deterministic_and_hedged, acvp_siggen_fips204_expanded_keys | 12 |
| 79 | length check | verify_core: signature length check removed | killed | mldsa::tests::verify_core_checks_both_lengths_itself, public_keys_of_the_wrong_length_are_refused, wycheproof_verify | 18 |
| 80 | length check | verify_core: public key length check removed | killed | mldsa::tests::verify_core_checks_both_lengths_itself | 12 |
| 81 | length check | PublicKey::from_bytes accepts any set length for _for | killed | public_keys_of_the_wrong_length_are_refused | 10 |
| 82 | length check | private key length check removed | killed | private_key_import_checks_everything_it_can, wycheproof_sign_seed_and_noseed | 7 |
| 83 | sizes | pk length 32 + 320k -> 32 + 320k + 1 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_verify, wycheproof_sign_seed_and_noseed | 5 |
| 84 | HintBitUnpack | count above omega allowed | SURVIVED |  | 10 |
| 85 | HintBitUnpack | decreasing check >= -> > | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21 | 10 |
| 86 | HintBitUnpack | leftover octets not checked | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21, wycheproof_verify | 10 |
| 87 | HintBitUnpack | count below index allowed | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21 | 10 |
| 88 | HintBitPack | count octet not stored | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21, mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 5 |
| 89 | SigEncode | z packed with b = gamma1 - 1 | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, every_modified_signature_octet_group_is_refused | 5 |
| 90 | w1Encode | w1 width 6 -> 5 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 91 | skEncode | t0 packed with b = 2^12 - 1 | killed | private_key_import_checks_everything_it_can, acvp_keygen_matches_for_every_parameter_set, the_rejection_loop_has_a_bound_that_returns_an_error | 7 |
| 92 | pkEncode | t1 width 10 -> 9 bits | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, mldsa::tests::verify_core_checks_both_lengths_itself, external_mu_is_the_hash_of_tr_and_the_formatted_message | 5 |
| 93 | Verify | t1 * 2^d: shift d -> d - 1 | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 5 |
| 94 | Verify | hint ignored (UseHint(0, .)) | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 4 |
| 95 | Verify | comparison of c~ ignored | killed | every_modified_signature_octet_group_is_refused, wycheproof_verify, acvp_sigver_accepts_and_refuses_as_expected | 10 |
| 96 | Verify | only the first octet of c~ compared | killed | wycheproof_verify, hash_ml_dsa_is_separate_from_pure_and_has_the_oids_of_the_registry | 10 |
| 97 | loop bound | bound ignored (max_attempts + 1000) | killed | the_rejection_loop_has_a_bound_that_returns_an_error | 11 |
| 98 | loop bound | MAX_SIGN_ATTEMPTS 1000 -> 500 | killed | the_rejection_loop_has_a_bound_that_returns_an_error | 10 |
| 99 | loop bound | rejection loop gives up with a signature-less Ok? (None never retried) | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 5 |
| 100 | import | range check of s1/s2 removed | killed | wycheproof_sign_seed_and_noseed | 7 |
| 101 | import | range bound eta + 1 -> eta + 2 | killed | wycheproof_sign_seed_and_noseed | 7 |
| 102 | import | t0 consistency not checked | killed | private_key_import_checks_everything_it_can | 9 |
| 103 | import | tr consistency not checked | killed | private_key_import_checks_everything_it_can | 10 |
| 104 | constant time | the ct0 and hint work skipped when z failed (early exit as in the spec text) | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret | 9 |
| 105 | constant time | norm check with an early return per coefficient | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret | 10 |
| 106 | wipe | Vector drop does not wipe | killed | mldsa::tests::wipe_zeroes_a_vector_and_a_vector_is_wiped_by_drop | 15 |
| 107 | Debug | MlDsaKey Debug prints the seed | killed | debug_prints_no_key_octet, no_secret_in_debug_or_error | 13 |
| 108 | Debug | MlDsaKey Debug prints K | killed | debug_prints_no_key_octet, no_secret_in_debug_or_error | 12 |
| 109 | sigverify | empty context -> one octet | killed | through_sigverify::a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 9 |
| 110 | sigverify | mldsa65 code point 0x0905 -> 0x0906 (collides with 87) | killed | through_sigverify::a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 11 |
| 111 | sigverify | mldsa44 maps to the 65 set | killed | through_sigverify::a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 9 |
| 112 | sigverify | allowed under TLS 1.2 | killed | through_sigverify::the_scheme_must_fit_the_version_and_the_key | 9 |
| 113 | sigverify | parameter set of the key not compared with the scheme | killed | through_sigverify::the_scheme_must_fit_the_version_and_the_key | 10 |
| 114 | sigverify | unknown key length not refused | killed | through_sigverify::the_scheme_must_fit_the_version_and_the_key | 12 |
| 115 | sigverify | code point constant mldsa87 0x0906 -> 0x0907 | killed | through_sigverify::the_scheme_code_points_are_the_iana_values, through_sigverify::a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 10 |

