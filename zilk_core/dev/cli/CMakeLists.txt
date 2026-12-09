
# Copyright 2026 The Zilkworm Authors (modifications)
# Copyright 2025 The Original Silkworm Authors
# SPDX-License-Identifier: Apache-2.0


# witness_trie / witness_input now live in zilk_core/core/types_zz/
# (silkworm_types_zz, brought in transitively via silkworm_core), alongside
# flat_bundle. silkworm_types_zz picks them up via its directory glob
# (GLOB_RECURSE), the same way it does the other types_zz sources.
add_executable(state_transition "runner.cpp")
target_link_libraries(state_transition PRIVATE silkworm_dev)

# ld64 (Apple) resolves the silkworm_core<->types_zz archive cycle globally; --start-group is GNU-ld-only.
if(APPLE)
    set(ZILK_CLI_TRIE_LIBS silkworm_dev silkworm_core silkworm_types_zz)
else()
    set(ZILK_CLI_TRIE_LIBS -Wl,--start-group silkworm_dev silkworm_core silkworm_types_zz -Wl,--end-group)
endif()

add_executable(json_witness_to_flat_bundle "json_witness_to_flat_bundle.cpp")
target_link_libraries(json_witness_to_flat_bundle PRIVATE ${ZILK_CLI_TRIE_LIBS})

add_executable(mfbd_chain "mfbd_chain.cpp")

# Crypto microbenchmark: keccak (scalar + the shipped 4-way AVX2 batch), ecrecover,
# sha256, ripemd160, blake2f, modexp. Standalone; not part of any test run.
add_executable(crypto_bench "crypto_bench.cpp")
target_link_libraries(crypto_bench PRIVATE ${ZILK_CLI_TRIE_LIBS})

# One-shot converter: legacy unifiedBlockAndStateRlp → flatWitnessBundle.
add_executable(legacy_to_flat_bundle "legacy_to_flat_bundle.cpp")
target_link_libraries(legacy_to_flat_bundle PRIVATE ${ZILK_CLI_TRIE_LIBS})

# EEST JSON → MFBD-wrapped FlatBundle converter. Two modes:
#   emit         --json <PATH> --index <N>          single subtest → stdout
#   bulk-convert --input-dir <D> --output-dir <D>   parallel mirror tree
# Uses silkworm::trie::HashBuilder (twice, with cross-verify) to build per-
# account storage roots + the global state root, captures the produced
# MPT nodes into the node-store, and assembles via build_flat_bundle.
add_executable(eest_to_flat_bundle "eest_to_flat_bundle.cpp")
target_link_libraries(eest_to_flat_bundle PRIVATE ${ZILK_CLI_TRIE_LIBS})

# mphf_map_test.cpp is a TU of the zilkworm.tests target (top-level CMakeLists.txt).

# Soundness regression: a witness whose flat keys omit an existing account or slot
# makes the EVM read it as empty, and check_root must reject it (flag-off: the
# walk of the claim that the key is absent; with -DUSE_HASH_KEY=ON the read
# recovers it instead). Standalone executable, exit code = failure count.
add_executable(witness_hide_node_test "witness_hide_node_test.cpp")
target_link_libraries(witness_hide_node_test PRIVATE ${ZILK_CLI_TRIE_LIBS})
if(BUILD_TESTING)
    add_test(NAME witness_hide_node_test COMMAND witness_hide_node_test)
endif()

# Rollup0 golden execution fixtures (eez-association/provers testing/evm-golden); skipped without the directory.
if(Z6M_EEZ AND NOT Z6M_HASH_STATE)
    add_executable(eez_golden "eez_golden.cpp")
    target_link_libraries(eez_golden PRIVATE ${ZILK_CLI_TRIE_LIBS})
    set(EEZ_GOLDEN_DIR "" CACHE PATH "Directory holding execution.json of the Rollup0 golden fixtures")
    if(BUILD_TESTING)
        add_test(NAME eez_golden COMMAND eez_golden "${EEZ_GOLDEN_DIR}")
        set_tests_properties(eez_golden PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endif()

get_filename_component(Z6M_REPO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
# EEZ guest input builder and the statement unit test.
if(Z6M_EEZ AND NOT Z6M_HASH_STATE AND EXISTS "${Z6M_REPO_DIR}/rollup/driver/guest_input.cpp")
    # Host-only blob commitments and proofs.
    add_library(zilk_rollup_kzg STATIC "${Z6M_REPO_DIR}/rollup/kzg/blob_kzg.cpp")
    target_include_directories(zilk_rollup_kzg PUBLIC "${Z6M_REPO_DIR}")
    target_link_libraries(zilk_rollup_kzg PUBLIC silkworm_dev blst::blst)
    target_compile_definitions(zilk_rollup_kzg PRIVATE
        Z6M_KZG_SETUP_PATH="${Z6M_REPO_DIR}/rollup/kzg/g1_lagrange_4096.bin")
    add_executable(eez_input "eez_input.cpp" "${Z6M_REPO_DIR}/rollup/driver/guest_input.cpp")
    target_link_libraries(eez_input PRIVATE zilk_rollup_kzg ${ZILK_CLI_TRIE_LIBS})
    set(EEZ_KZG_VECTORS_DIR "" CACHE PATH "consensus-spec verify_blob_kzg_proof vector directory")
    add_executable(eez_blob_test "eez_blob_test.cpp")
    target_link_libraries(eez_blob_test PRIVATE zilk_rollup_kzg ${ZILK_CLI_TRIE_LIBS})
    target_compile_definitions(eez_blob_test PRIVATE
        EEZ_TESTDATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../eez/testdata" EEZ_KZG_VECTORS_DIR="${EEZ_KZG_VECTORS_DIR}")
    add_executable(eez_effects_test "eez_effects_test.cpp")
    target_link_libraries(eez_effects_test PRIVATE ${ZILK_CLI_TRIE_LIBS})
    target_compile_definitions(eez_effects_test PRIVATE EEZ_TESTDATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../eez/testdata")
    add_executable(eez_checkpoint_probe "eez_checkpoint_probe.cpp")
    target_link_libraries(eez_checkpoint_probe PRIVATE ${ZILK_CLI_TRIE_LIBS})
    add_executable(eez_statement_test "eez_statement_test.cpp")
    target_link_libraries(eez_statement_test PRIVATE ${ZILK_CLI_TRIE_LIBS})
    target_compile_definitions(eez_statement_test PRIVATE
        EEZ_TESTDATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../eez/testdata")
    if(BUILD_TESTING)
        add_test(NAME eez_statement_test COMMAND eez_statement_test)
        add_test(NAME eez_blob_test COMMAND eez_blob_test)
        ExternalProject_Get_Property(blst SOURCE_DIR)
        add_test(NAME eez_blob_limb32_check
                 COMMAND ${Z6M_REPO_DIR}/tools/scripts/eez_blob_limb32_check.sh ${Z6M_REPO_DIR} ${SOURCE_DIR}
                         ${CMAKE_CURRENT_BINARY_DIR}/eez_blob_limb32_check)
        add_test(NAME eez_effects_test COMMAND eez_effects_test)
        if(Z6M_ROLLUP)
            set(EEZ_GUEST_ELF "" CACHE FILEPATH "Rollup guest ELF; with it eez_guest_check also runs ziskemu")
            set(EEZ_GUEST_ZISKEMU "ziskemu" CACHE STRING "ziskemu command for eez_guest_check")
            set(EEZ_PROVERS_FIXTURES "" CACHE PATH "eez-prover-stateless tests/fixtures, for the extra eez_guest_check vectors")
            set(_eez_check_args "")
            if(EEZ_GUEST_ELF)
                list(APPEND _eez_check_args --elf "${EEZ_GUEST_ELF}" --ziskemu "${EEZ_GUEST_ZISKEMU}")
            endif()
            if(EEZ_PROVERS_FIXTURES)
                list(APPEND _eez_check_args --provers-fixtures "${EEZ_PROVERS_FIXTURES}")
            endif()
            list(APPEND _eez_check_args --devnet-fixtures ${CMAKE_CURRENT_SOURCE_DIR}/../eez/testdata)
            add_test(NAME eez_guest_check
                     COMMAND python3 ${Z6M_REPO_DIR}/tools/scripts/eez_guest_check.py
                             --native $<TARGET_FILE:state_transition> --eez-input $<TARGET_FILE:eez_input>
                             --fixture ${CMAKE_CURRENT_SOURCE_DIR}/../eez/testdata/window84
                             --oracle ${Z6M_REPO_DIR}/rollup/vectors/gen_eez_public_inputs_v1.py
                             --out-dir ${CMAKE_CURRENT_BINARY_DIR}/eez_guest_check ${_eez_check_args})
        endif()
    endif()
endif()

add_executable(public_values_v1_test "public_values_v1_test.cpp")
target_link_libraries(public_values_v1_test PRIVATE ${ZILK_CLI_TRIE_LIBS})
target_compile_definitions(public_values_v1_test PRIVATE
    Z6M_PUBLIC_VALUES_VECTOR="${Z6M_REPO_DIR}/rollup/vectors/public_values_v1.json"
    Z6M_PUBLIC_VALUES_VECTOR_GNOSIS="${Z6M_REPO_DIR}/rollup/vectors/public_values_v1_gnosis.json")
if(BUILD_TESTING)
    add_test(NAME public_values_v1_test COMMAND public_values_v1_test)
endif()

# Witness-binding negatives on real Chiado data, run through the native rollup runner.
if(Z6M_ROLLUP AND BUILD_TESTING)
    add_executable(witness_forge "witness_forge.cpp")
    target_link_libraries(witness_forge PRIVATE ${ZILK_CLI_TRIE_LIBS})
    set(ZILK_ROLLUP_SAMPLES_DIR "" CACHE PATH
        "Directory of L4-style witness samples <n>/{block,raw_block,witness_raw,witness}.json for the rollup tests")
    set(ZILK_ROLLUP_FORK chiado CACHE STRING "Chain name (witness fork) of the rollup guest under test")
    set(ZILK_ROLLUP_SAMPLE_BLOCK 24294613 CACHE STRING "Sample block the rollup guest and negative tests run")
    option(ZILK_ROLLUP_NEGATIVES_REQUIRED "Fail rollup_witness_negatives instead of skipping when inputs are missing" OFF)
    set(_neg_required 0)
    if(ZILK_ROLLUP_NEGATIVES_REQUIRED)
        set(_neg_required 1)
    endif()
    add_test(NAME rollup_witness_negatives
             COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/rollup_witness_negatives_test.sh
                     $<TARGET_FILE:state_transition> $<TARGET_FILE:json_witness_to_flat_bundle>
                     $<TARGET_FILE:witness_forge> "${ZILK_ROLLUP_SAMPLES_DIR}" ${ZILK_ROLLUP_SAMPLE_BLOCK}
                     ${CMAKE_CURRENT_BINARY_DIR}/rollup_negatives ${_neg_required} ${ZILK_ROLLUP_FORK})
    set_tests_properties(rollup_witness_negatives PROPERTIES SKIP_RETURN_CODE 77)

    set(ZILK_ROLLUP_OTHER_SAMPLES_DIR "" CACHE PATH "Witness samples of the other chain, for the mixed-chain multi-block case")
    set(ZILK_ROLLUP_OTHER_SAMPLE_BLOCK 24294613 CACHE STRING "Block of the other chain in the mixed-chain case")
    set(ZILK_ROLLUP_OTHER_FORK chiado CACHE STRING "Fork name of the other chain")
    set(ZILK_ROLLUP_MB_GUEST_ELF "" CACHE FILEPATH "Rollup guest ELF; with ZILK_ROLLUP_MB_ZISKEMU the multi-block test also runs the emulator")
    set(ZILK_ROLLUP_MB_ZISKEMU "" CACHE STRING "ziskemu command or path for rollup_multiblock")
    add_test(NAME rollup_multiblock
             COMMAND ${CMAKE_COMMAND} -E env "ZISK_GUEST=${Z6M_REPO_DIR}/rollup/guest/z6m_zisk_guest.sh"
                     "ZISK_ELF=${ZILK_ROLLUP_MB_GUEST_ELF}" "ZISKEMU=${ZILK_ROLLUP_MB_ZISKEMU}"
                     sh ${CMAKE_CURRENT_SOURCE_DIR}/rollup_multiblock_test.sh
                     $<TARGET_FILE:state_transition> $<TARGET_FILE:json_witness_to_flat_bundle>
                     $<TARGET_FILE:witness_forge> $<TARGET_FILE:mfbd_chain> "${ZILK_ROLLUP_SAMPLES_DIR}" ${ZILK_ROLLUP_SAMPLE_BLOCK}
                     ${CMAKE_CURRENT_BINARY_DIR}/rollup_multiblock ${_neg_required} ${ZILK_ROLLUP_FORK}
                     "${ZILK_ROLLUP_OTHER_SAMPLES_DIR}" ${ZILK_ROLLUP_OTHER_SAMPLE_BLOCK} ${ZILK_ROLLUP_OTHER_FORK})
    set_tests_properties(rollup_multiblock PROPERTIES SKIP_RETURN_CODE 77)
endif()

# file(GLOB STATE_TRANSITION_TESTS CONFIGURE_DEPENDS "state_transition_sample*.json")
# add_custom_command(
#   TARGET state_transition
#   POST_BUILD
#   COMMAND ${CMAKE_COMMAND} ARGS -E copy_if_different ${STATE_TRANSITION_TESTS} "${CMAKE_CURRENT_BINARY_DIR}"
# )

set(EEST_MFBD_DIR "" CACHE PATH "Directory of pre-converted MFBD EEST fixtures")
set(EEST_JSON_DIR "" CACHE PATH "Directory of raw EEST JSON fixtures")
if(EEST_MFBD_DIR OR EEST_JSON_DIR)
    if(NOT BUILD_TESTING)
        message(FATAL_ERROR "To enable state transition tests, please enable testing (e.g., -DBUILD_TESTING=ON)")
    endif()
endif()

# The EEST fixtures the runner is known to get wrong, see the list for why. Each is registered WILL_FAIL,
# so one that passes again fails ctest until it is taken off the list.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../eest-known-failures.txt" EEST_KNOWN_FAILURES REGEX "^[^#]")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/../eest-known-failures.txt")

function(_register_eest_tests label ext fixtures_dir)
    file(GLOB_RECURSE files CONFIGURE_DEPENDS "${fixtures_dir}/*.${ext}")
    foreach(path ${files})
        file(RELATIVE_PATH rel "${fixtures_dir}" "${path}")
        set(test_name "state_transition/${label}/${rel}")
        add_test(NAME "${test_name}" COMMAND $<TARGET_FILE:state_transition> "${path}")
        set_tests_properties("${test_name}" PROPERTIES SKIP_RETURN_CODE 2)
        # The list names fixtures by their JSON path under blockchain_tests/.
        string(REGEX REPLACE "^blockchain_tests/" "" fixture "${rel}")
        string(REGEX REPLACE "\\.${ext}$" ".json" fixture "${fixture}")
        # The list describes the DirectState runner, which runs a test's blocks on one witness in
        # place; the HashState arm rebuilds the state from each block's own witness.
        if(fixture IN_LIST EEST_KNOWN_FAILURES AND NOT Z6M_HASH_STATE)
            set_tests_properties("${test_name}" PROPERTIES WILL_FAIL TRUE)
        endif()
    endforeach()
endfunction()

if(EEST_MFBD_DIR)
    _register_eest_tests(mfbd mfbd "${EEST_MFBD_DIR}")
endif()
if(EEST_JSON_DIR)
    _register_eest_tests(json json "${EEST_JSON_DIR}")
endif()
