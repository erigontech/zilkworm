# Copyright 2025 Modifications: The Zilkworm Authors

# Copyright 2026 The Zilkworm Authors (modifications)
# Copyright 2025 The Original Silkworm Authors
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.28)

# reduce the log verbosity of evmone/cmake/cable
if(NOT CMAKE_MESSAGE_LOG_LEVEL)
  set(CMAKE_MESSAGE_LOG_LEVEL_EMPTY YES)
  set(CMAKE_MESSAGE_LOG_LEVEL NOTICE)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/cmake/cable/bootstrap.cmake)
include(CableBuildType)
cable_set_build_type(DEFAULT Release CONFIGURATION_TYPES Release Debug)

# restore the log verbosity
if(CMAKE_MESSAGE_LOG_LEVEL_EMPTY)
  unset(CMAKE_MESSAGE_LOG_LEVEL)
endif()

if(NOT CMAKE_TOOLCHAIN_FILE)
  set(CMAKE_TOOLCHAIN_FILE
      ${CMAKE_CURRENT_SOURCE_DIR}/cmake/toolchain/cxx23.cmake
      CACHE FILEPATH "" FORCE
  )
  include("${CMAKE_TOOLCHAIN_FILE}")
endif()

project(zilkworm)
set(PROJECT_VERSION 0.1.0-alpha.8)

include(CTest)

string(REGEX MATCH "([0-9]+)\\.([0-9]+)\\.([0-9]+)" _ ${PROJECT_VERSION})
set(PROJECT_VERSION_MAJOR ${CMAKE_MATCH_1})
set(PROJECT_VERSION_MINOR ${CMAKE_MATCH_2})
set(PROJECT_VERSION_PATCH ${CMAKE_MATCH_3})

# The z6m version stamp: re-derived on every make (write-if-changed), so the node
# reports its own commit; see docs/host-exec/versioning.md.
include_directories("${CMAKE_BINARY_DIR}/generated")
add_custom_target(z6m_version ALL
  COMMAND ${CMAKE_COMMAND} -DVERSION_OUT=${CMAKE_BINARY_DIR}/generated
          -DPROJECT_VERSION=${PROJECT_VERSION}
          -DSRC_DIR=${CMAKE_CURRENT_SOURCE_DIR}
          -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/version_gen.cmake
  BYPRODUCTS "${CMAKE_BINARY_DIR}/generated/version_gen.h"
)

option(SILKWORM_CORE_USE_ABSEIL "Allow use of Abseil in Silkworm Core" OFF)
option(SILKWORM_CLANG_COVERAGE "Clang instrumentation for code coverage reports" OFF)
option(SILKWORM_CLANG_TIDY "Clang-Tidy linter" OFF)
option(SILKWORM_SANITIZE "Build instrumentation for sanitizers" OFF)
option(SILKWORM_FUZZER "Build instrumentation for fuzzers" OFF)
option(SILKWORM_FUZZER_SANITIZERS "CLang sanitizer options for fuzzers" OFF)
option(SILKWORM_USE_MIMALLOC "Enable using mimalloc for dynamic memory management" ON)
option(SILKWORM_ALLOW_UNUSED_VAR_WARNINGS "Turn unused variable errors into warnings" OFF)

# Compile-time selection of the trie fold's read-side state backend. OFF (default) =>
# ActiveState is DirectState and the build is byte/behaviour-identical to today. ON =>
# ActiveState is HashState (the SSZ/slib input path). Defines the Z6M_HASH_STATE macro
# for all targets created below (zilk_core, zilkworm.tests, ...); see active_state.hpp.
option(Z6M_HASH_STATE "Use the HashState (SSZ/slib) read-side state backend instead of DirectState" OFF)
if(Z6M_HASH_STATE)
  add_compile_definitions(Z6M_HASH_STATE)
endif()

# Host-execution / witness-generator node. HOST_EXEC changes the layout of
# DirectState, so it is attached PUBLIC to silkworm_core and silkworm_dev and
# propagates to every consumer. See temp/impl/14-build-and-ci.md.
option(ZILK_HOST_EXEC "Build the host-execution / witness-generator node path" OFF)
option(ZILK_NODE "Build the z6m_node binary (implies ZILK_HOST_EXEC)" OFF)
# Host node instruction set: v3 = AVX2/BMI2/FMA (default; node A has no AVX-512), v4 = AVX-512,
# native = the build machine, OFF = portable (see docs/host-exec/impl/14-build-and-ci.md).
# A cache string, so other targets (e.g. a library picking its own SIMD paths) can read it.
set(Z6M_HOST_MARCH "v3" CACHE STRING "Host node -march level: v3, v4, native or OFF")
set_property(CACHE Z6M_HOST_MARCH PROPERTY STRINGS v3 v4 native OFF)

if(ZILK_NODE AND NOT ZILK_HOST_EXEC)
  message(FATAL_ERROR "ZILK_NODE requires ZILK_HOST_EXEC=ON")
endif()
# The host path reads and records through DirectState; the HashState backend has no DB fallback.
if(ZILK_HOST_EXEC AND Z6M_HASH_STATE)
  message(FATAL_ERROR "ZILK_HOST_EXEC requires the DirectState backend (Z6M_HASH_STATE=OFF)")
endif()
if(ZILK_HOST_EXEC)
  message(STATUS "zilkworm: HOST_EXEC path ENABLED")
  # Directory-wide, not per-target. HOST_EXEC changes the layout of DirectState,
  # and *every* library that sees the header must agree -- silkworm_core,
  # silkworm_dev, silkworm_types_zz and zilk_node all do. Enumerating targets
  # here was tried first and immediately missed silkworm_types_zz, which holds a
  # DirectState by value inside FlatBundle; the mismatch showed up as heap
  # corruption in ~DirectState, exactly as predicted.
  add_compile_definitions(HOST_EXEC)
endif()

# Host build only: ecMul/ecPairing arithmetic on herumi/mcl (third_party/mcl); guest and
# non-x86-64 builds keep evmone's. Directory-wide so evmone and the tests see the same choice.
option(ZILK_BN254_MCL "Host build: BN254 precompiles on herumi/mcl (x86-64 Linux)" ON)
if(ZILK_HOST_EXEC AND ZILK_BN254_MCL AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(ZILK_BN254_MCL_ON ON)
  add_compile_definitions(ZILK_BN254_MCL)
else()
  set(ZILK_BN254_MCL_ON OFF)
endif()

# Host build: secp256k1 recovery (senders, ECRECOVER, EIP-7702) on bitcoin-core/libsecp256k1
# (third_party/secp256k1); OFF and guest builds use evmone's evmmax. Host builds link libsecp256k1
# either way (the tests sign with it).
option(ZILK_SECP256K1_LIBSECP "Host build: secp256k1 recovery on bitcoin-core/libsecp256k1" ON)
option(ZILK_SECP256K1_ASM "libsecp256k1: x86_64 field assembly (x86-64 only)" ON)
set(ZILK_SECP256K1_ECMULT_WINDOW 15 CACHE STRING "libsecp256k1 G table window w, 2..24 (2^(w+5) bytes)")
if(ZILK_HOST_EXEC AND ZILK_SECP256K1_LIBSECP)
  add_compile_definitions(ZILK_SECP256K1_LIBSECP)
endif()
# Host build only (x86-64 Linux): BLAKE2F on AVX2/SSE4.1 kernels; MODEXP on the native x86 kernels (GMP off by default).
option(ZILK_MODEXP_GMP "Host build: MODEXP on GMP 6.3.0 (LGPL-3.0+ or GPL-2.0+; static, fat)" OFF)
option(ZILK_BLAKE2F_FAST "Host build: BLAKE2F on AVX2/SSE4.1 kernels (runtime dispatch)" ON)
option(ZILK_MODEXP_X86 "Host build: MODEXP on evmone's MULX/ADX and AVX-512 IFMA kernels (runtime dispatch)" ON)
set(ZILK_MODEXP_GMP_ON OFF)
set(ZILK_BLAKE2F_FAST_ON OFF)
set(ZILK_MODEXP_X86_ON OFF)
if(NOT ZILK_MODEXP_X86)
  add_compile_definitions(EVMONE_MODEXP_NO_X86)
endif()
if(ZILK_HOST_EXEC AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  if(ZILK_MODEXP_X86)
    set(ZILK_MODEXP_X86_ON ON)
    add_compile_definitions(ZILK_MODEXP_X86)
  endif()
  if(ZILK_MODEXP_GMP)
    set(ZILK_MODEXP_GMP_ON ON)
    add_compile_definitions(ZILK_MODEXP_GMP EVMONE_PRECOMPILES_GMP=1)
  endif()
  if(ZILK_BLAKE2F_FAST)
    set(ZILK_BLAKE2F_FAST_ON ON)
    add_compile_definitions(ZILK_BLAKE2F_FAST)
  endif()
endif()

get_filename_component(SILKWORM_MAIN_DIR . ABSOLUTE)
set(SILKWORM_MAIN_SRC_DIR "${SILKWORM_MAIN_DIR}/zilk_core")

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/compiler_settings.cmake)

# Build-level, not target-level: it covers the whole host build, mcl's portable Fp and the
# evmone code around it included. Applies only to the ZILK_HOST_EXEC configuration; the guest
# build never sees it.
if(ZILK_HOST_EXEC AND NOT "${Z6M_HOST_MARCH}" STREQUAL "OFF")
  if("${Z6M_HOST_MARCH}" STREQUAL "v3")
    set(SILKWORM_HOST_MARCH_FLAG "-march=x86-64-v3")
  elseif("${Z6M_HOST_MARCH}" STREQUAL "v4")
    set(SILKWORM_HOST_MARCH_FLAG "-march=x86-64-v4")
  elseif("${Z6M_HOST_MARCH}" STREQUAL "native")
    set(SILKWORM_HOST_MARCH_FLAG "-march=native")
  else()
    message(FATAL_ERROR "Z6M_HOST_MARCH must be v3, v4, native or OFF (got '${Z6M_HOST_MARCH}')")
  endif()
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND NOT CMAKE_CROSSCOMPILING AND NOT AIRBENDER
     AND "${CMAKE_CXX_COMPILER_ID}" MATCHES "^(GNU|Clang|AppleClang)$")
    add_compile_options(${SILKWORM_HOST_MARCH_FLAG})
    # The startup CPU check reads this; native is not checkable (no macro).
    if("${Z6M_HOST_MARCH}" STREQUAL "v3")
      add_compile_definitions(Z6M_HOST_MARCH_LEVEL=3)
    elseif("${Z6M_HOST_MARCH}" STREQUAL "v4")
      add_compile_definitions(Z6M_HOST_MARCH_LEVEL=4)
    endif()
    message(STATUS "zilkworm: host node ${SILKWORM_HOST_MARCH_FLAG}")
  else()
    message(STATUS "zilkworm: host node ${SILKWORM_HOST_MARCH_FLAG} skipped (${CMAKE_SYSTEM_PROCESSOR}, ${CMAKE_CXX_COMPILER_ID})")
  endif()
endif()

add_subdirectory(third_party)

# Unit-test framework. Placed before compiler_warnings.cmake so Catch2
# builds without the project's -Werror set.
if(BUILD_TESTING)
  include(FetchContent)
  FetchContent_Declare(
    Catch2
    URL https://github.com/catchorg/Catch2/archive/refs/tags/v3.15.1.tar.gz
    URL_HASH SHA256=be23a52b85cf04cd9587612147a10b023d59ed9757fa1843cc99e615d6c0893c
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  )
  FetchContent_MakeAvailable(Catch2)
  list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/compiler_warnings.cmake)

if(SILKWORM_CLANG_TIDY)
  find_program(CLANG_TIDY clang-tidy PATHS "${CMAKE_BINARY_DIR}/tidy/bin" NO_CACHE REQUIRED)
  set(CMAKE_C_CLANG_TIDY "${CLANG_TIDY}")
  set(CMAKE_CXX_CLANG_TIDY "${CLANG_TIDY}")
endif()

add_subdirectory(zilk_core)

# Aggregate Catch2 unit-test target. New *_test.cpp files join its source
# list; each TEST_CASE is registered with ctest individually. Defined here
# (not in zilk_core/) so projects embedding zilk_core with BUILD_TESTING=ON
# but without Catch2 (qemu_runner) are unaffected.
if(BUILD_TESTING)
  # The Airbender guest's bump allocator defines the global operator new/delete and malloc, so it
  # cannot be linked into a host test: it would replace the allocator of the whole process. The
  # test compiles its text with those names mapped to guest_*, so it runs the guest file itself
  # (a change to it shows up here) without taking over the host's allocation.
  set(GUEST_ALLOCATOR_SRC ${CMAKE_CURRENT_SOURCE_DIR}/prover/guest_airbender/src/simple_allocator.cpp)
  set(GUEST_ALLOCATOR_TEST_SOURCES)
  if(EXISTS ${GUEST_ALLOCATOR_SRC})
    set(GUEST_ALLOCATOR_TEST_SRC ${CMAKE_CURRENT_BINARY_DIR}/guest_allocator_test/simple_allocator_renamed.cpp)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${GUEST_ALLOCATOR_SRC})
    file(READ ${GUEST_ALLOCATOR_SRC} guest_allocator_text)
    string(REPLACE "operator new[]" "guest_new_array" guest_allocator_text "${guest_allocator_text}")
    string(REPLACE "operator delete[]" "guest_delete_array" guest_allocator_text "${guest_allocator_text}")
    string(REPLACE "operator new" "guest_new" guest_allocator_text "${guest_allocator_text}")
    string(REPLACE "operator delete" "guest_delete" guest_allocator_text "${guest_allocator_text}")
    # The throwing operator new ends the run at finish_error when the heap is exhausted; the
    # guest's rv32 finish_error cannot run on the host, so the test build maps it to a throw.
    set(guest_allocator_prelude "#include <cerrno>\n#include <cstddef>\n#include <cstdint>\n#include <cstdlib>\n#include <new>\n#define GUEST_ALLOCATOR_HOST_TEST 1\n")
    foreach(name malloc free calloc realloc memalign aligned_alloc posix_memalign
                 _malloc_r _free_r _realloc_r _calloc_r _memalign_r)
      string(APPEND guest_allocator_prelude "#define ${name} guest_${name}\n")
    endforeach()
    # configure_file leaves the output alone when the content is unchanged, so no needless rebuilds.
    file(WRITE ${GUEST_ALLOCATOR_TEST_SRC}.in "${guest_allocator_prelude}${guest_allocator_text}")
    configure_file(${GUEST_ALLOCATOR_TEST_SRC}.in ${GUEST_ALLOCATOR_TEST_SRC} COPYONLY)
    set(GUEST_ALLOCATOR_TEST_SOURCES ${GUEST_ALLOCATOR_TEST_SRC} zilk_core/dev/cli/guest_allocator_test.cpp)
  endif()

  add_executable(zilkworm.tests
    ${GUEST_ALLOCATOR_TEST_SOURCES}
    zilk_core/core/execution/addmod_words_test.cpp
    zilk_core/core/execution/bn254_mul_test.cpp
    zilk_core/core/execution/ecc_proj_one_test.cpp
    zilk_core/core/execution/delegation_probe_test.cpp
    zilk_core/core/common_zz/data_byte_count_test.cpp
    zilk_core/core/execution/div_mod_frontend_test.cpp
    zilk_core/core/execution/precompile_ecrec_test.cpp
    zilk_core/core/execution/precompile_lookup_test.cpp
    zilk_core/core/execution/exp_pow2_base_test.cpp
    zilk_core/core/execution/kzg_pairing_test.cpp
    zilk_core/core/execution/mulmod_sparse_test.cpp
    zilk_core/core/execution/secp256k1_ecrecover_test.cpp
    zilk_core/core/protocol/intrinsic_gas_test.cpp
    zilk_core/core/chain/config_test.cpp
    zilk_core/core/rlp/decode_bounds_test.cpp
    zilk_core/core/types/receipt_logs_test.cpp
    zilk_core/core/types/max_gas_cost_test.cpp
    zilk_core/core/rlp/significant_bytes_test.cpp
    zilk_core/core/types/receipt_test.cpp
    zilk_core/core/types/transaction_rlp_view_test.cpp
    zilk_core/core/types/transaction_senders_test.cpp
    zilk_core/core/trie_zz/grid_mpt_delete_test.cpp
    zilk_core/core/trie_zz/grid_mpt_absent_read_test.cpp
    zilk_core/core/trie_zz/grid_mpt_fold_orphan_test.cpp
    zilk_core/core/trie_zz/grid_mpt_unfold_test.cpp
    zilk_core/core/trie_zz/encode_branch_patch_test.cpp
    zilk_core/core/trie_zz/grid_mpt_kprefix_test.cpp
    zilk_core/core/trie_zz/grid_mpt_capacity_test.cpp
    zilk_core/core/trie_zz/full_branch_hash_test.cpp
    zilk_core/core/trie_zz/grid_mpt_word_loads_test.cpp
    zilk_core/core/trie_zz/account_leaf_rlp_test.cpp
    zilk_core/core/common_zz/bytes_cmp_test.cpp
    zilk_core/core/state_zz/node_verify_test.cpp
    zilk_core/core/state_zz/block_hash_cache_test.cpp
    zilk_core/core/trie_zz/unfold_hash_copy_test.cpp
    zilk_core/dev/cli/mphf_map_test.cpp
    zilk_core/dev/cli/storage_host_path_test.cpp
    zilk_core/dev/cli/call_frame_result_test.cpp
    zilk_core/dev/cli/word_layout_test.cpp
    zilk_core/dev/cli/jumpdest_map_test.cpp
    zilk_core/dev/cli/jumpdest_single_bound_test.cpp
    zilk_core/dev/cli/lean_code_cache_test.cpp
    zilk_core/dev/cli/cmp_jumpi_fusion_test.cpp
    zilk_core/dev/cli/call_message_test.cpp
    zilk_core/dev/cli/mstore_grow_test.cpp
    zilk_core/dev/cli/memcheck_bounds_test.cpp
    zilk_core/dev/cli/underflow_bounds_test.cpp
    zilk_core/dev/cli/const_mask_and_fusion_test.cpp
    zilk_core/dev/cli/push1_alu_fusion_test.cpp
    zilk_core/dev/cli/sar_words_test.cpp
    zilk_core/dev/cli/shift_stack_words_test.cpp
    zilk_core/dev/cli/signextend_fusion_test.cpp
    zilk_core/dev/cli/env_push_log_test.cpp
    zilk_core/dev/cli/mem_builtins_test.cpp
    zilk_core/dev/cli/mem_builtins_host.cpp
    prover/guest_common/src/mem_builtins_test.cpp
    zilk_core/dev/cli/in_place_code_test.cpp
    zilk_core/dev/cli/flat_bundle_engine_test.cpp
    zilk_core/dev/cli/evmone_delegate_code_read_test.cpp
    zilk_core/dev/cli/hash_index_test.cpp
    zilk_core/core/common_zz/ssz_merkle_test.cpp
    zilk_core/dev/cli/hash_state_test.cpp
  )
  # These drive block execution over a DirectState witness; the flag-ON processor takes HashState.
  if(NOT Z6M_HASH_STATE)
    target_sources(zilkworm.tests PRIVATE
      zilk_core/dev/cli/code_store_seal_test.cpp
      zilk_core/dev/cli/code_store_stream_test.cpp
      zilk_core/dev/cli/code_store_verified_test.cpp
      zilk_core/dev/cli/direct_state_handle_test.cpp
      zilk_core/dev/cli/omitted_code_from_create_test.cpp
      zilk_core/dev/cli/state_transition_chain_test.cpp
      zilk_core/dev/cli/witness_binding_test.cpp
      zilk_core/dev/cli/witness_layout_test.cpp
      zilk_core/dev/cli/strict_diag_test.cpp
      zilk_core/dev/cli/addr_hash_orphan_test.cpp
      zilk_core/dev/cli/account_read_spoof_test.cpp
      zilk_core/dev/cli/account_read_honest_test.cpp
      zilk_core/dev/cli/delegation_clearing_storage_test.cpp
      zilk_core/dev/cli/code_store_collision_len_test.cpp
    )
  endif()
  # The guests' memcpy and friends (prover/guest_common/src/mem_builtins.cpp), built for the host with
  # the guests' code-generation flags: the loops must not be turned into the libc calls the file
  # replaces. The guests are built with -mstrict-align, where a misaligned word access traps but x86
  # runs it silently, so the alignment sanitizer stands in for it. Both test files build it at the
  # -O3 it always gets in the guests: its word loops depend on the order of their loads and stores,
  # which only an optimizer could get wrong.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set(MEM_BUILTINS_HOST_FLAGS -fno-builtin -fno-tree-loop-distribute-patterns -fsanitize=alignment
                                -fno-sanitize-recover=alignment
    )
    set_source_files_properties(
      zilk_core/dev/cli/mem_builtins_host.cpp prover/guest_common/src/mem_builtins_test.cpp
      PROPERTIES COMPILE_OPTIONS "${MEM_BUILTINS_HOST_FLAGS};-O3"
    )
    # The same for the calldata scans of data_byte_count.hpp, which load only aligned words.
    set_source_files_properties(
      zilk_core/core/common_zz/data_byte_count_test.cpp
      PROPERTIES COMPILE_OPTIONS "-fsanitize=alignment;-fno-sanitize-recover=alignment"
    )
    target_link_options(zilkworm.tests PRIVATE -fsanitize=alignment)
  endif()
  # Node tests exist only in the HOST_EXEC configuration.
  if(ZILK_HOST_EXEC)
    target_sources(zilkworm.tests PRIVATE
      zilk_core/node/absence_filter_test.cpp
      zilk_core/node/host_cpu_test.cpp
      zilk_core/node/keccak_memo_batch_test.cpp
      zilk_core/node/db_trace_test.cpp
      zilk_core/node/host_db_test.cpp
      zilk_core/node/prewake_test.cpp
      zilk_core/node/steady_sync_test.cpp
      zilk_core/node/warm_queue_test.cpp
      zilk_core/node/warm_join_meter_test.cpp
      zilk_core/node/warm_tool_test.cpp
      zilk_core/node/spec_chains_test.cpp
      zilk_core/node/host_differential_test.cpp
      zilk_core/node/chain_replay_test.cpp
      zilk_core/node/account_fold_test.cpp
      zilk_core/node/fold_parts_test.cpp
      zilk_core/node/trie_builder_test.cpp
      zilk_core/node/external_sort_test.cpp
      zilk_core/node/reorg_test.cpp
      zilk_core/node/snapshot_import_test.cpp
      zilk_core/node/state_diff_test.cpp
      zilk_core/node/witness_store_test.cpp
      zilk_core/node/bundle_assembler_test.cpp
      zilk_core/node/path_store_test.cpp
      zilk_core/node/leaf_stub_test.cpp
      zilk_core/node/root_mismatch_test.cpp
      zilk_core/node/extent_store_test.cpp
      zilk_core/node/write_coalescing_test.cpp
      zilk_core/node/shared_node_cache_test.cpp
      zilk_core/node/cache_policy_test.cpp
      zilk_core/node/cache_persist_test.cpp
      zilk_core/node/z6s_test.cpp
      zilk_core/node/checkpoint_api_test.cpp
      zilk_core/node/bal_test.cpp
      zilk_core/node/diff_saver_test.cpp
      zilk_core/node/bal_recorder_test.cpp
      zilk_core/node/checkpoint_test.cpp
      zilk_core/node/reconcile_test.cpp
      zilk_core/node/flat_cache_test.cpp
      zilk_core/node/jwt_test.cpp
      zilk_core/node/jwt_equiv_test.cpp
      zilk_core/node/http_server_test.cpp
      zilk_core/node/engine_api_test.cpp
      zilk_core/node/np_parse_bench_test.cpp
      zilk_core/node/np_scan_test.cpp
      zilk_core/node/engine_fork_test.cpp
      zilk_core/node/engine_fork_review_test.cpp
      zilk_core/node/cl_catchup_test.cpp
      zilk_core/node/catchup_batch_test.cpp
      zilk_core/node/memory_budget_test.cpp
      zilk_core/node/txpool_test.cpp
      zilk_core/node/front_overlap_test.cpp
      zilk_core/node/certain_prefetch_test.cpp
      zilk_core/node/read_meter_test.cpp
      zilk_core/node/spec_scout_test.cpp
      zilk_core/node/ancestor_cache_test.cpp
      zilk_core/node/reaper_test.cpp
      zilk_core/node/commit_runner_test.cpp
      zilk_core/node/fill_warm_test.cpp
      zilk_core/node/warm_recorder_test.cpp
      zilk_core/node/warm_refill_test.cpp
      zilk_core/node/print_test.cpp
      # Not a node test, but ReuseTable and the host backend port exist only in this configuration.
      zilk_core/core/execution/reuse_test.cpp
      # libsecp256k1 against evmmax: both backends exist only in the host build.
      zilk_core/core/crypto/ecdsa_test.cpp
      zilk_core/core/execution/shared_code_cache_test.cpp)
    # warm_tool_test runs the CLI itself; bake its path (cli/ exists only on some arches).
    if(TARGET z6m_warm)
      target_compile_definitions(zilkworm.tests PRIVATE Z6M_WARM_BIN="$<TARGET_FILE:z6m_warm>")
    endif()
  endif()
  # addr_hash_orphan_test drives StateTransition::run (silkworm_dev). ld64 resolves the
  # silkworm_core<->types_zz archive cycle globally; --start-group is GNU-ld-only.
  if(APPLE)
    set(ZILK_TEST_LIBS silkworm_dev silkworm_core silkworm_types_zz)
  else()
    set(ZILK_TEST_LIBS -Wl,--start-group silkworm_dev silkworm_core silkworm_types_zz -Wl,--end-group)
  endif()
  if(ZILK_HOST_EXEC)
    # secp256k1: ecdsa_test signs with it to make its inputs.
    list(APPEND ZILK_TEST_LIBS zilk_node secp256k1)
    if(TARGET z6m_node)
      target_compile_definitions(zilkworm.tests PRIVATE Z6M_NODE_BIN="$<TARGET_FILE:z6m_node>")
      add_dependencies(zilkworm.tests z6m_node)
    endif()
  endif()
  if(ZILK_BN254_MCL_ON)
    # mcl against evmone: the host build's BN254 backend exists only here.
    target_sources(zilkworm.tests PRIVATE zilk_core/core/crypto/bn254_mcl_test.cpp)
    list(APPEND ZILK_TEST_LIBS zilk_bn254_mcl mcl)
    if(TARGET z6m_node)
      target_compile_definitions(zilkworm.tests PRIVATE Z6M_NODE_BIN="$<TARGET_FILE:z6m_node>")
      add_dependencies(zilkworm.tests z6m_node)
    endif()
  endif()
  if(ZILK_MODEXP_GMP_ON)
    target_sources(zilkworm.tests PRIVATE zilk_core/core/crypto/modexp_gmp_test.cpp)
    list(APPEND ZILK_TEST_LIBS zilk_modexp_gmp)
  endif()
  if(ZILK_MODEXP_X86_ON)
    target_sources(zilkworm.tests PRIVATE zilk_core/core/crypto/modexp_x86_test.cpp)
    list(APPEND ZILK_TEST_LIBS zilk_modexp_native)
  endif()
  if(ZILK_BLAKE2F_FAST_ON)
    target_sources(zilkworm.tests PRIVATE zilk_core/core/crypto/blake2f_simd_test.cpp)
    list(APPEND ZILK_TEST_LIBS zilk_blake2f_simd)
  endif()
  if((ZILK_MODEXP_GMP_ON OR ZILK_BLAKE2F_FAST_ON OR ZILK_MODEXP_X86_ON) AND NOT ZILK_BN254_MCL_ON AND TARGET z6m_node)
    target_compile_definitions(zilkworm.tests PRIVATE Z6M_NODE_BIN="$<TARGET_FILE:z6m_node>")
    add_dependencies(zilkworm.tests z6m_node)
  endif()
  # kzg_pairing_test builds proofs and its reference pairing with blst.
  target_link_libraries(zilkworm.tests PRIVATE ${ZILK_TEST_LIBS} blst::blst Catch2::Catch2WithMain)
  # The Airbender guest's blst cyclotomic squaring only exists inside evmone's patch script. The
  # test extracts the script's text with Python and runs it on a host emulation of the BigInt
  # delegation, so it needs a host toolchain with Python.
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_Interpreter_FOUND AND NOT AIRBENDER AND NOT MSVC AND NOT CMAKE_CROSSCOMPILING)
    set(BLST_CYC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tests/blst_cyclotomic")
    set(BLST_CYC_PATCH_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/cmake/patch_blst_airbender.sh")
    set(BLST_CYC_GEN "${CMAKE_CURRENT_BINARY_DIR}/blst_cyclotomic_gen")
    add_custom_command(
      OUTPUT "${BLST_CYC_GEN}/base_block.inc" "${BLST_CYC_GEN}/cand_block.inc"
      COMMAND ${CMAKE_COMMAND} -E make_directory "${BLST_CYC_GEN}"
      COMMAND ${Python3_EXECUTABLE} -I "${BLST_CYC_DIR}/extract.py" "${BLST_CYC_PATCH_SCRIPT}" "${BLST_CYC_GEN}"
      DEPENDS "${BLST_CYC_PATCH_SCRIPT}" "${BLST_CYC_DIR}/extract.py"
      VERBATIM
    )
    add_library(blst_cyclotomic_diff STATIC "${BLST_CYC_DIR}/blst_cyclotomic_diff.c"
                                            "${BLST_CYC_GEN}/base_block.inc" "${BLST_CYC_GEN}/cand_block.inc")
    target_include_directories(blst_cyclotomic_diff PRIVATE "${BLST_CYC_DIR}" "${BLST_CYC_GEN}")
    # blst's C, not the repository's: the project's -Werror -pedantic set does not apply to it
    target_compile_options(blst_cyclotomic_diff PRIVATE -w -O2)
    target_sources(zilkworm.tests PRIVATE "${BLST_CYC_DIR}/blst_cyclotomic_test.cpp")
    target_include_directories(zilkworm.tests PRIVATE "${BLST_CYC_DIR}")
    target_link_libraries(zilkworm.tests PRIVATE blst_cyclotomic_diff)
  else()
    message(STATUS "blst cyclotomic differential test skipped (needs Python3 on a host build)")
  endif()
  # The Airbender guest's blst mul_mont_384 only exists inside evmone's patch script. The test
  # extracts the script's text with Python and runs it on a host emulation of the BigInt
  # delegation, so it needs a host toolchain with Python.
  if(Python3_Interpreter_FOUND AND NOT AIRBENDER AND NOT MSVC AND NOT CMAKE_CROSSCOMPILING)
    set(BLST_MONT384_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tests/blst_mont384")
    set(BLST_PATCH_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/cmake/patch_blst_airbender.sh")
    set(BLST_MONT384_GEN "${CMAKE_CURRENT_BINARY_DIR}/blst_mont384_gen")
    add_custom_command(
      OUTPUT "${BLST_MONT384_GEN}/cand_block.inc"
      COMMAND ${CMAKE_COMMAND} -E make_directory "${BLST_MONT384_GEN}"
      COMMAND ${Python3_EXECUTABLE} -I "${BLST_MONT384_DIR}/extract.py" "${BLST_PATCH_SCRIPT}" cand
              "${BLST_MONT384_GEN}/cand_block.inc"
      DEPENDS "${BLST_PATCH_SCRIPT}" "${BLST_MONT384_DIR}/extract.py"
      VERBATIM
    )
    add_library(blst_mont384_diff STATIC "${BLST_MONT384_DIR}/blst_mont384_diff.c"
                                         "${BLST_MONT384_GEN}/cand_block.inc")
    target_include_directories(blst_mont384_diff PRIVATE "${BLST_MONT384_DIR}" "${BLST_MONT384_GEN}")
    # blst's C, not the repository's: the project's -Werror -pedantic set does not apply to it
    target_compile_options(blst_mont384_diff PRIVATE -w -O2)
    target_sources(zilkworm.tests PRIVATE "${BLST_MONT384_DIR}/blst_mont384_test.cpp")
    target_include_directories(zilkworm.tests PRIVATE "${BLST_MONT384_DIR}")
    target_link_libraries(zilkworm.tests PRIVATE blst_mont384_diff)
  else()
    message(STATUS "blst mul_mont_384 differential test skipped (needs Python3 on a host build)")
  endif()
  include(Catch)
  catch_discover_tests(zilkworm.tests)
  # evmone's SP1 secp256k1 recovery, built on the host with -DSP1 over a software stand-in for the
  # SP1 syscalls that checks the preconditions of SP1's precompiles (tests/sp1_secp256k1). A
  # separate executable, since SP1 changes what evmone's sources compile to; without the rv32
  # paths' EVMONE_RV32_DISPATCH_TEST, which would build the Airbender ecrecover_batch() instead.
  # keccak.c is C and stays without SP1, which would make it issue the keccak syscall.
  if(NOT SP1 AND NOT SP1TURBO AND NOT AIRBENDER AND NOT MSVC AND NOT CMAKE_CROSSCOMPILING
     AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(SP1_SECP256K1_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tests/sp1_secp256k1")
    set(SP1_SECP256K1_EVMONE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/lib/evmone_precompiles")
    add_executable(sp1_secp256k1_test "${SP1_SECP256K1_DIR}/secp256k1_sp1_test.cpp"
                                      "${SP1_SECP256K1_EVMONE}/secp256k1.cpp" "${SP1_SECP256K1_EVMONE}/keccak.c")
    # evmone's own sources, not held to the project's warnings (as in its library target)
    set_source_files_properties("${SP1_SECP256K1_EVMONE}/secp256k1.cpp" "${SP1_SECP256K1_EVMONE}/keccak.c"
                                PROPERTIES COMPILE_OPTIONS -w)
    target_compile_definitions(sp1_secp256k1_test PRIVATE $<$<COMPILE_LANGUAGE:CXX>:SP1>)
    target_compile_options(sp1_secp256k1_test PRIVATE -UEVMONE_RV32_DISPATCH_TEST)
    target_include_directories(sp1_secp256k1_test BEFORE PRIVATE "${SP1_SECP256K1_DIR}/include")
    target_include_directories(sp1_secp256k1_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/lib")
    target_link_libraries(sp1_secp256k1_test PRIVATE intx::intx evmc::evmc_cpp Catch2::Catch2WithMain)
    catch_discover_tests(sp1_secp256k1_test)
    # CI builds only zilkworm.tests before running ctest.
    add_dependencies(zilkworm.tests sp1_secp256k1_test)
  endif()
  # evmone's host test of the Airbender blst patch is registered with ctest too; CI builds only
  # this target before running ctest.
  if(TARGET blst_airbender_patch_test)
    add_dependencies(zilkworm.tests blst_airbender_patch_test)
  endif()
  # So is witness_hide_node_test, a standalone executable (zilk_core/dev/cli): without this, ctest
  # reports it Not Run and the job fails.
  if(TARGET witness_hide_node_test)
    add_dependencies(zilkworm.tests witness_hide_node_test)
  endif()
endif()

# All unit tests target
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/common/get_all_targets.cmake)
get_all_targets(UNIT_TEST_TARGETS)
list(FILTER UNIT_TEST_TARGETS INCLUDE REGEX "_test$")
list(REMOVE_ITEM UNIT_TEST_TARGETS backend_kv_test benchmark_test sentry_client_test)
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
  # avoid fatal error C1002: compiler is out of heap space
  list(REMOVE_ITEM UNIT_TEST_TARGETS silkworm_rpcdaemon_test)
endif()
message(VERBOSE "UNIT_TEST_TARGETS: ${UNIT_TEST_TARGETS}")
add_custom_target(all_unit_tests DEPENDS ${UNIT_TEST_TARGETS})


include(GNUInstallDirs)        # <-- for CMAKE_INSTALL_INCLUDEDIR, LIBDIR, BINDIR …

install(
    DIRECTORY
    ${CMAKE_CURRENT_SOURCE_DIR}/zilk_core/core
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/zilk_core
)

install(
    DIRECTORY
    ${CMAKE_CURRENT_SOURCE_DIR}/zilk_core/dev
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/zilk_core
)

install(
    FILES
    ${CMAKE_CURRENT_SOURCE_DIR}/zilk_core/print.hpp
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/zilk_core
)

# Header-only transitive deps since this is fetched and qemu has split build required by zilk_core public headers
install(
    DIRECTORY
    ${CMAKE_BINARY_DIR}/_deps/nlohmann_json-src/include/nlohmann
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(
    DIRECTORY
    ${CMAKE_BINARY_DIR}/_deps/magic_enum-src/include/magic_enum
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
# GCC 13 raises a false -Wstringop-overread inside std::equal in this test file
# (zilkworm.tests does not build without it); the test only, nothing shipped.
# code_store_stream_test: the same false-positive family appears with -march=x86-64-v3.
if(BUILD_TESTING AND ZILK_HOST_EXEC)
  set_source_files_properties(zilk_core/node/extent_store_test.cpp PROPERTIES COMPILE_OPTIONS "-Wno-error=stringop-overread")
  set_source_files_properties(zilk_core/dev/cli/code_store_stream_test.cpp PROPERTIES COMPILE_OPTIONS "-Wno-error=stringop-overflow")
endif()
# The march check is its own target (zilk_core/node/host_cpu/) so it keeps the baseline -march
# and runs before any other TU's static initializer.
