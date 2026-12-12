# Copyright 2025 The Zilkworm Authors
# Copyright 2025 The Silkworm Authors
# SPDX-License-Identifier: Apache-2.0

# please keep the list sorted
# add_subdirectory(blst)

include(evmone/cmake/blst.cmake)

# intx is vendored inside the evmone (zvm1) submodule; no separate submodule.
set(INTX_INSTALL TRUE)
add_subdirectory(evmone/third_party/intx intx)



# add_subdirectory(evmone) # depends on intx
if(SP1TURBO)
  # FIXME: I'm not sure why this is not propagated from the top-level CMakeLists.txt.
  add_compile_definitions(-DSP1TURBO)
  include_directories(${CMAKE_SOURCE_DIR}/prover/guest_program/src/include)
endif()

if(SP1)
    add_compile_definitions(-DSP1)
    include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../prover/guest_hypercube/src/include)
endif()

# Its headers are a system directory: evmc::Host::to_context() casts the host to the opaque
# evmc_host_context, which -Wstrict-aliasing=1 (below) would flag in every file that includes it.
add_subdirectory(evmone/evmc SYSTEM)

add_library(
  evmone
  evmone/lib/evmone/advanced_analysis.cpp
  evmone/lib/evmone/advanced_analysis.hpp
  evmone/lib/evmone/advanced_execution.cpp
  evmone/lib/evmone/advanced_execution.hpp
  evmone/lib/evmone/advanced_instructions.cpp
  evmone/lib/evmone/baseline_analysis.cpp
  evmone/lib/evmone/baseline_execution.cpp
  evmone/lib/evmone/baseline_instruction_table.cpp
  evmone/lib/evmone/baseline_instruction_table.hpp
  evmone/lib/evmone/baseline.hpp
  evmone/lib/evmone/constants.hpp
  evmone/lib/evmone/create_address.cpp
  evmone/lib/evmone/create_address.hpp
  evmone/lib/evmone/delegation.cpp
  evmone/lib/evmone/delegation.hpp
  evmone/lib/evmone_precompiles/secp256r1.cpp
  evmone/lib/evmone/execution_state.hpp
  evmone/lib/evmone/instructions_calls.cpp
  evmone/lib/evmone/instructions_opcodes.hpp
  evmone/lib/evmone/instructions_storage.cpp
  evmone/lib/evmone/instructions_traits.hpp
  evmone/lib/evmone/instructions_xmacro.hpp
  evmone/lib/evmone/instructions.hpp
  evmone/lib/evmone/tracing.cpp
  evmone/lib/evmone/tracing.hpp
  evmone/lib/evmone/vm.cpp
  evmone/lib/evmone/vm.hpp
  evmone/lib/evmone_precompiles/keccak.c
  evmone/lib/evmone_precompiles/keccak4.cpp
  evmone/lib/evmone_precompiles/blake2b.cpp
  evmone/lib/evmone_precompiles/ripemd160.cpp
  evmone/lib/evmone_precompiles/sha256.cpp
  evmone/lib/evmone_precompiles/modexp.cpp
  evmone/lib/evmone_precompiles/modexp_x86.cpp
  evmone/lib/evmone_precompiles/mulmod.cpp
  evmone/lib/evmone_precompiles/kzg.cpp
  evmone/lib/evmone_precompiles/kzg_precomputed_lines.cpp
  evmone/lib/evmone_precompiles/bn254.cpp
  evmone/lib/evmone_precompiles/pairing/bn254/pairing.cpp
  evmone/lib/evmone_precompiles/secp256k1.cpp
  evmone/lib/evmone_precompiles/bls.cpp
  evmone/test/state/authorization.cpp
  evmone/test/state/bal.cpp
  evmone/test/state/host.cpp
  evmone/test/state/precompiles.cpp
  evmone/test/state/state.cpp
  evmone/test/state/system_contracts.cpp
)
set_source_files_properties(evmone/lib/evmone/vm.cpp PROPERTIES COMPILE_DEFINITIONS PROJECT_VERSION="0.11.0")
target_include_directories(
  evmone
  PUBLIC evmone/include evmone/lib
  INTERFACE .
  # evmone's own root: its state library includes headers as <test/state/...>.
  PRIVATE .. evmone
)
target_link_libraries(
  evmone
  PUBLIC evmc intx::intx blst::blst
)

# evmone's built-in tracers reference std::clog, pulling the standard library stream and
# locale machinery into the guest. Nothing in z6m enables a tracer, so compile them out.
target_compile_definitions(evmone PRIVATE EVMONE_TRACING=0)

if(MSVC)
  target_compile_options(evmone PRIVATE /EHsc /w)
else()
  target_compile_options(
    evmone
    PRIVATE -fno-exceptions
            # evmone uses vendor specific attributes without macro guards.
            # https://github.com/ethereum/evmone/blob/master/CMakeLists.txt#L62-L66
            $<$<CXX_COMPILER_ID:GNU>:-Wno-attributes>
            $<$<CXX_COMPILER_ID:Clang,AppleClang>:-Wno-unknown-attributes>
  )
endif()

# The rv32 paths of evmone and intx read and write the 32-bit words of uint256 values (whose words
# are uint64_t) and of other objects. Through plain uint32_t, GCC's type-based alias analysis takes
# those accesses not to touch the objects' own, and may drop the stores or move the loads past
# them: a profile-guided guest dropped the stores of a big-endian uint256 load that way. The words
# go through named may_alias types instead, and -Wstrict-aliasing=1 rejects any cast of a typed
# pointer to a word pointer that may not alias it, in the guest's paths and in the ones the native
# test build compiles with EVMONE_RV32_DISPATCH_TEST. It is active where strict aliasing is (-O2
# and up). It cannot see a cast from void*, a byte pointer or a struct of bytes (evmc's address and
# bytes32), nor a may_alias typedef lost to auto (deduction drops the attribute), so those still
# need care. The SP1 paths pass words to their syscalls through size_t pointers.
# -Werror=strict-aliasing also turns the warning on, at the default level 3, which misses these
# casts: the level has to come after it.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND NOT SP1 AND NOT SP1TURBO)
  target_compile_options(evmone PRIVATE -Werror=strict-aliasing -Wstrict-aliasing=1)
endif()

# blst.h gives blst's field elements and points uint64_t limbs, while libblst, built for the guest
# without assembly (__BLST_NO_ASM__), reads and writes the same objects as unsigned int limbs: two
# views that LTO merges and whose types never alias. bls.cpp and kzg.cpp copy blst objects in C++
# and pass them to blst functions, some of which only load (the is-infinity and is-one tests); GCC
# may drop such a copy as dead when one of those is its only reader, as reproducers built with the
# guest's compiler, flags and libblst show. The guest compiles correctly only because a call that
# GCC takes to read all memory always comes in between. Without strict aliasing for these two files
# (which turns the guard above off for them; they have no word casts), that no longer matters.
if(AIRBENDER)
  set_source_files_properties(
    evmone/lib/evmone_precompiles/bls.cpp evmone/lib/evmone_precompiles/kzg.cpp
    PROPERTIES COMPILE_OPTIONS -fno-strict-aliasing
  )
endif()

if(SILKWORM_CORE_USE_ABSEIL)
  # Propagate SILKWORM_CORE_USE_ABSEIL to allow using Silkworm's preferred FlatHashMap.
  find_package(absl REQUIRED)
  target_compile_definitions(evmone PRIVATE SILKWORM_CORE_USE_ABSEIL)
  target_link_libraries(evmone PRIVATE absl::flat_hash_map)
endif()

if(AIRBENDER)
  target_compile_definitions(evmone PRIVATE AIRBENDER)
  # The "advanced" option would keep the advanced interpreter and its instruction tables in the
  # guest image. The guest runs the baseline interpreter only, so compile the option out there;
  # host and native test builds keep it.
  target_compile_definitions(evmone PRIVATE EVMONE_ADVANCED=0)
  target_include_directories(evmone PRIVATE
    ${CMAKE_SOURCE_DIR}/prover/guest_airbender/src/include
    ${CMAKE_SOURCE_DIR}/zilk_core
  )
endif()

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/evmone/include
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/evmone/test/state
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/evmone/test
  FILES_MATCHING PATTERN "*.hpp"
)

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/evmone/lib/
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  FILES_MATCHING PATTERN "*.hpp"
)

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/evmone/lib/
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  FILES_MATCHING PATTERN "*.h"
)

# ---- libmdbx (host-execution node only) -----------------------------------
# Source: erigontech/mdbx-go, mdbxdist/ -- the amalgamated libmdbx distribution
# Erigon and Silkworm ship in production, pinned to the same revision Silkworm
# uses (aab789d, libmdbx 0.12.9.16). Chosen over upstream because the canonical
# repo has moved off GitHub and the remaining GitHub redirect now points at a
# third-party fork; this mirror is maintained inside the same ecosystem.
#
# Deliberately built here rather than under zilk_core/: third_party/ is added
# before compiler_warnings.cmake, so mdbx's C sources are not subjected to the
# project's -Werror -Wall -Wextra -pedantic set.
#
# Gated on ZILK_HOST_EXEC so the guest build never acquires the dependency
# (tools/lint/check_layering.sh enforces the other half of that rule).
if(ZILK_HOST_EXEC)
  set(MDBX_ENABLE_TESTS OFF)
  set(MDBX_BUILD_TOOLS OFF)
  set(MDBX_INSTALL_STATIC ON)
  set(MDBX_BUILD_SHARED_LIBRARY OFF)

  # mdbxdist/CMakeLists.txt is chatty at STATUS level.
  if(NOT CMAKE_MESSAGE_LOG_LEVEL)
    set(MDBX_LOG_LEVEL_EMPTY YES)
    set(CMAKE_MESSAGE_LOG_LEVEL NOTICE)
  endif()

  add_subdirectory(mdbx-go/mdbxdist)

  if(MDBX_LOG_LEVEL_EMPTY)
    unset(CMAKE_MESSAGE_LOG_LEVEL)
  endif()

  # Matches Silkworm's glue: mdbx's C++ header uses CONSTEXPR_ASSERT.
  target_compile_definitions(mdbx-static PUBLIC CONSTEXPR_ASSERT=assert)

  # mdbx performs deliberate unaligned loads on architectures that allow them,
  # which UBSAN's alignment check reports on every run. Silencing it here keeps
  # the sanitizer job actionable -- reports from mdbx would otherwise drown
  # anything our own code does. Scoped to this target only.
  if(CMAKE_CXX_FLAGS MATCHES "sanitize")
    target_compile_options(mdbx-static PRIVATE -fno-sanitize=alignment)
  endif()
endif()

# ---- bitcoin-core/libsecp256k1 (host build) -----------------------------------
# MIT, submodule pinned to v0.8.0. Our own static target over its 3 library sources (as upstream's
# src/CMakeLists.txt builds them): recovery module, x86_64 field asm, -O2 as upstream. The G table
# for window w is 2^(w+5) bytes; upstream ships it for w <= 15, larger ones are generated here by
# its precompute_ecmult tool (no network). Signing tables (86 KB) serve only the tests' signer.
if(ZILK_HOST_EXEC)
  set(SECP_DIR ${CMAKE_CURRENT_SOURCE_DIR}/secp256k1)
  set(SECP_W ${ZILK_SECP256K1_ECMULT_WINDOW})
  if(NOT SECP_W MATCHES "^([2-9]|1[0-9]|2[0-4])$")
    message(FATAL_ERROR "ZILK_SECP256K1_ECMULT_WINDOW=${SECP_W}: want 2..24")
  endif()
  set(SECP_DEFS ECMULT_WINDOW_SIZE=${SECP_W} COMB_BLOCKS=43 COMB_TEETH=6 ENABLE_MODULE_RECOVERY=1
                SECP256K1_NO_API_VISIBILITY_ATTRIBUTES)
  if(ZILK_SECP256K1_ASM AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    list(APPEND SECP_DEFS USE_ASM_X86_64=1)
  endif()
  set(SECP_TABLE ${SECP_DIR}/src/precomputed_ecmult.c)
  if(SECP_W GREATER 15)
    add_executable(secp256k1_precompute_ecmult ${SECP_DIR}/src/precompute_ecmult.c)
    target_compile_definitions(secp256k1_precompute_ecmult PRIVATE ${SECP_DEFS})
    target_compile_options(secp256k1_precompute_ecmult PRIVATE -w)
    set(SECP_GEN ${CMAKE_CURRENT_BINARY_DIR}/secp256k1-w${SECP_W})
    file(MAKE_DIRECTORY ${SECP_GEN}/src)
    # The tool writes src/precomputed_ecmult.c under its working directory.
    add_custom_command(OUTPUT ${SECP_GEN}/src/precomputed_ecmult.c
                       COMMAND secp256k1_precompute_ecmult
                       WORKING_DIRECTORY ${SECP_GEN}
                       DEPENDS secp256k1_precompute_ecmult VERBATIM)
    set(SECP_TABLE ${SECP_GEN}/src/precomputed_ecmult.c)
  endif()
  add_library(secp256k1 STATIC ${SECP_DIR}/src/secp256k1.c ${SECP_TABLE} ${SECP_DIR}/src/precomputed_ecmult_gen.c)
  target_compile_definitions(secp256k1 PRIVATE ${SECP_DEFS})
  target_include_directories(secp256k1 PRIVATE ${SECP_DIR}/src)
  target_include_directories(secp256k1 SYSTEM PUBLIC ${SECP_DIR}/include)
  target_compile_options(secp256k1 PRIVATE -O2 -w)
  set_target_properties(secp256k1 PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()

# ---- herumi/mcl (host build, x86-64 Linux; ZILK_BN254_MCL) -----------------
# BSD-3-Clause, submodule pinned to v4.46. The static library of mcl's own CMakeLists (mcl_st) for
# x86-64 Linux: fp.cpp + the generated asm, Xbyak JIT at init; no GMP, no shared library, no
# AVX-512 MSM kernel (MCL_MSM=0: unused by the precompiles). 256-bit Fp/Fr fit BN254.
if(ZILK_BN254_MCL_ON)
  enable_language(ASM)
  add_library(mcl STATIC mcl/src/fp.cpp mcl/src/asm/bint-x64-amd64.S mcl/src/asm/x86-64.S)
  target_include_directories(mcl SYSTEM PUBLIC mcl/include)
  target_compile_definitions(mcl PUBLIC MCL_FP_BIT=256 MCL_FR_BIT=256 MCL_USE_GRUMPKIN=0 MCL_MSM=0 MCL_USE_LLVM=1)
  target_compile_options(mcl PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3 -DNDEBUG -w>)
  set_target_properties(mcl PROPERTIES POSITION_INDEPENDENT_CODE ON)
  find_package(Threads REQUIRED)
  target_link_libraries(mcl PUBLIC Threads::Threads)
endif()

# ---- GMP 6.3.0 (host build, x86-64 Linux; ZILK_MODEXP_GMP) ----------------
# LGPL-3.0-or-later OR GPL-2.0-or-later (see docs/host-exec/sub20-newpayload.md for the static-link duties).
# Vendored release tarball gmp/gmp-6.3.0.tar.xz + .sig (Niels Möller, key 343C2FF0FBEE5EC2EDBEF399F3599FF828C67298),
# sha256 pinned; no network at build time. Static, PIC, --enable-fat: x86-64 asm picked at runtime per CPU.
if(ZILK_MODEXP_GMP_ON)
  include(ExternalProject)
  find_program(ZILK_M4 m4)
  if(NOT ZILK_M4)
    message(FATAL_ERROR "ZILK_MODEXP_GMP: GMP's build needs m4 (apt install m4, or -DZILK_M4=/path/to/m4), "
                        "or configure with -DZILK_MODEXP_GMP=OFF")
  endif()
  set(ZILK_GMP_TARBALL ${CMAKE_CURRENT_SOURCE_DIR}/gmp/gmp-6.3.0.tar.xz CACHE FILEPATH "GMP 6.3.0 release tarball")
  set(_gmp_prefix ${CMAKE_CURRENT_BINARY_DIR}/gmp)
  ExternalProject_Add(zilk_gmp
    URL ${ZILK_GMP_TARBALL}
    URL_HASH SHA256=a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    PREFIX ${_gmp_prefix}
    # 6.3.0's fat dispatch knows Intel models up to Kaby Lake and AMD up to zen3; later ones got
    # generic x86-64 code (~1.8x slower on Arrow Lake). Patch: unknown Intel by BMI2/ADX, family 0x1a = zen.
    PATCH_COMMAND patch -p1 -i ${CMAKE_CURRENT_SOURCE_DIR}/patches/gmp-6.3.0-fat-newer-x86.patch
    # gnu17: 6.3.0's configure probes are not valid C23 (GCC 15's default). Explicit CFLAGS (GMP's own
    # x86-64 choice): an inherited -march=native would put e.g. AVX-512 into the C code of a fat build.
    CONFIGURE_COMMAND <SOURCE_DIR>/configure --quiet --prefix=<INSTALL_DIR> --enable-fat --disable-shared
      --enable-static --with-pic ABI=64 "CC=${CMAKE_C_COMPILER} -std=gnu17"
      "CFLAGS=-O2 -pedantic -fomit-frame-pointer -m64" CPPFLAGS= LDFLAGS= M4=${ZILK_M4}
    BUILD_BYPRODUCTS ${_gmp_prefix}/lib/libgmp.a)
  file(MAKE_DIRECTORY ${_gmp_prefix}/include)
  add_library(gmp STATIC IMPORTED GLOBAL)
  set_target_properties(gmp PROPERTIES IMPORTED_LOCATION ${_gmp_prefix}/lib/libgmp.a
    INTERFACE_INCLUDE_DIRECTORIES ${_gmp_prefix}/include)
  add_dependencies(gmp zilk_gmp)
  target_sources(evmone PRIVATE evmone/test/state/precompiles_gmp.cpp)
  target_link_libraries(evmone PRIVATE gmp)
endif()

# EEST MFBD fixtures root. Populated by `make eest-mfbd-build` or by CI's cache + bulk-convert step.
set(EEST_MFBD_DIR "" CACHE PATH "EEST MFBD fixtures root")
