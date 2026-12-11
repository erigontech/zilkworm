# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Its own directory keeps it out of silkworm_core's source glob: evmone's precompiles call it, and
# evmone links it PRIVATE so the static link order resolves without a cycle.
if(NOT ZILK_BN254_MCL_ON)
  return()
endif()

add_library(zilk_bn254_mcl STATIC bn254_mcl.cpp)
target_include_directories(zilk_bn254_mcl PUBLIC "${SILKWORM_MAIN_DIR}")
target_link_libraries(zilk_bn254_mcl PRIVATE mcl)
target_compile_features(zilk_bn254_mcl PUBLIC cxx_std_23)
target_link_libraries(evmone PRIVATE zilk_bn254_mcl)
