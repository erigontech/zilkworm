# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Own directory, out of silkworm_core's glob: evmone's call_precompile calls it (linked PRIVATE, as blake2f_simd).
if(NOT ZILK_HOST_EXEC)
  return()
endif()

add_library(zilk_precompile_cache STATIC precompile_cache.cpp)
target_include_directories(zilk_precompile_cache PUBLIC "${SILKWORM_MAIN_DIR}")
target_compile_features(zilk_precompile_cache PUBLIC cxx_std_23)
target_link_libraries(evmone PRIVATE zilk_precompile_cache)
