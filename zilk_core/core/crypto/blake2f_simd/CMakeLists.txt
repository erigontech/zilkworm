# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Own directory, out of silkworm_core's glob: evmone's BLAKE2F calls it (linked PRIVATE, as bn254_mcl).
if(NOT ZILK_BLAKE2F_FAST_ON)
  return()
endif()

add_library(zilk_blake2f_simd STATIC blake2f_simd.cpp avx2.cpp sse41.cpp)
target_include_directories(zilk_blake2f_simd PUBLIC "${SILKWORM_MAIN_DIR}")
target_compile_features(zilk_blake2f_simd PUBLIC cxx_std_23)
# The vendored SSE macros (and GCC's intrinsic macros at -O0) use C casts.
set_source_files_properties(sse41.cpp avx2.cpp PROPERTIES COMPILE_OPTIONS -Wno-old-style-cast)
target_link_libraries(evmone PRIVATE zilk_blake2f_simd)
