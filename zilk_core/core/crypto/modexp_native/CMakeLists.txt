# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Startup check of evmone's native x86 MODEXP kernels (host x86-64 Linux).
if(NOT ZILK_MODEXP_X86_ON)
  return()
endif()

add_library(zilk_modexp_native STATIC modexp_native.cpp)
target_include_directories(zilk_modexp_native PUBLIC "${SILKWORM_MAIN_DIR}")
target_compile_features(zilk_modexp_native PUBLIC cxx_std_23)
target_link_libraries(zilk_modexp_native PUBLIC evmone)
