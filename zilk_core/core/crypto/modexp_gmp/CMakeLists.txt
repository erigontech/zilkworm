# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Startup check of the GMP MODEXP path; evmone links GMP itself (third_party/CMakeLists.txt).
if(NOT ZILK_MODEXP_GMP_ON)
  return()
endif()

add_library(zilk_modexp_gmp STATIC modexp_gmp.cpp)
target_include_directories(zilk_modexp_gmp PUBLIC "${SILKWORM_MAIN_DIR}")
target_compile_features(zilk_modexp_gmp PUBLIC cxx_std_23)
target_link_libraries(zilk_modexp_gmp PUBLIC evmone PRIVATE gmp)
