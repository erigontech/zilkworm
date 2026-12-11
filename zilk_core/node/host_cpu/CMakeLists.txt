# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
#
# The startup CPU check, in its own target so it is compiled at the baseline even when
# the rest of the host build asks for -march=x86-64-v3/v4.

add_library(zilk_host_cpu host_cpu.cpp)
target_include_directories(zilk_host_cpu PUBLIC "${SILKWORM_MAIN_DIR}")
# Last -march wins; only x86 builds get one at all (MSVC never does).
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND NOT MSVC)
  target_compile_options(zilk_host_cpu PRIVATE -march=x86-64)
endif()
