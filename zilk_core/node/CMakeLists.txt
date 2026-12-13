# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
#
# Host-execution node. Built only when ZILK_HOST_EXEC is on; nothing under
# zilk_core/core or zilk_core/dev may depend on this directory
# (tools/lint/check_layering.sh enforces it).

include("${SILKWORM_MAIN_DIR}/cmake/common/targets.cmake")

# Added before the glob so silkworm_library skips it (the check keeps the baseline -march).
add_subdirectory(host_cpu)

silkworm_library(
  zilk_node
  PUBLIC silkworm_core silkworm_dev mdbx-static
)
target_link_libraries(zilk_node PRIVATE zilk_host_cpu zilk_precompile_cache)

target_compile_definitions(zilk_node PUBLIC HOST_EXEC)
# SYSTEM: mdbx.h trips the project's -Werror=sign-conversion. zilk_core/ is added
# after compiler_warnings.cmake, so unlike third_party/ it inherits the strict set.
target_include_directories(
  zilk_node SYSTEM PUBLIC "${SILKWORM_MAIN_DIR}/third_party/mdbx-go/mdbxdist"
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|aarch64|arm64)$")
  add_subdirectory(cli)
endif()
