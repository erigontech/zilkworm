# SPDX-License-Identifier: Apache-2.0
# Included from the top-level CMakeLists.txt when ZILK_ROLLUP_BACKEND=ON (host only).

set(ZILK_ROLLUP_SAMPLES_DIR "" CACHE PATH
    "Directory of L4-style witness samples <n>/{block,raw_block,witness_raw,witness}.json for rollup_driver.tests")

# Shared with the prove server, which needs no witness sources.
add_library(zilk_rollup_driver_common STATIC hardware.cpp guest_input.cpp)
target_include_directories(zilk_rollup_driver_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(zilk_rollup_driver_common PUBLIC zilk_rollup_backend nlohmann_json::nlohmann_json)

# http_client.cpp is compiled in directly: linking zilk_node would pull in the whole node (mdbx, engine API).
add_library(
  zilk_rollup_driver STATIC
  file_source.cpp
  dump_source.cpp
  node_source.cpp
  http_transport.cpp
  shaping.cpp
  witness_source.cpp
  ${CMAKE_SOURCE_DIR}/zilk_core/node/http_client.cpp
)
target_include_directories(zilk_rollup_driver PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(zilk_rollup_driver PUBLIC zilk_rollup_driver_common zilk_rollup_backend nlohmann_json::nlohmann_json)
if(APPLE)
  target_link_libraries(zilk_rollup_driver PUBLIC silkworm_dev silkworm_core silkworm_types_zz)
else()
  target_link_libraries(zilk_rollup_driver PUBLIC -Wl,--start-group silkworm_dev silkworm_core silkworm_types_zz -Wl,--end-group)
endif()
find_package(Threads REQUIRED)
target_link_libraries(zilk_rollup_driver PUBLIC Threads::Threads)

add_library(zilk_rollup_slice STATIC driver.cpp stage_report.cpp)
target_link_libraries(zilk_rollup_slice PUBLIC zilk_rollup_driver zilk_rollup_guest)

add_executable(z6m_rollup z6m_rollup.cpp)
target_link_libraries(z6m_rollup PRIVATE zilk_rollup_slice)

if(BUILD_TESTING)
  add_executable(rollup_driver.tests tests/driver_test.cpp tests/cli_test.cpp tests/node_source_test.cpp
                                     tests/hardware_test.cpp)
  target_link_libraries(rollup_driver.tests PRIVATE zilk_rollup_slice Catch2::Catch2WithMain)
  target_include_directories(rollup_driver.tests PRIVATE ${CMAKE_SOURCE_DIR}/rollup/backend/tests)
  add_dependencies(rollup_driver.tests z6m_fake_guest z6m_fake_zisk)
  target_compile_definitions(
    rollup_driver.tests
    PRIVATE ROLLUP_SAMPLES_DIR="${ZILK_ROLLUP_SAMPLES_DIR}"
            ROLLUP_FAKE_GUEST="$<TARGET_FILE:z6m_fake_guest>"
            ROLLUP_FAKE_ZISK="$<TARGET_FILE:z6m_fake_zisk>"
            ROLLUP_WITNESS_GENERATOR="${ZILK_ROLLUP_WITNESS_GENERATOR}"
            ROLLUP_DRIVER_TMP="${CMAKE_CURRENT_BINARY_DIR}/test_tmp"
  )
endif()
