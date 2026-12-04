# SPDX-License-Identifier: Apache-2.0
# Included from the top-level CMakeLists.txt when ZILK_ROLLUP_BACKEND=ON (host only).

set(ZILK_ROLLUP_WITNESS_GENERATOR "" CACHE FILEPATH
    "circom C++ witness generator of AggregatePublics (build with rollup/circuits/test/run_vectors.sh)")

add_library(
  zilk_rollup_backend STATIC
  airbender_backend.cpp
  airbender_resident.cpp
  circom_witness.cpp
  hex.cpp
  mock_backend.cpp
  proof_backend.cpp
  proof_store.cpp
  public_values.cpp
  range_plan.cpp
  remote_http.cpp
  remote_zisk_backend.cpp
  subprocess.cpp
  zisk_backend.cpp
  zisk_resident.cpp
  zstd_codec.cpp
)
target_include_directories(zilk_rollup_backend PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(zilk_rollup_backend PUBLIC evmone intx::intx nlohmann_json::nlohmann_json)

# AUTO: on when zstd.h and libzstd are found (libzstd-dev); ON requires them.
set(ZILK_ROLLUP_ZSTD AUTO CACHE STRING "zstd witness uploads: AUTO, ON or OFF")
set_property(CACHE ZILK_ROLLUP_ZSTD PROPERTY STRINGS AUTO ON OFF)
if(NOT ZILK_ROLLUP_ZSTD STREQUAL "OFF")
  find_path(ZSTD_INCLUDE_DIR zstd.h)
  find_library(ZSTD_LIBRARY NAMES zstd libzstd.so.1)
  if(ZSTD_INCLUDE_DIR AND ZSTD_LIBRARY)
    message(STATUS "rollup: zstd uploads on (${ZSTD_LIBRARY})")
    target_include_directories(zilk_rollup_backend PRIVATE ${ZSTD_INCLUDE_DIR})
    target_link_libraries(zilk_rollup_backend PUBLIC ${ZSTD_LIBRARY})
    target_compile_definitions(zilk_rollup_backend PRIVATE ZILK_ROLLUP_HAVE_ZSTD)
  elseif(ZILK_ROLLUP_ZSTD STREQUAL "ON")
    message(FATAL_ERROR "ZILK_ROLLUP_ZSTD=ON needs zstd.h and libzstd (set ZSTD_INCLUDE_DIR and ZSTD_LIBRARY)")
  else()
    message(STATUS "rollup: zstd uploads off (no zstd.h or libzstd; install libzstd-dev)")
  endif()
endif()

add_executable(z6m_rollup_backend cli.cpp)
target_link_libraries(z6m_rollup_backend PRIVATE zilk_rollup_backend)

if(BUILD_TESTING)
  set(ZILK_FAKE_ZISK_ZISKEMU "ziskemu" CACHE FILEPATH "Default executor of z6m_fake_zisk prove (env ZISKEMU overrides)")
  add_executable(z6m_fake_zisk fake_zisk.cpp)
  target_link_libraries(z6m_fake_zisk PRIVATE zilk_rollup_backend)
  target_compile_definitions(z6m_fake_zisk PRIVATE Z6M_FAKE_ZISK_ZISKEMU="${ZILK_FAKE_ZISK_ZISKEMU}")

  add_executable(rollup_backend.tests tests/airbender_backend_test.cpp tests/backend_test.cpp tests/fake_zisk_test.cpp tests/zisk_backend_test.cpp
                                      tests/remote_zisk_backend_test.cpp)
  target_link_libraries(rollup_backend.tests PRIVATE zilk_rollup_backend Catch2::Catch2WithMain)
  target_compile_definitions(
    rollup_backend.tests
    PRIVATE ROLLUP_VECTORS_PATH="${CMAKE_SOURCE_DIR}/rollup/vectors/public_values_v1.json"
            ROLLUP_VECTORS_PATH_GNOSIS="${CMAKE_SOURCE_DIR}/rollup/vectors/public_values_v1_gnosis.json"
            ROLLUP_WITNESS_GENERATOR="${ZILK_ROLLUP_WITNESS_GENERATOR}"
            ROLLUP_TEST_TMP="${CMAKE_CURRENT_BINARY_DIR}/test_store"
            ROLLUP_FAKE_ZISK="$<TARGET_FILE:z6m_fake_zisk>"
            ROLLUP_FAKE_AIRBENDER="${CMAKE_CURRENT_SOURCE_DIR}/tests/fake_airbender.sh"
  )
  add_dependencies(rollup_backend.tests z6m_fake_zisk)
endif()
