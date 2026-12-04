# SPDX-License-Identifier: Apache-2.0
# Included from the top-level CMakeLists.txt when ZILK_ROLLUP_BACKEND=ON (host only).

set(ZILK_ROLLUP_WITNESS_GENERATOR "" CACHE FILEPATH
    "circom C++ witness generator of AggregatePublics (build with rollup/circuits/test/run_vectors.sh)")

add_library(
  zilk_rollup_backend STATIC
  circom_witness.cpp
  hex.cpp
  mock_backend.cpp
  proof_backend.cpp
  proof_store.cpp
  public_values.cpp
  zisk_backend.cpp
)
target_include_directories(zilk_rollup_backend PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(zilk_rollup_backend PUBLIC evmone intx::intx nlohmann_json::nlohmann_json)

add_executable(z6m_rollup_backend cli.cpp)
target_link_libraries(z6m_rollup_backend PRIVATE zilk_rollup_backend)

if(BUILD_TESTING)
  add_executable(rollup_backend.tests tests/backend_test.cpp)
  target_link_libraries(rollup_backend.tests PRIVATE zilk_rollup_backend Catch2::Catch2WithMain)
  target_compile_definitions(
    rollup_backend.tests
    PRIVATE ROLLUP_VECTORS_PATH="${CMAKE_SOURCE_DIR}/rollup/vectors/public_values_v1.json"
            ROLLUP_VECTORS_PATH_GNOSIS="${CMAKE_SOURCE_DIR}/rollup/vectors/public_values_v1_gnosis.json"
            ROLLUP_WITNESS_GENERATOR="${ZILK_ROLLUP_WITNESS_GENERATOR}"
            ROLLUP_TEST_TMP="${CMAKE_CURRENT_BINARY_DIR}/test_store"
  )
endif()
