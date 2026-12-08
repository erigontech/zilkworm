# SPDX-License-Identifier: Apache-2.0
# Included from the top-level CMakeLists.txt when ZILK_ROLLUP_BACKEND=ON (host only).

add_library(zilk_rollup_prover_service STATIC airbender_policy.cpp gpu_pool.cpp http.cpp prove_service.cpp)
target_include_directories(zilk_rollup_prover_service PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(zilk_rollup_prover_service PUBLIC zilk_rollup_driver_common zilk_rollup_guest zilk_rollup_backend
                                                        nlohmann_json::nlohmann_json)
find_package(Threads REQUIRED)
target_link_libraries(zilk_rollup_prover_service PUBLIC Threads::Threads)

add_executable(z6m_prove_server main.cpp)
target_link_libraries(z6m_prove_server PRIVATE zilk_rollup_prover_service)

if(BUILD_TESTING)
  add_executable(rollup_prove_server.tests tests/prove_server_test.cpp)
  target_link_libraries(rollup_prove_server.tests PRIVATE zilk_rollup_prover_service zilk_rollup_slice Catch2::Catch2WithMain)
  add_dependencies(rollup_prove_server.tests z6m_prove_server z6m_fake_guest z6m_fake_zisk)
  target_compile_definitions(
    rollup_prove_server.tests
    PRIVATE ROLLUP_SAMPLES_DIR="${ZILK_ROLLUP_SAMPLES_DIR}"
            ROLLUP_PROVE_SERVER="$<TARGET_FILE:z6m_prove_server>"
            ROLLUP_FAKE_GUEST="$<TARGET_FILE:z6m_fake_guest>"
            ROLLUP_FAKE_ZISK="$<TARGET_FILE:z6m_fake_zisk>"
            ROLLUP_FAKE_AIRBENDER="${CMAKE_SOURCE_DIR}/rollup/backend/tests/fake_airbender.sh"
            ROLLUP_SERVICE_TMP="${CMAKE_CURRENT_BINARY_DIR}/test_tmp"
  )
endif()
