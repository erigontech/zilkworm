# SPDX-License-Identifier: Apache-2.0
# Included from the top-level CMakeLists.txt when ZILK_ROLLUP_BACKEND=ON (host only).

add_library(zilk_rollup_leaf STATIC leaf_executor.cpp fake_headers.cpp)
target_include_directories(zilk_rollup_leaf PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(zilk_rollup_leaf PUBLIC zilk_rollup_backend nlohmann_json::nlohmann_json)

add_executable(z6m_fake_leaf fake_leaf.cpp)
target_link_libraries(z6m_fake_leaf PRIVATE zilk_rollup_leaf)

if(BUILD_TESTING)
  set(ZILK_ROLLUP_SAMPLES_DIR "" CACHE PATH
      "Directory of L4-style witness samples <n>/{block,raw_block,witness_raw,witness}.json for the rollup tests")
  add_executable(rollup_leaf.tests tests/leaf_test.cpp)
  target_link_libraries(rollup_leaf.tests PRIVATE zilk_rollup_leaf Catch2::Catch2WithMain)
  target_compile_definitions(
    rollup_leaf.tests
    PRIVATE ROLLUP_LEAF_SAMPLES="${ZILK_ROLLUP_SAMPLES_DIR}"
            ROLLUP_FAKE_LEAF="$<TARGET_FILE:z6m_fake_leaf>"
            ROLLUP_LEAF_TMP="${CMAKE_CURRENT_BINARY_DIR}/test_tmp"
  )
  add_dependencies(rollup_leaf.tests z6m_fake_leaf)
  add_test(NAME rollup_leaf.tests COMMAND rollup_leaf.tests)
endif()
