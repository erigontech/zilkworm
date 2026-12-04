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
  set(ZILK_ROLLUP_CHAIN_ID 10200 CACHE STRING "Chain id of the rollup leaf under test: 10200 (Chiado) or 100 (Gnosis)")
  set(ZILK_ROLLUP_FORK chiado CACHE STRING "Chain name (witness fork) of the rollup leaf under test")
  set(ZILK_ROLLUP_SAMPLE_BLOCK 24294613 CACHE STRING "Sample block the rollup leaf and negative tests run")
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

  set(ZILK_ZISK_LEAF_ELF "" CACHE FILEPATH "Rollup guest ELF (make z6m_guest_zisk_rollup) for rollup_zisk_leaf.test")
  set(ZILK_ZISK_LEAF_NATIVE_DIR "" CACHE PATH "Build dir configured with Z6M_ROLLUP=ON for rollup_zisk_leaf.test")
  set(ZILK_ZISK_LEAF_ZISKEMU "" CACHE STRING "ziskemu command or path for rollup_zisk_leaf.test")
  set(ZILK_ZISK_LEAF_DEFAULT_ELF "" CACHE FILEPATH "Non-rollup guest ELF the leaf must refuse (optional)")
  option(ZILK_ZISK_LEAF_REQUIRED "Fail rollup_zisk_leaf.test instead of skipping when inputs are missing" OFF)
  set(_leaf_required 0)
  if(ZILK_ZISK_LEAF_REQUIRED)
    set(_leaf_required 1)
  endif()
  add_test(NAME rollup_zisk_leaf.test COMMAND ${CMAKE_COMMAND} -E env "ZISKEMU=${ZILK_ZISK_LEAF_ZISKEMU}"
           "DEFAULT_ELF=${ZILK_ZISK_LEAF_DEFAULT_ELF}"
           sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/zisk_leaf_test.sh ${CMAKE_CURRENT_SOURCE_DIR}/z6m_zisk_leaf.sh
           "${ZILK_ZISK_LEAF_ELF}" "${ZILK_ZISK_LEAF_NATIVE_DIR}" "${ZILK_ROLLUP_SAMPLES_DIR}" ${ZILK_ROLLUP_SAMPLE_BLOCK}
           ${CMAKE_CURRENT_BINARY_DIR}/test_tmp/zisk_leaf ${_leaf_required} ${ZILK_ROLLUP_CHAIN_ID} ${ZILK_ROLLUP_FORK})
  set_tests_properties(rollup_zisk_leaf.test PROPERTIES SKIP_RETURN_CODE 77)
endif()
