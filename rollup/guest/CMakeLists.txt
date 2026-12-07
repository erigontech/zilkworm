# SPDX-License-Identifier: Apache-2.0
# Included from the top-level CMakeLists.txt when ZILK_ROLLUP_BACKEND=ON (host only).

add_library(zilk_rollup_guest STATIC guest_executor.cpp fake_headers.cpp)
target_include_directories(zilk_rollup_guest PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(zilk_rollup_guest PUBLIC zilk_rollup_backend nlohmann_json::nlohmann_json)

add_executable(z6m_fake_guest fake_guest.cpp)
target_link_libraries(z6m_fake_guest PRIVATE zilk_rollup_guest)

if(BUILD_TESTING)
  set(ZILK_ROLLUP_SAMPLES_DIR "" CACHE PATH
      "Directory of L4-style witness samples <n>/{block,raw_block,witness_raw,witness}.json for the rollup tests")
  set(ZILK_ROLLUP_CHAIN_ID 10200 CACHE STRING "Chain id of the rollup guest under test: 10200 (Chiado) or 100 (Gnosis)")
  set(ZILK_ROLLUP_FORK chiado CACHE STRING "Chain name (witness fork) of the rollup guest under test")
  set(ZILK_ROLLUP_SAMPLE_BLOCK 24294613 CACHE STRING "Sample block the rollup guest and negative tests run")
  add_executable(rollup_guest.tests tests/guest_test.cpp)
  target_link_libraries(rollup_guest.tests PRIVATE zilk_rollup_guest Catch2::Catch2WithMain)
  target_compile_definitions(
    rollup_guest.tests
    PRIVATE ROLLUP_GUEST_SAMPLES="${ZILK_ROLLUP_SAMPLES_DIR}"
            ROLLUP_FAKE_GUEST="$<TARGET_FILE:z6m_fake_guest>"
            ROLLUP_GUEST_TMP="${CMAKE_CURRENT_BINARY_DIR}/test_tmp"
  )
  add_dependencies(rollup_guest.tests z6m_fake_guest)
  add_test(NAME rollup_guest.tests COMMAND rollup_guest.tests)

  set(ZILK_ZISK_GUEST_ELF "" CACHE FILEPATH "Rollup guest ELF (make z6m_guest_zisk_rollup) for rollup_zisk_guest.test")
  set(ZILK_ZISK_GUEST_NATIVE_DIR "" CACHE PATH "Build dir configured with Z6M_ROLLUP=ON for rollup_zisk_guest.test")
  set(ZILK_ZISK_GUEST_ZISKEMU "" CACHE STRING "ziskemu command or path for rollup_zisk_guest.test")
  set(ZILK_ZISK_GUEST_DEFAULT_ELF "" CACHE FILEPATH "Non-rollup guest ELF the guest script must refuse (optional)")
  option(ZILK_ZISK_GUEST_REQUIRED "Fail rollup_zisk_guest.test instead of skipping when inputs are missing" OFF)
  set(_guest_required 0)
  if(ZILK_ZISK_GUEST_REQUIRED)
    set(_guest_required 1)
  endif()
  add_test(NAME rollup_zisk_guest.test COMMAND ${CMAKE_COMMAND} -E env "ZISKEMU=${ZILK_ZISK_GUEST_ZISKEMU}"
           "DEFAULT_ELF=${ZILK_ZISK_GUEST_DEFAULT_ELF}"
           sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/zisk_guest_test.sh ${CMAKE_CURRENT_SOURCE_DIR}/z6m_zisk_guest.sh
           "${ZILK_ZISK_GUEST_ELF}" "${ZILK_ZISK_GUEST_NATIVE_DIR}" "${ZILK_ROLLUP_SAMPLES_DIR}" ${ZILK_ROLLUP_SAMPLE_BLOCK}
           ${CMAKE_CURRENT_BINARY_DIR}/test_tmp/zisk_guest ${_guest_required} ${ZILK_ROLLUP_CHAIN_ID} ${ZILK_ROLLUP_FORK})
  set_tests_properties(rollup_zisk_guest.test PROPERTIES SKIP_RETURN_CODE 77)
endif()
