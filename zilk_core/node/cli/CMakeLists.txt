# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

add_executable(z6m_replay_block "replay_block.cpp")

# silkworm_core <-> silkworm_types_zz is an archive cycle, and the ABI guard in
# host_exec.hpp adds one more edge: flat_bundle.cpp (types_zz) references
# BuildConfig<>::tag (silkworm_core). GNU ld is single-pass over archives, so the
# group is required; ld64 resolves globally and does not need it. Same treatment
# the zilkworm.tests target uses.
if(APPLE)
  set(ZILK_REPLAY_LIBS zilk_node silkworm_dev silkworm_core silkworm_types_zz)
else()
  set(ZILK_REPLAY_LIBS -Wl,--start-group zilk_node silkworm_dev silkworm_core
                       silkworm_types_zz -Wl,--end-group)
endif()

target_link_libraries(
  z6m_replay_block PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_witness_service "service.cpp")
target_link_libraries(
  z6m_witness_service PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_node "z6m_node.cpp")
target_link_libraries(
  z6m_node PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)
add_dependencies(z6m_node z6m_version)  # version_gen.h
if(ZILK_MODEXP_X86_ON)
  target_link_libraries(z6m_node PRIVATE zilk_modexp_native)
endif()
if(ZILK_MODEXP_GMP_ON)
  target_link_libraries(z6m_node PRIVATE zilk_modexp_gmp)
endif()

add_executable(z6m_import "import.cpp")
target_link_libraries(
  z6m_import PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_payload_check "payload_check.cpp")
target_link_libraries(
  z6m_payload_check PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_dump_verify "dump_verify.cpp")
target_link_libraries(
  z6m_dump_verify PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_export "export.cpp")
target_link_libraries(
  z6m_export PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_diff "diff.cpp")
target_link_libraries(
  z6m_diff PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_reconcile "reconcile.cpp")
target_link_libraries(
  z6m_reconcile PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_dbstat "dbstat.cpp")
target_link_libraries(
  z6m_dbstat PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_warm "warm.cpp")
target_link_libraries(z6m_warm PRIVATE ${ZILK_REPLAY_LIBS})

add_executable(z6m_rootdiag "rootdiag.cpp")
target_link_libraries(
  z6m_rootdiag PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

add_executable(z6m_dbcopy "dbcopy.cpp")
target_link_libraries(z6m_dbcopy PRIVATE ${ZILK_REPLAY_LIBS})

add_executable(z6m_restub "restub.cpp")
target_link_libraries(z6m_restub PRIVATE ${ZILK_REPLAY_LIBS})

add_executable(z6m_audit "audit.cpp")
target_link_libraries(z6m_audit PRIVATE ${ZILK_REPLAY_LIBS})

add_executable(z6m_extent "extent.cpp")
target_link_libraries(z6m_extent PRIVATE ${ZILK_REPLAY_LIBS})

add_executable(z6m_codefix "codefix.cpp")
target_link_libraries(z6m_codefix PRIVATE ${ZILK_REPLAY_LIBS})

# EEST blockchain_tests_engine runner (see eest_engine.cpp): for each fixture
# file, one ctest test that drives the real Engine API path with the file's
# subtests. Point EEST_ENGINE_DIR at an extracted fixtures/blockchain_tests_engine
# tree (the repo Makefile's eest-engine-tests target does).
add_executable(z6m_eest_engine "eest_engine.cpp")
target_link_libraries(
  z6m_eest_engine PRIVATE ${ZILK_REPLAY_LIBS} nlohmann_json::nlohmann_json
)

set(EEST_ENGINE_DIR "" CACHE PATH "Directory of EEST blockchain_tests_engine JSON fixtures")
set(EEST_ENGINE_FLAGS "" CACHE STRING "Extra flags for z6m_eest_engine, e.g. --spec-race on --reuse-deltas")

# The repo's own engine fixtures (tests/eest_engine/*.json: hand-made ones the
# generated corpus does not carry, e.g. the genesis slotNumber whose generator
# formats disagree) run in the same target, beside the fetched tree's, whenever
# testing is on -- EEST_ENGINE_DIR set or not.
file(GLOB _eest_engine_repo_files CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/eest_engine/*.json")
if(BUILD_TESTING)
  foreach(_path ${_eest_engine_repo_files})
    file(RELATIVE_PATH _rel "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/eest_engine" "${_path}")
    add_test(NAME "eest_engine/repo/${_rel}" COMMAND $<TARGET_FILE:z6m_eest_engine> "${_path}")
    set_tests_properties("eest_engine/repo/${_rel}" PROPERTIES SKIP_RETURN_CODE 2)
  endforeach()
endif()

if(EEST_ENGINE_DIR)
  if(NOT BUILD_TESTING)
    message(FATAL_ERROR "EEST_ENGINE_DIR needs testing (e.g. -DBUILD_TESTING=ON)")
  endif()
  set(_eest_engine_extra "")
  if(EEST_ENGINE_FLAGS)
    separate_arguments(_eest_engine_extra NATIVE_COMMAND "${EEST_ENGINE_FLAGS}")
  endif()
  file(GLOB_RECURSE _eest_engine_files CONFIGURE_DEPENDS "${EEST_ENGINE_DIR}/*.json")
  foreach(_path ${_eest_engine_files})
    file(RELATIVE_PATH _rel "${EEST_ENGINE_DIR}" "${_path}")
    add_test(NAME "eest_engine/${_rel}" COMMAND $<TARGET_FILE:z6m_eest_engine>
             ${_eest_engine_extra} "${_path}")
    set_tests_properties("eest_engine/${_rel}" PROPERTIES SKIP_RETURN_CODE 2)
  endforeach()
endif()
