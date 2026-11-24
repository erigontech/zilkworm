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
