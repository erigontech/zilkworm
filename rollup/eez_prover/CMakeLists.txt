# Standalone project, not part of the default build. See README.md.
cmake_minimum_required(VERSION 3.20)
project(eez_prover CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(gRPC REQUIRED CONFIG)
find_package(protobuf REQUIRED CONFIG)

set(PROTO_FILE ${CMAKE_CURRENT_SOURCE_DIR}/proto/prove.proto)
set(GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
file(MAKE_DIRECTORY ${GEN_DIR})
# Conan package prefixes only, so the system protoc never pairs with conan headers.
find_program(PROTOC_EXE protoc PATHS ${protobuf_PACKAGE_FOLDER_RELEASE}/bin NO_DEFAULT_PATH REQUIRED)
find_program(GRPC_PLUGIN grpc_cpp_plugin PATHS ${grpc_PACKAGE_FOLDER_RELEASE}/bin ${gRPC_PACKAGE_FOLDER_RELEASE}/bin NO_DEFAULT_PATH REQUIRED)
add_custom_command(
  OUTPUT ${GEN_DIR}/prove.pb.cc ${GEN_DIR}/prove.pb.h ${GEN_DIR}/prove.grpc.pb.cc ${GEN_DIR}/prove.grpc.pb.h
  COMMAND ${PROTOC_EXE} -I ${CMAKE_CURRENT_SOURCE_DIR}/proto --cpp_out=${GEN_DIR}
          --grpc_out=${GEN_DIR} --plugin=protoc-gen-grpc=${GRPC_PLUGIN} ${PROTO_FILE}
  DEPENDS ${PROTO_FILE})

add_library(eez_prover_core STATIC
  src/keccak.cpp src/rlp.cpp src/events.cpp src/fake_backend.cpp src/settlement.cpp src/subprocess.cpp src/proof_producer.cpp src/real_backend.cpp src/stream_handler.cpp src/gate.cpp src/service.cpp
  ../backend/remote_http.cpp
  ${GEN_DIR}/prove.pb.cc ${GEN_DIR}/prove.grpc.pb.cc)
target_include_directories(eez_prover_core PUBLIC src ${GEN_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(eez_prover_core PUBLIC gRPC::grpc++ protobuf::libprotobuf)
target_compile_options(eez_prover_core PRIVATE -Wall -Wextra)

add_executable(eez_prover_server src/main.cpp)
target_link_libraries(eez_prover_server PRIVATE eez_prover_core)

include(CTest)
if(BUILD_TESTING)
  find_package(GTest CONFIG REQUIRED)
  add_executable(eez_prover_tests tests/state_machine_test.cpp tests/real_backend_test.cpp tests/events_test.cpp tests/settlement_test.cpp tests/blob_live_test.cpp tests/captured_test.cpp tests/gate_test.cpp)
  target_compile_definitions(eez_prover_tests PRIVATE EEZ_IT_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/../../contracts/it/fixtures")
  target_compile_definitions(eez_prover_tests PRIVATE EEZ_TESTDATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../zilk_core/dev/eez/testdata")
  target_link_libraries(eez_prover_tests PRIVATE eez_prover_core GTest::gtest GTest::gtest_main)
  add_test(NAME eez_prover_tests COMMAND eez_prover_tests)
endif()
