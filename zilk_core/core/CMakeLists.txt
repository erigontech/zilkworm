# Copyright 2026 The Zilkworm Authors (modifications)
# Copyright 2025 The Original Silkworm Authors
# SPDX-License-Identifier: Apache-2.0

include("${SILKWORM_MAIN_DIR}/cmake/common/targets.cmake")
include(FetchContent)

FetchContent_Declare(
    magic_enum
    URL https://github.com/Neargye/magic_enum/releases/download/v0.9.7/magic_enum-v0.9.7.tar.gz
    URL_HASH SHA256=c047bc7ca0b76752168140e7ae9a4a30d72bf6530c196fdfbf5105a39d40cc46
    EXCLUDE_FROM_ALL
    SYSTEM
)
FetchContent_MakeAvailable(magic_enum)

FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
    URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa
    EXCLUDE_FROM_ALL
    SYSTEM
)
FetchContent_MakeAvailable(nlohmann_json)

add_subdirectory(types_zz)
# Host-only BN254 backend (herumi/mcl); returns early unless ZILK_BN254_MCL_ON.
add_subdirectory(crypto/bn254_mcl)
# Host-only (x86-64 Linux) startup hooks: the MODEXP self-check, BLAKE2F SIMD kernels; each returns early unless on.
add_subdirectory(crypto/modexp_native)
add_subdirectory(crypto/blake2f_simd)
# Host only: precompile results by input (--precompile-cache).
add_subdirectory(crypto/precompile_cache)

set(SILKWORM_CORE_PUBLIC_LIBS
    evmc
    evmone
    intx::intx
    magic_enum::magic_enum
    silkworm_types_zz
    # secp256k1
)
set(SILKWORM_CORE_PRIVATE_LIBS
    blst::blst
    nlohmann_json::nlohmann_json
)
# Host builds recover secp256k1 signatures with libsecp256k1 (crypto/ecdsa.cpp);
# the guest builds keep evmone's evmmax and never see the dependency.
if(ZILK_HOST_EXEC)
  list(APPEND SILKWORM_CORE_PRIVATE_LIBS secp256k1)
endif()

silkworm_library(
  silkworm_core
  PUBLIC ${SILKWORM_CORE_PUBLIC_LIBS}
  PRIVATE ${SILKWORM_CORE_PRIVATE_LIBS}
)

target_compile_features(silkworm_core PUBLIC cxx_std_23)
