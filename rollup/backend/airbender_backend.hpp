// SPDX-License-Identifier: Apache-2.0
// Airbender block proofs through a resident `z6m_prover_airbender prove-dir`; no fold, wrap or verify.
#pragma once

#include <memory>

#include "proof_backend.hpp"

namespace zilk::rollup {

struct AirbenderIdentity {
    std::string tool;  // z6m_prover_airbender <binary sha256 prefix>
    std::string guest_sha256, vk_sha256;  // 0x hex
};

// Binary, guest (<prefix>.bin) and vk must exist; the binary hash is cached in config.version_cache.
Result<AirbenderIdentity> airbender_identity(const BackendConfig& config);

// argv of `z6m_prover_airbender prove-dir` over the given spool dirs.
std::vector<std::string> airbender_argv(const BackendConfig& config, const std::filesystem::path& in_dir,
                                        const std::filesystem::path& out_dir, const std::string& gpu_label);

Result<std::unique_ptr<ProofBackend>> make_airbender_backend(const BackendConfig& config);

}  // namespace zilk::rollup
