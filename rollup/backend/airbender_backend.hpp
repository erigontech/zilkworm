// SPDX-License-Identifier: Apache-2.0
// Airbender block proofs through a resident `z6m_prover_airbender prove-dir`; no fold, wrap or verify. Range proofs: prove_service.
#pragma once

#include <memory>

#include "proof_backend.hpp"

namespace zilk::rollup {

struct AirbenderIdentity {
    std::string tool;  // z6m_prover_airbender <binary sha256 prefix>
    std::string guest_sha256, vk_sha256;  // 0x hex; empty without a block guest
    std::string range_guest_sha256;       // 0x hex of <range prefix>.bin; empty without range proofs
};

// Binary, then guest (<prefix>.bin) and vk, or the range guest, or both; the binary hash is cached in config.version_cache.
Result<AirbenderIdentity> airbender_identity(const BackendConfig& config);

// argv of `z6m_prover_airbender prove-dir` over the given spool dirs.
std::vector<std::string> airbender_argv(const BackendConfig& config, const std::filesystem::path& in_dir,
                                        const std::filesystem::path& out_dir, const std::string& gpu_label);

// argv of `z6m_prover_airbender prove-range-dir` over the given spool dirs.
std::vector<std::string> airbender_range_argv(const BackendConfig& config, const std::filesystem::path& in_dir,
                                              const std::filesystem::path& out_dir, const std::string& gpu_label);

// argv of `prove-shared-dir`.
std::vector<std::string> airbender_shared_argv(const BackendConfig& config, const std::filesystem::path& in_dir,
                                               const std::filesystem::path& out_dir, const std::string& gpu_label);

Result<std::unique_ptr<ProofBackend>> make_airbender_backend(const BackendConfig& config);

}  // namespace zilk::rollup
