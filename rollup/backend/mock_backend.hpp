// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <memory>

#include "proof_backend.hpp"

namespace zilk::rollup {

Result<std::unique_ptr<ProofBackend>> make_mock_backend(const BackendConfig& config);

// Parses a slots file: JSON array of 64 u32 (numbers or decimal strings), or the 256-byte stream as hex.
Result<Stream> read_slots_file(const std::filesystem::path& file);

}  // namespace zilk::rollup
