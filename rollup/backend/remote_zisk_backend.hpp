// SPDX-License-Identifier: Apache-2.0
// See docs/rollup/proving_api.md.
#pragma once

#include <memory>

#include "proof_backend.hpp"

namespace zilk::rollup {

Result<std::unique_ptr<ProofBackend>> make_remote_zisk_backend(const BackendConfig& config);

// Frame: [u64 LE length][bytes][zero pad to 8].
Result<std::string> unframe_zisk_input(std::string_view framed);

}  // namespace zilk::rollup
