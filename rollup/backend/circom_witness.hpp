// SPDX-License-Identifier: Apache-2.0
// Runs the circom C++ witness generator of AggregatePublics (built by rollup/circuits/test/run_vectors.sh).
#pragma once

#include <chrono>
#include <filesystem>
#include <optional>
#include <span>
#include <vector>

#include "public_values.hpp"
#include "result.hpp"

namespace zilk::rollup {

// Witness values from a .wtns file over Goldilocks (8-byte field elements).
Result<std::vector<uint64_t>> read_wtns(const std::filesystem::path& file);

// Slots when the circuit accepts; nullopt only when the generator aborts with its "Failed assert" text.
// Any other failure (no output, bad exit, other signal, timeout) is an error.
// a and b are raw field values so out-of-range slots can be driven through the circuit.
Result<std::optional<Slots>> run_fold_witness(const std::filesystem::path& generator,
                                              const std::filesystem::path& scratch_dir,
                                              std::span<const uint64_t> a, std::span<const uint64_t> b,
                                              std::chrono::seconds timeout = std::chrono::seconds(120));

}  // namespace zilk::rollup
