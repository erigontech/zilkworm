// SPDX-License-Identifier: Apache-2.0
// See docs/rollup/proving_api.md.
#pragma once

#include <map>
#include <memory>
#include <string>

#include "proof_backend.hpp"

namespace zilk::rollup {

// Server-side range job (POST /v1/range); the remote zisk backend implements it.
class RangeProver {
public:
    virtual ~RangeProver() = default;
    virtual Result<std::string> open_range(uint64_t first, uint64_t size) = 0;
    struct Put {
        std::string job, state;
        bool replaced = false;
        std::map<std::string, uint64_t> timing;
    };
    virtual Result<Put> put_range_block(const std::string& range, uint64_t n, const Bytes32& hash, const std::string& mfbd) = 0;
    // JSON of GET /v1/range/{id}; waits while the status version equals version.
    virtual Result<std::string> range_status(const std::string& range, const std::string& version, uint64_t wait_s) = 0;
    // entry: one blocks[] element of the status, state done.
    virtual Result<ProofArtifact> fetch_range_block(const std::string& range, const std::string& entry, const Stream& expected) = 0;
    virtual Result<ProofArtifact> range_result(const std::string& range, const Stream& expected, bool aggregate) = 0;
};

Result<std::unique_ptr<ProofBackend>> make_remote_zisk_backend(const BackendConfig& config);

// Frame: [u64 LE length][bytes][zero pad to 8].
Result<std::string> unframe_zisk_input(std::string_view framed);

}  // namespace zilk::rollup
