// SPDX-License-Identifier: Apache-2.0
// Slice driver: witnesses, block proofs, fold tree, wrap, calldata for one block range, restart safe.
#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <string_view>
#include <iosfwd>
#include <string>
#include <vector>

#include "guest_executor.hpp"
#include "proof_backend.hpp"
#include "witness_source.hpp"

namespace zilk::rollup {

inline constexpr const char* kFakeGuestFlag = "--fake-guest-i-understand-this-proves-nothing";

inline constexpr uint64_t kMaxRangeBlocks = 10000;

struct DriverOptions {
    uint64_t chain_id = kChiadoChainId;
    uint64_t from = 0;
    uint64_t to = 0;
    std::string backend = "mock";
    std::filesystem::path store;
    BackendConfig keys;  // chain_id, keys and witness_generator; work_dir is set by the driver
    unsigned witness_concurrency = 1;
    bool stop_after_block = false;
    bool no_pipeline = false;  // remote: no upload ahead, fold verify in line
    bool range_job = false;    // remote: one server-side range job (POST /v1/range)
    // Test seams: wrap the backend after construction; run at named points, may throw.
    std::function<std::unique_ptr<ProofBackend>(std::unique_ptr<ProofBackend>)> backend_hook;
    std::function<void(std::string_view)> point_hook;
};

// Exit codes: 0 done, 1 range not completed (error printed), 2 usage or unknown backend, 3 store locked.
int run_slice(const DriverOptions& options, WitnessSource& source, GuestExecutor& guest, std::ostream& out,
              std::ostream& err);

// stage-report STORE [--from A --to B]: the stage table of one range.
int run_stage_report(const std::vector<std::string>& args, std::ostream& out, std::ostream& err);

// The whole CLI (argv without the program name); main() only forwards.
int run_cli(const std::vector<std::string>& args, std::ostream& out, std::ostream& err);

}  // namespace zilk::rollup
