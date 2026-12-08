// SPDX-License-Identifier: Apache-2.0
// Airbender block job policy on a shared card.
#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include <nlohmann/json.hpp>

namespace zilk::rollup {

struct AirbenderBlockPolicy {
    bool newest_first = false;
    uint64_t max_lag = 0;    // blocks behind the newest queued block; 0: off
    uint64_t max_age_s = 0;  // seconds in the queue; 0: off
};

struct AirbenderBlockCandidate {
    uint64_t seq = 0, block = 0, queued_at_ms = 0;
};

// Seq of the highest queued block (the later submission on a tie).
std::optional<uint64_t> airbender_newest(const std::vector<AirbenderBlockCandidate>& c);

// Seqs to drop: more than max_lag blocks below the newest, or queued longer than max_age_s.
std::vector<uint64_t> airbender_stale(const std::vector<AirbenderBlockCandidate>& c, const AirbenderBlockPolicy& p, uint64_t now_ms);

nlohmann::json airbender_policy_json(const AirbenderBlockPolicy& p);

}  // namespace zilk::rollup
