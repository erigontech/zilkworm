// SPDX-License-Identifier: Apache-2.0
#include "airbender_policy.hpp"

#include <algorithm>

namespace zilk::rollup {

std::optional<uint64_t> airbender_newest(const std::vector<AirbenderBlockCandidate>& c) {
    const auto it = std::max_element(c.begin(), c.end(), [](const auto& a, const auto& b) {
        return a.block != b.block ? a.block < b.block : a.seq < b.seq;
    });
    return it == c.end() ? std::nullopt : std::optional<uint64_t>(it->seq);
}

std::vector<uint64_t> airbender_stale(const std::vector<AirbenderBlockCandidate>& c, const AirbenderBlockPolicy& p, uint64_t now_ms) {
    std::vector<uint64_t> out;
    if (c.empty()) return out;
    const uint64_t top = std::max_element(c.begin(), c.end(), [](const auto& a, const auto& b) { return a.block < b.block; })->block;
    for (const auto& x : c) {
        const bool behind = p.max_lag > 0 && top - x.block > p.max_lag;
        const bool old = p.max_age_s > 0 && now_ms > x.queued_at_ms && now_ms - x.queued_at_ms > p.max_age_s * 1000;
        if (behind || old) out.push_back(x.seq);
    }
    return out;
}

nlohmann::json airbender_policy_json(const AirbenderBlockPolicy& p) {
    return {{"newestFirst", p.newest_first}, {"maxLagBlocks", p.max_lag}, {"maxAgeS", p.max_age_s}};
}

}  // namespace zilk::rollup
