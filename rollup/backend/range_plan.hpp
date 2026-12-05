// SPDX-License-Identifier: Apache-2.0
// Binary-counter fold order of a range proof: docs/rollup/proving_api.md.
#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace zilk::rollup {

struct RangePlanNode {
    static constexpr size_t kNone = static_cast<size_t>(-1);
    size_t left = kNone, right = kNone;  // kNone for a block
    size_t lo = 0, hi = 0;               // block offsets, inclusive
    unsigned level = 0;
};

// Proofs first (one per span), then folds in binary-counter order.
struct RangePlan {
    size_t size = 0;
    std::vector<RangePlanNode> nodes;
    size_t root = 0;  // kNone while the plan is a prefix
};

// Block offsets covered by one proof, inclusive.
struct RangeSpan {
    size_t lo = 0, hi = 0;
};

// Spans are adjacent and in order; a prefix plan (complete = false) leaves out the closing folds.
RangePlan range_fold_plan(const std::vector<RangeSpan>& spans, bool complete = true);

// One single-block proof per block.
RangePlan range_fold_plan(size_t size);

// "lo-hi" offsets of every fold, in plan order.
std::string fold_order(const RangePlan& plan);

}  // namespace zilk::rollup
