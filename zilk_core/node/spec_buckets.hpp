// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The txpool prewarm's static split (BlockPipeline::pool_loop_): all of a sender's
// transactions go to one bucket, in order (so their nonces chain and a later
// one is not rejected before it has read anything), chosen by its address. A
// bucket takes at most `cap` of gas limits in total: that bounds what one
// worker can burn at `cap` gas however the payload is built (the head's gas
// limit bounds the block, and a bucket holds only some of a round's
// transactions). A transaction left out, and every later one of its sender,
// is not warmed by the round; the speculative pass does not use this any more
// (its workers claim sender chains, spec_chains.hpp). In its own header for
// spec_buckets_test.cpp; the speculative pass's split is SpecChains.

#pragma once

#ifdef HOST_EXEC

#include <cstring>
#include <cstddef>
#include <unordered_set>
#include <vector>

#include <zilk_core/core/types/transaction.hpp>

namespace zilkworm::host {

class SpecBuckets {
  public:
    SpecBuckets(unsigned buckets, uint64_t cap) : of_(buckets), used_(buckets, 0), cap_{cap} {}

    //! Whether transaction i, which carries `tx`, was given to a worker.
    bool place(size_t i, const silkworm::Transaction& tx) {
        const auto& snd = tx.sender();
        if (!snd || left_out_.count(*snd) != 0) return false;
        uint32_t h = 0;
        std::memcpy(&h, snd->bytes + 16, 4);
        const size_t b = h % of_.size();
        if (tx.gas_limit > cap_ - used_[b]) {
            left_out_.insert(*snd);
            return false;
        }
        used_[b] += tx.gas_limit;
        of_[b].push_back(i);
        return true;
    }
    //! A transaction the round refuses to run at all (SpecLimits::admits).
    void leave_out(const silkworm::Transaction& tx) {
        if (const auto& snd = tx.sender()) left_out_.insert(*snd);
    }
    std::vector<std::vector<size_t>> take() { return std::move(of_); }

  private:
    std::vector<std::vector<size_t>> of_;
    std::vector<uint64_t> used_;  //!< gas limits given to each bucket; never above cap_
    const uint64_t cap_;
    std::unordered_set<evmc::address> left_out_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
