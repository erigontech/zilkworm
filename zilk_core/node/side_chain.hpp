// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Blocks that are not on the canonical chain: the payloads the consensus client sent for a branch we are not on, and the
// canonical blocks an unwind took off it.
//
// z6m keeps one state, so it can execute only a block that extends its head. A payload for any other block used to move
// the head: newPayload unwound to the payload's parent and executed it, and on 2026-10-17 that put the node on a sibling
// the consensus client then dropped (the first block of the pair stayed canonical, and the unwind had deleted its hash
// index, body and undo record). The Engine API never asks for that: newPayload only validates, and forkchoiceUpdated
// moves the head. So a payload that does not extend the head is *kept* here, in memory, decoded, and executed when a
// forkchoiceUpdated names it (EngineApi::forkchoice_to_nolock), and the canonical blocks an unwind removes are put here
// too, so a forkchoiceUpdated that goes back to them needs no payload to be sent again.
//
// Bounded by count and by bytes, oldest first: a node that is stuck behind its consensus client is sent one payload per
// slot for as long as it is stuck, and none of them may grow the process. A block too large for the byte bound alone is
// not kept.
//
// Also here: the blocks found invalid (hash -> the latest valid hash above them), so that a descendant of one is answered
// INVALID, not SYNCING.
//
// Thread safety: every member takes the one lock, which is a leaf (nothing is called with it held), so the Engine API
// can keep a payload while another thread holds its own mutex for a range apply.

#pragma once

#ifdef HOST_EXEC

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <utility>

#include <evmc/evmc.hpp>
#include <zilk_core/core/types/block.hpp>

namespace zilkworm::host {

class SideChains {
  public:
    static constexpr size_t kDefaultBlocks = 128;
    static constexpr size_t kDefaultBytes = size_t{256} << 20;
    //! Invalid blocks remembered.
    static constexpr size_t kMaxBad = 1024;

    struct Entry {
        std::shared_ptr<const silkworm::Block> block;
        evmc::bytes32 hash{};
        evmc::bytes32 parent{};
        uint64_t number{0};
        size_t bytes{0};  //!< what the cache charged for it (approx_bytes)
        uint64_t seq{0};  //!< insertion order: the lowest goes first
    };

    enum class Put {
        kAdded,
        kHeld,    //!< already here: nothing changed
        kTooBig,  //!< alone over the byte bound, or the cache is off (no blocks): not kept
    };

    explicit SideChains(size_t max_blocks = kDefaultBlocks, size_t max_bytes = kDefaultBytes)
        : max_blocks_{max_blocks}, max_bytes_{max_bytes} {}

    //! What a block costs here, in bytes: the size of the objects, and what they own. A bound, not an exact figure.
    static size_t approx_bytes(const silkworm::Block& b) {
        size_t n = sizeof(silkworm::Block) + b.header.extra_data.size();
        for (const auto& tx : b.transactions) {
            n += sizeof(silkworm::Transaction) + tx.data.size() + tx.blob_versioned_hashes.size() * sizeof(evmc::bytes32) +
                 tx.authorizations.size() * sizeof(silkworm::Authorization);
            for (const auto& e : tx.access_list) {
                n += sizeof(silkworm::AccessListEntry) + e.storage_keys.size() * sizeof(evmc::bytes32);
            }
        }
        for (const auto& o : b.ommers) n += sizeof(silkworm::BlockHeader) + o.extra_data.size();
        if (b.withdrawals) n += b.withdrawals->size() * sizeof(silkworm::Withdrawal);
        return n;
    }

    //! Change the bounds; what no longer fits goes, oldest first.
    void set_limits(size_t max_blocks, size_t max_bytes) {
        std::lock_guard lk{mu_};
        max_blocks_ = max_blocks;
        max_bytes_ = max_bytes;
        evict_locked();
    }
    size_t max_blocks() const {
        std::lock_guard lk{mu_};
        return max_blocks_;
    }
    size_t max_bytes() const {
        std::lock_guard lk{mu_};
        return max_bytes_;
    }

    //! Keep `block`, whose hash is `hash` (the caller has checked it: this does not hash). Evicts the oldest blocks to stay
    //! inside the bounds; the one just added is never the one that goes.
    Put put(std::shared_ptr<const silkworm::Block> block, const evmc::bytes32& hash) {
        const size_t cost = approx_bytes(*block);
        std::lock_guard lk{mu_};
        if (by_hash_.contains(hash)) return Put::kHeld;
        if (max_blocks_ == 0 || cost > max_bytes_) return Put::kTooBig;
        Entry e;
        e.hash = hash;
        e.parent = block->header.parent_hash;
        e.number = block->header.number;
        e.bytes = cost;
        e.seq = ++seq_;
        e.block = std::move(block);
        bytes_ += cost;
        order_.emplace(e.seq, hash);
        by_hash_.emplace(hash, std::move(e));
        evict_locked();
        return Put::kAdded;
    }

    std::optional<Entry> find(const evmc::bytes32& hash) const {
        std::lock_guard lk{mu_};
        const auto it = by_hash_.find(hash);
        if (it == by_hash_.end()) return std::nullopt;
        return it->second;
    }

    bool erase(const evmc::bytes32& hash) {
        std::lock_guard lk{mu_};
        return erase_locked(hash);
    }

    void clear() {
        std::lock_guard lk{mu_};
        by_hash_.clear();
        order_.clear();
        bytes_ = 0;
    }

    size_t size() const {
        std::lock_guard lk{mu_};
        return by_hash_.size();
    }
    size_t bytes() const {
        std::lock_guard lk{mu_};
        return bytes_;
    }
    //! Blocks pushed out by the bounds, over the cache's life.
    uint64_t evicted() const {
        std::lock_guard lk{mu_};
        return evicted_;
    }

    //! `hash` is an invalid block, and `latest_valid` the hash of the latest valid block above it (the answer the Engine API
    //! gives for it and for everything built on it). The block itself is dropped from the cache. The oldest verdicts go
    //! past kMaxBad.
    void mark_bad(const evmc::bytes32& hash, const evmc::bytes32& latest_valid) {
        std::lock_guard lk{mu_};
        erase_locked(hash);
        const auto [it, fresh] = bad_.emplace(hash, latest_valid);
        if (!fresh) {
            it->second = latest_valid;
            return;
        }
        bad_order_.push_back(hash);
        while (bad_order_.size() > kMaxBad) {
            bad_.erase(bad_order_.front());
            bad_order_.pop_front();
        }
    }
    std::optional<evmc::bytes32> bad(const evmc::bytes32& hash) const {
        std::lock_guard lk{mu_};
        const auto it = bad_.find(hash);
        if (it == bad_.end()) return std::nullopt;
        return it->second;
    }

    //! The block is canonical now (it was executed and is VALID): the kept copy and any verdict against it go. A verdict
    //! is a deduction from the execution that failed, and an execution that has succeeded since is the better evidence.
    void settled(const evmc::bytes32& hash) {
        std::lock_guard lk{mu_};
        erase_locked(hash);
        if (bad_.erase(hash) != 0) std::erase(bad_order_, hash);
    }

  private:
    bool erase_locked(const evmc::bytes32& hash) {
        const auto it = by_hash_.find(hash);
        if (it == by_hash_.end()) return false;
        bytes_ -= it->second.bytes;
        order_.erase(it->second.seq);
        by_hash_.erase(it);
        return true;
    }
    void evict_locked() {
        // The newest entry is last in order_; with the bounds at their smallest it is the only one left.
        while (!order_.empty() && (by_hash_.size() > max_blocks_ || bytes_ > max_bytes_)) {
            erase_locked(order_.begin()->second);
            ++evicted_;
        }
    }

    mutable std::mutex mu_;
    size_t max_blocks_;
    size_t max_bytes_;
    size_t bytes_{0};
    uint64_t seq_{0};
    uint64_t evicted_{0};
    std::unordered_map<evmc::bytes32, Entry> by_hash_;
    std::map<uint64_t, evmc::bytes32> order_;  //!< insertion sequence -> hash
    std::unordered_map<evmc::bytes32, evmc::bytes32> bad_;
    std::deque<evmc::bytes32> bad_order_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
