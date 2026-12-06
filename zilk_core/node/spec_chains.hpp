// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Sender chains for the speculative pass, claimed by its workers as they free up. A chain is all the transactions of one sender in index
// order and is never split (they chain through the sender's nonce and balance on one worker's state). Chains are sorted heaviest first
// (sum of gas limits, ties by first transaction index) and each worker claims the next it can take when it finishes the last, so the
// slowest worker ends about when the heaviest chain does instead of when the unluckiest hash bucket does (SpecBuckets, spec_buckets.hpp,
// is now the txpool prewarm's split; speculation was p50 27 ms, p90 133 ms: docs/host-exec/speed-loop.md).
//
// The per-worker bound stays and is enforced at the claim: a worker takes at most `cap` gas limits in all. A chain whose own sum exceeds
// `cap` is left out whole; one that does not fit the claiming worker's room stays for another, and only a chain no worker could take is
// left out and counted (unclaimed_chains()). With admit_over_cap a chain over the cap is admitted instead, charged the whole cap: only
// a worker with nothing taken can claim it, and its gas used (used_past_cap) is what stops it.
//
// Claiming: each chain has a flag set by one exchange; a worker scans from where it last stopped, in claim order, taking the first free
// chain that fits. Flags only get set and a worker's room only shrinks, so a passed position is another worker's or too big for good; a
// scan that finds nothing means nothing is left for it. A forward-only cursor below which every chain is taken lets a late starter skip.
// No lock, no list of leftovers: unset flags are read after the last worker stops.
// Threads: add() and seal() run on one thread before any worker starts; after seal() only the flags and cursor change, and any number of
// threads may claim().

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <vector>

#include <evmc/evmc.hpp>

namespace zilkworm::host {

class SpecChains {
  public:
    //! One sender's transactions of the block, in index order: indices_[begin, end).
    struct Chain {
        size_t first{0};   //!< the index of its first transaction (the lowest)
        uint64_t gas{0};   //!< the sum of its transactions' gas limits (saturating); an admitted over-cap chain: the cap
        bool over_cap{false};  //!< true: its gas limits sum over the cap and it was admitted clamped to it
        size_t begin{0}, end{0};
        size_t size() const noexcept { return end - begin; }
    };

    //! One worker's side of the claiming: the gas limits it has been given so far (never above the cap), and where its scan
    //! stands. Local to the worker; claim() reads and moves it.
    struct Claimer {
        uint64_t gas{0};
        size_t pos{0};
    };

    //! `cap`: the most gas limits one worker may be given in all. `admit_over_cap`: a chain over it is admitted clamped to it
    //! (--overcap-chains) instead of left out.
    explicit SpecChains(uint64_t cap, bool admit_over_cap = false) noexcept : cap_{cap}, admit_over_cap_{admit_over_cap} {}
    SpecChains(const SpecChains&) = delete;
    SpecChains& operator=(const SpecChains&) = delete;

    // ---- building (one thread, before any worker starts)

    //! Offers transaction `index`, of `sender`, which declares `gas_limit`. In any order; an index only once.
    void add(size_t index, const evmc::address& sender, uint64_t gas_limit) {
        entries_.push_back(Entry{sender, index, gas_limit});
    }

    //! Builds the chains from what was offered. Once, after the last add().
    void seal() {
        if (sealed_) return;
        sealed_ = true;
        std::sort(entries_.begin(), entries_.end(), [](const Entry& a, const Entry& b) {
            const int c = std::memcmp(a.sender.bytes, b.sender.bytes, sizeof a.sender.bytes);
            return c != 0 ? c < 0 : a.index < b.index;
        });
        indices_.reserve(entries_.size());
        for (size_t i = 0; i < entries_.size();) {
            Chain c;
            c.first = entries_[i].index;
            c.begin = indices_.size();
            size_t j = i;
            for (; j < entries_.size() && same_sender(entries_[i], entries_[j]); ++j) {
                indices_.push_back(entries_[j].index);
                c.gas = entries_[j].gas > UINT64_MAX - c.gas ? UINT64_MAX : c.gas + entries_[j].gas;
            }
            c.end = indices_.size();
            i = j;
            ++built_;
            if (c.gas > cap_ && !admit_over_cap_) {
                over_cap_.push_back(c);  // left out as a whole: no worker could take it
                continue;
            }
            if (c.gas > cap_) {
                c.gas = cap_;  // charged the whole cap: only a fresh worker takes it, and it is first in claim order
                c.over_cap = true;
                ++admitted_chains_;
            }
            chains_.push_back(c);
            // The heaviest chain claimed sets how long the pass can take (the straggler's bound): kept for the
            // VALID line (Micros::spec_max_chain_*), beside the tail figures that say when it was over.
            if (c.size() > max_chain_txs_) max_chain_txs_ = c.size();
            if (c.gas > max_chain_gas_) max_chain_gas_ = c.gas;
        }
        entries_.clear();
        entries_.shrink_to_fit();
        // Heaviest first; the first index breaks a tie, so that the order is the same on every run.
        std::sort(chains_.begin(), chains_.end(), [](const Chain& a, const Chain& b) {
            return a.gas != b.gas ? a.gas > b.gas : a.first < b.first;
        });
        for (const Chain& c : chains_) claimable_txs_ += c.size();
        for (const Chain& c : over_cap_) over_cap_txs_ += c.size();
        taken_ = std::make_unique<std::atomic<uint8_t>[]>(chains_.size());
        for (size_t i = 0; i < chains_.size(); ++i) taken_[i].store(0, std::memory_order_relaxed);
    }

    // ---- what was built (read-only once sealed)

    uint64_t cap() const noexcept { return cap_; }
    //! Chains built, those over the cap included; the transactions in all of them.
    size_t chains() const noexcept { return built_; }
    size_t txs() const noexcept { return claimable_txs_ + over_cap_txs_; }
    //! The chains a worker may take (charged within the cap), in claim order; their transactions.
    size_t claimable_chains() const noexcept { return chains_.size(); }
    size_t claimable_txs() const noexcept { return claimable_txs_; }
    //! The heaviest chain a worker can take: the most transactions in one, and the sum of its gas limits (a chain admitted over the
    //! cap counts by the cap). Without admission the chains over the cap are not among them: no worker could take one.
    size_t max_chain_txs() const noexcept { return max_chain_txs_; }
    uint64_t max_chain_gas() const noexcept { return max_chain_gas_; }
    //! The chains whose own sum exceeds the cap: left out as a whole, before any worker starts.
    size_t over_cap_chains() const noexcept { return over_cap_.size(); }
    size_t over_cap_txs() const noexcept { return over_cap_txs_; }
    //! The chains whose own sum exceeds the cap that were admitted clamped to it instead (--overcap-chains).
    size_t admitted_over_cap_chains() const noexcept { return admitted_chains_; }
    //! The claimable chains in the order they are claimed in, and the transactions of one.
    std::span<const Chain> in_claim_order() const noexcept { return chains_; }
    std::span<const size_t> indices(const Chain& c) const noexcept {
        return std::span<const size_t>{indices_}.subspan(c.begin, c.size());
    }
    //! The chains over the cap (only those left out: none with admit_over_cap).
    std::span<const Chain> over_cap() const noexcept { return over_cap_; }

    //! Whether a claimed chain must stop: the gas its transactions have used has passed the cap. A valid block's never does.
    static constexpr bool used_past_cap(uint64_t used, uint64_t cap) noexcept { return used > cap; }

    // ---- claiming (any number of threads)

    //! The next chain `me` can take: the first in claim order that no worker has taken and whose gas limits fit what is left of
    //! `me`'s cap. nullptr: every chain is taken or too big for what is left of this worker -- it will not be offered another
    //! (a chain that no worker was able to take is counted by unclaimed_chains() once every worker has stopped).
    const Chain* claim(Claimer& me) noexcept {
        const size_t n = chains_.size();
        size_t p = std::max(me.pos, cursor_.load(std::memory_order_relaxed));
        for (; p < n; ++p) {
            if (taken_[p].load(std::memory_order_acquire) != 0) continue;  // another worker's
            const Chain& c = chains_[p];
            if (c.gas > cap_ - me.gas) continue;                           // not within what is left of this worker's cap
            if (taken_[p].exchange(1, std::memory_order_acq_rel) != 0) continue;  // another worker got there first
            me.gas += c.gas;
            me.pos = p + 1;
            advance_cursor_();
            return &c;
        }
        me.pos = n;
        return nullptr;
    }

    //! The cursor: every chain below it, in claim order, has been taken. It only moves forward, and lags the truth by what is
    //! taken since a worker last moved it. exhausted(): it has reached the end, so no chain is left to start.
    size_t cursor() const noexcept { return cursor_.load(std::memory_order_acquire); }
    bool exhausted() const noexcept { return cursor() >= chains_.size(); }

    //! After every worker has stopped claiming: the claimable chains that none of them took (every one was too big for what was
    //! left of the cap of each worker that looked, or no worker ran), and the transactions in them. The chains over the cap
    //! are not among them (over_cap_chains()).
    template <class F>
    void for_each_unclaimed(F&& f) const {
        for (size_t p = 0; p < chains_.size(); ++p) {
            if (taken_[p].load(std::memory_order_acquire) == 0) f(chains_[p]);
        }
    }
    size_t unclaimed_chains() const noexcept {
        size_t n = 0;
        for_each_unclaimed([&](const Chain&) { ++n; });
        return n;
    }
    size_t unclaimed_txs() const noexcept {
        size_t n = 0;
        for_each_unclaimed([&](const Chain& c) { n += c.size(); });
        return n;
    }
    //! All the chains left out of the pass: over the cap, and those nobody could take.
    size_t left_out_chains() const noexcept { return over_cap_.size() + unclaimed_chains(); }

  private:
    struct Entry {
        evmc::address sender;
        size_t index;
        uint64_t gas;
    };
    static bool same_sender(const Entry& a, const Entry& b) noexcept {
        return std::memcmp(a.sender.bytes, b.sender.bytes, sizeof a.sender.bytes) == 0;
    }

    //! Moves the cursor over the chains that are taken, from where it is: a prefix that is all taken stays so.
    void advance_cursor_() noexcept {
        const size_t n = chains_.size();
        size_t to = cursor_.load(std::memory_order_relaxed);
        while (to < n && taken_[to].load(std::memory_order_acquire) != 0) ++to;
        size_t at = cursor_.load(std::memory_order_relaxed);
        while (at < to && !cursor_.compare_exchange_weak(at, to, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        }
    }

    const uint64_t cap_;
    const bool admit_over_cap_;
    bool sealed_{false};
    std::vector<Entry> entries_;  // until seal()
    std::vector<size_t> indices_;  // the chains' transactions, one chain after another
    std::vector<Chain> chains_;    // within the cap, in claim order
    std::vector<Chain> over_cap_;  // beyond it
    size_t built_{0};
    size_t claimable_txs_{0}, over_cap_txs_{0}, admitted_chains_{0};
    size_t max_chain_txs_{0};       //!< the most transactions in one claimable chain
    uint64_t max_chain_gas_{0};     //!< ...and the greatest sum of gas limits one carries
    std::unique_ptr<std::atomic<uint8_t>[]> taken_;  // one flag per entry of chains_
    std::atomic<size_t> cursor_{0};                    // every chain below it is taken
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
