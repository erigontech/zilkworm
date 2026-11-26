// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Sender chains for the speculative pass, claimed by its workers as they free up.
//
// The speculative workers used to be given their transactions before they started: all of a sender's went to the bucket its
// address hashes to, in index order (SpecBuckets, block_pipeline.cpp), so that a later transaction's nonce and balance
// follow the earlier ones. A block has ~150 senders for 64 workers, and the buckets are as even as hashing makes them: the
// one that holds the sender with the most sequential cold reads also holds whatever else hashed to it, and the engine
// thread waits for the slowest (docs/host-exec/speed-loop.md: speculation p50 27 ms, p90 133 ms, and in the drive's slow
// states a tail of ~3 reads in flight while a single bucket drains).
//
// Here a *chain* is all the transactions of one sender, in index order, and the unit of work: a chain is never split (its
// transactions chain through the sender's nonce and balance, so they run on one worker's state, in order). The chains are
// sorted heaviest first -- by the sum of their gas limits, ties by the index of the first transaction -- and every worker
// claims the next one it can take as soon as it is done with the last, until none is left. The slowest worker then ends
// about when the heaviest chain does (the bound no schedule can beat), not when the unluckiest hash bucket does.
//
// The bound of e1a1a585 stays, and is enforced at the claim: a worker never takes on more than `cap` of gas limits in all
// (a worker is a bucket's equivalent: that bounds what one thread can be made to burn at `cap` gas however the payload is
// built). A chain whose own sum exceeds `cap` is left out as a whole, as today's left_out_ leaves a sender out. A chain
// that does not fit what is left of the claiming worker's cap is not taken by it and not lost: it stays where it is for
// another worker, and only a chain that no worker was able to take in the end is left out -- and counted
// (unclaimed_chains()).
//
// Claiming: every chain has a flag, set by whichever worker takes it (one exchange: exactly one wins), and a worker scans
// from where it last stopped, in claim order, taking the first chain that is free and fits it. Both only ever go one way (a
// flag is set and stays; a worker's room only shrinks), so a position the scan has passed is either another worker's or too
// big for this one for good, and a scan that finds nothing says that nothing the worker could take is left. A shared index
// below which every chain is taken (the cursor, only ever moved forward) lets a worker that starts late skip them. No lock,
// no list of chains put aside: what no worker took is simply the flags that were never set, which are read once the last
// worker has stopped claiming.
//
// Threads: add() and seal() are called by one thread before any worker starts; after seal() everything but the flags and the
// cursor is read-only, and any number of threads may claim().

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
        uint64_t gas{0};   //!< the sum of its transactions' gas limits (saturating)
        size_t begin{0}, end{0};
        size_t size() const noexcept { return end - begin; }
    };

    //! One worker's side of the claiming: the gas limits it has been given so far (never above the cap), and where its scan
    //! stands. Local to the worker; claim() reads and moves it.
    struct Claimer {
        uint64_t gas{0};
        size_t pos{0};
    };

    //! `cap`: the most gas limits one worker may be given in all. `weighted`: the chains are claimed by the heavier
    //! of their gas limits and 300,000 a transaction (kPerTxGas), not by the gas limits alone.
    explicit SpecChains(uint64_t cap, bool weighted = false) noexcept : cap_{cap}, weighted_{weighted} {}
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
            if (c.gas > cap_) {
                over_cap_.push_back(c);  // left out as a whole: no worker could take it
            } else {
                chains_.push_back(c);
                // The heaviest chain claimed sets how long the pass can take (the straggler's bound): kept for the
                // VALID line (Micros::spec_max_chain_*), beside the tail figures that say when it was over.
                if (c.size() > max_chain_txs_) max_chain_txs_ = c.size();
                if (c.gas > max_chain_gas_) max_chain_gas_ = c.gas;
            }
        }
        entries_.clear();
        entries_.shrink_to_fit();
        // Heaviest first; the first index breaks a tie, so that the order is the same on every run. Weighted: the
        // gas limits of a chain of many small transactions say little of what running it costs -- ten 21,000s take
        // longer than one 200,000 -- so such a chain is claimed last and run back to back, and it is the straggler.
        // The weight is the heavier of the two sums, which puts it in the first wave.
        std::sort(chains_.begin(), chains_.end(), [this](const Chain& a, const Chain& b) {
            const uint64_t wa = weight_(a), wb = weight_(b);
            return wa != wb ? wa > wb : a.first < b.first;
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
    //! The chains a worker may take (their sum is within the cap), in claim order; their transactions.
    size_t claimable_chains() const noexcept { return chains_.size(); }
    size_t claimable_txs() const noexcept { return claimable_txs_; }
    //! The heaviest chain a worker can take: the most transactions in one, and the sum of its gas limits. The chains over
    //! the cap are not among them (no worker could take one, so none of it sets the pass's tail).
    size_t max_chain_txs() const noexcept { return max_chain_txs_; }
    uint64_t max_chain_gas() const noexcept { return max_chain_gas_; }
    //! The chains whose own sum exceeds the cap: left out as a whole, before any worker starts.
    size_t over_cap_chains() const noexcept { return over_cap_.size(); }
    size_t over_cap_txs() const noexcept { return over_cap_txs_; }
    //! The claimable chains in the order they are claimed in, and the transactions of one.
    std::span<const Chain> in_claim_order() const noexcept { return chains_; }
    std::span<const size_t> indices(const Chain& c) const noexcept {
        return std::span<const size_t>{indices_}.subspan(c.begin, c.size());
    }
    //! The chains over the cap.
    std::span<const Chain> over_cap() const noexcept { return over_cap_; }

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
    //! What running one transaction is taken to cost, when the chains are claimed weighted: a gas limit of its own
    //! (300,000 is about where a transaction stops being cheap), not measured.
    static constexpr uint64_t kPerTxGas = 300'000;
    uint64_t weight_(const Chain& c) const noexcept {
        return weighted_ ? std::max(c.gas, static_cast<uint64_t>(c.size()) * kPerTxGas) : c.gas;
    }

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
    bool weighted_{false};
    bool sealed_{false};
    std::vector<Entry> entries_;  // until seal()
    std::vector<size_t> indices_;  // the chains' transactions, one chain after another
    std::vector<Chain> chains_;    // within the cap, in claim order
    std::vector<Chain> over_cap_;  // beyond it
    size_t built_{0};
    size_t claimable_txs_{0}, over_cap_txs_{0};
    size_t max_chain_txs_{0};       //!< the most transactions in one claimable chain
    uint64_t max_chain_gas_{0};     //!< ...and the greatest sum of gas limits one carries
    std::unique_ptr<std::atomic<uint8_t>[]> taken_;  // one flag per entry of chains_
    std::atomic<size_t> cursor_{0};                    // every chain below it is taken
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
