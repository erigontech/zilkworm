// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --front-overlap: the per-transaction front work of one engine_newPayload,
// taken off the engine thread. The engine thread hex-decodes the payload's
// transactions and hands the bytes to front_begin() (BlockPipeline); a driver
// thread runs them through the front pool -- RLP decode, the transaction hash
// (keccak of the raw bytes, seeded into the transaction's cache so stamp_block
// and every later consumer read it instead of re-encoding) and sender
// recovery -- while the engine thread goes on to the withdrawals, the
// transactions root, the header hash and the ancestors. execute() joins the
// pass where the serial pass would recover the senders, so speculation
// starts as soon as they are in.

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/certain_prefetch.hpp>
#include <zilk_core/node/index_trie.hpp>

namespace zilkworm::host {

//! One pass, from dispatch to its last sender. Move-only: the engine thread
//! hands it to execute(). An empty (default) pass does nothing, which is how
//! the engine API runs with --front-overlap off, and how a payload answers
//! before its pass was dispatched.
class FrontPass {
  public:
    FrontPass() noexcept = default;
    ~FrontPass();
    FrontPass(FrontPass&& o) noexcept;
    FrontPass& operator=(FrontPass&& o) noexcept;
    FrontPass(const FrontPass&) = delete;
    FrontPass& operator=(const FrontPass&) = delete;

    //! What the engine thread may read before the decode has finished.
    size_t n() const noexcept { return st_ ? st_->n : 0; }
    bool active() const noexcept { return st_ != nullptr; }
    //! A decode failed: the payload is malformed, as if the engine thread had
    //! decoded it itself (the caller answers kBadSnapshot, never reaches the
    //! transactions). Knowable after wait_hashes().
    bool failed() const noexcept {
        return st_ != nullptr && st_->failed.load(std::memory_order_acquire);
    }
    //! The raw bytes the pass was handed, still owned here (never written
    //! after dispatch): the engine thread builds the transactions root from
    //! them beside the pass.
    const std::vector<silkworm::Bytes>& raw() const noexcept { return st_->raw; }
    //! The raw bytes' keccak per transaction, after wait_hashes().
    const std::vector<evmc::bytes32>& hashes() const noexcept { return st_->hashes; }
    //! The decoded transactions, after wait_hashes(). Sized at dispatch, each
    //! element written once by its phase-A task; phase B touches the sender
    //! only, so any other field is safe to read beside it. The engine API's
    //! versioned-hash check reads the blob hashes here; take_txs() moves them
    //! out, so this view is for before that.
    const std::vector<silkworm::Transaction>& txs() const noexcept { return st_->txs; }

    //! --payload-scan: a pass fed while the scan runs (front_stream_begin). Its workers hex-decode
    //! each transaction and hash its trie leaf too, so raw() is readable only after wait_hashes().
    bool streamed() const noexcept { return st_ != nullptr && st_->streamed; }
    //! Transaction i's hex (i == the count fed so far): read until wait_hashes() returns.
    void feed(size_t i, std::string_view hex) noexcept {
        if (st_ == nullptr) return;
        st_->hex[i] = hex;
        st_->fed.store(i + 1, std::memory_order_release);
    }
    //! The scan gave up: the workers stop waiting for more.
    void abort_feed() noexcept {
        if (st_ == nullptr) return;
        st_->feed_abort.store(true, std::memory_order_release);
        st_->cancel.store(true, std::memory_order_relaxed);
    }
    //! The engine thread, its feed done, takes phase A items too until none is left unclaimed
    //! (after the driver has sized the pass).
    void help() noexcept;
    //! Phase A of a streamed pass, as one worker: claims items, waits for each to be fed. The last
    //! item's finisher computes the root and flags hashes_ready.
    struct State;
    static void stream_work(State& st, bool engine = false) noexcept;
    //! A transaction's hex was not "0x" + even hex digits: the full parser answers. After wait_hashes().
    bool hex_bad() const noexcept { return st_ != nullptr && st_->hex_bad.load(std::memory_order_acquire); }
    //! A streamed pass's timeline from dispatch, us: driver up, sized, first item, phase A + root done;
    //! then the items the engine thread took. After wait_hashes().
    int64_t born_ns() const noexcept { return st_->born_ns.load(std::memory_order_relaxed); }
    std::array<int64_t, 5> stream_us() const noexcept {
        const int64_t b = st_->born_ns.load(std::memory_order_relaxed);
        auto us = [b](const std::atomic<int64_t>& t) { return (t.load(std::memory_order_relaxed) - b) / 1000; };
        return {us(st_->drv_ns), us(st_->sized_ns), us(st_->first_ns), us(st_->a_end_ns),
                st_->helped.load(std::memory_order_relaxed)};
    }
    //! The transactions root, after wait_hashes() of a streamed pass that is not hex_bad().
    const evmc::bytes32& tx_root() const noexcept { return st_->tx_root; }

    //! Decodes and hashes done (senders may still be running).
    void wait_hashes() noexcept;
    //! Everything, senders included.
    void wait() noexcept;
    //! The pass's own wall, dispatch to its last flag, in microseconds. After
    //! wait() (0 before, and for an empty pass).
    int64_t wall_us() const noexcept {
        if (st_ == nullptr || st_->born_ns.load(std::memory_order_relaxed) == 0) return 0;
        return (st_->end_ns.load(std::memory_order_acquire) - st_->born_ns.load(std::memory_order_relaxed)) / 1000;
    }
    //! --p4-certain: the block's arm, and its number for the meters. Both fixed at dispatch.
    bool certain() const noexcept { return st_ != nullptr && st_->certain; }
    uint64_t block_number() const noexcept { return st_ != nullptr ? st_->block_number : 0; }
    //! --pool-senders: the block's arm, the senders the pool gave (hits), and the 1/64
    //! recomputes that disagreed with it (a wrong one never stands; 0 expected always).
    bool pool_senders() const noexcept { return st_ != nullptr && st_->pool_senders_arm; }
    size_t pool_sender_hits() const noexcept { return st_ != nullptr ? st_->pool_sender_hits : 0; }
    uint32_t pool_sender_bad() const noexcept {
        return st_ != nullptr ? st_->pool_sender_bad.load(std::memory_order_relaxed) : 0;
    }
    //! The transactions, after wait(). Leaves the pass empty of them; the
    //! hashes stay readable for the pool's stamp.
    std::vector<silkworm::Transaction> take_txs() noexcept;

    //! The payload is answered without executing it (a decode that failed, an
    //! early INVALID, a block kept for a forkchoice): the senders are nobody's
    //! business, and phase B stops taking more of them as soon as it sees
    //! this. Best effort: a recovery already running finishes.
    void cancel() noexcept {
        if (st_ != nullptr) st_->cancel.store(true, std::memory_order_relaxed);
    }

    //! Shared with the driver. The transaction objects are written by exactly
    //! one task each (phase A: the decode and the hash; phase B: the sender),
    //! and the engine thread reads a transaction's other fields beside phase B
    //! and all of it after wait(): never two writers on one field.
    struct State {
        size_t n{0};
        std::vector<silkworm::Bytes> raw;
        std::vector<silkworm::Transaction> txs;
        std::vector<evmc::bytes32> hashes;
        std::atomic<bool> failed{false};
        std::atomic<bool> cancel{false};
        std::atomic<bool> hashes_ready{false};
        std::atomic<bool> done{false};
        // --p4-certain: the block's arm and number (fixed before the driver starts), and each transaction's
        // certain reads, built by its phase-B task.
        bool certain{false};
        uint64_t block_number{0};
        std::vector<std::vector<CertainJob>> tx_jobs;
        //! steady_clock ns: the dispatch, and the driver's last flag. The
        //! engine thread reads the wall between them after wait() for the
        //! VALID line's "us"."front".
        std::atomic<int64_t> born_ns{0}, end_ns{0};
        // --payload-scan streaming (front_stream_begin): hex[i] is set before fed > i.
        bool streamed{false};
        std::vector<std::string_view> hex;
        std::atomic<size_t> fed{0};
        std::atomic<bool> feed_abort{false};
        std::atomic<bool> hex_bad{false};
        std::unique_ptr<IndexTrie> trie;
        std::vector<silkworm::Bytes> leaf_refs;
        evmc::bytes32 tx_root{};
        std::atomic<size_t> next_item{0}, items_done{0};  // phase A's items: claimed, finished
        std::atomic<bool> sized{false};                     // the driver has sized raw/txs/hashes/leaf_refs/trie
        //! steady_clock ns: the driver past its gate, the pass sized, the first item, phase A's end (root in).
        std::atomic<int64_t> drv_ns{0}, sized_ns{0}, first_ns{0}, a_end_ns{0};
        std::atomic<int64_t> helped{0};  // phase A items the engine thread took
        // --pool-senders: the arm; the pool's sender per hash it held (pool_held[i] = 1), filled by
        // the driver after phase A; the hits, and the 1/64 recomputes that disagreed.
        bool pool_senders_arm{false};
        std::vector<evmc::address> pool_snd;
        std::vector<uint8_t> pool_held;
        size_t pool_sender_hits{0};
        std::atomic<uint32_t> pool_sender_bad{0};
        std::mutex cv_mu;  // guards cv only; the flags are the truth
        std::condition_variable cv;

        void wait_flag(const std::atomic<bool>& f) noexcept {
            if (f.load(std::memory_order_acquire)) return;
            for (int i = 0; i < 2048; ++i) {
                if (f.load(std::memory_order_acquire)) return;
                std::this_thread::yield();
            }
            std::unique_lock lk{cv_mu};
            cv.wait(lk, [&] { return f.load(std::memory_order_acquire); });
        }
        void flag(std::atomic<bool>& f) noexcept {
            f.store(true, std::memory_order_release);
            std::lock_guard lk{cv_mu};
            cv.notify_all();
        }
    };

  private:
    friend class BlockPipeline;  // front_begin builds and drives one
    std::shared_ptr<State> st_;
    std::thread driver_;
};

}  // namespace zilkworm::host
