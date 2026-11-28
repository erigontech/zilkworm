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
// pass where the serial pass used to recover the senders, so speculation
// starts as soon as they are in.

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <zilk_core/core/types/transaction.hpp>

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
        //! steady_clock ns: the dispatch, and the driver's last flag. The
        //! engine thread reads the wall between them after wait() for the
        //! VALID line's "us"."front".
        std::atomic<int64_t> born_ns{0}, end_ns{0};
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
