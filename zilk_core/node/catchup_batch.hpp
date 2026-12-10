// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --catchup-commit-batch: catch-up blocks execute on an in-memory overlay of the not-yet-committed
// writes and land in batches on a flush thread; N 0 is no-commit mode (nothing is ever written).
// Threads, failure and crash behaviour: docs/host-exec/catchup-batch.md.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>

namespace zilkworm::host {

class WitnessStore;

//! Hashes every byte into every bit, so slot keys that differ only in the last byte do not pile into one shard.
template <typename T>
struct MemHash {
    size_t operator()(const T& v) const noexcept { return std::hash<std::string_view>{}(std::string_view{reinterpret_cast<const char*>(v.bytes), sizeof v.bytes}); }
};
struct SvHash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
    size_t operator()(const std::string& s) const noexcept { return std::hash<std::string_view>{}(std::string_view{s}); }
};
struct SvEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};

//! Blocks per flush transaction: bounds how long a flush holds the database and how far back a crash lands.
inline constexpr uint64_t kBatchChunkBlocks = 64;

//! Auto shape's block cap: a crash replays at most this many blocks. The chunk (one transaction) stays kBatchChunkBlocks.
inline constexpr uint32_t kAutoBatchBlocks = 1024;

//! Resolves --catchup-commit-batch and --catchup-commit-mem-gb together (table: docs/host-exec/catchup-batch.md).
//! _given: the flag was on the command line; _auto: its last value was 'auto'.
struct CatchupCommitChoice {
    uint32_t batch{1};     //!< the batch value the run gets
    bool mem_auto{false};  //!< the bound follows the machine
    bool demoted{false};   //!< --verify-account-trie demoted the auto batch
    //! True when the node chose the shape (no batch flag, or 'auto'): only that shape holds the block-cap promise
    //! (over_block_cap / flush_to_cap); an explicit N is batches of N with the flush overlapping.
    bool batch_auto{false};
};
inline CatchupCommitChoice resolve_catchup_commit(uint32_t batch, bool batch_auto, bool batch_given,
                                                  bool mem_auto, bool mem_given,
                                                  bool verify_account_trie) {
    const bool batch_auto_given = batch_auto;  // the flag's own value, before the default below
    if (!batch_given && !mem_given && !batch_auto && !mem_auto) {
        batch_auto = true;  // the node's default
    }
    if (batch_auto) {
        batch = kAutoBatchBlocks;
        if (!mem_auto && !mem_given) mem_auto = true;  // the bound auto-derives with the cap
    } else if (mem_auto && !batch_given) {
        batch = kAutoBatchBlocks;  // a bound alone is the batching shape
    }
    bool demoted = false;
    if (verify_account_trie && batch != 1 && !batch_given) {
        batch = 1;
        mem_auto = false;
        demoted = true;
    }
    // The shape is what the caller asked for, not what the default above filled in.
    return CatchupCommitChoice{batch, mem_auto, demoted, !batch_given || batch_auto_given};
}

class CatchupBatch final : public HostDb::Overlay {
  public:
    //! What the flush needs from the pipeline. after_commit fires on the flush thread once per landed block, in order;
    //! on_reset runs when a flush failed (head and caches back to the database); on_landed publishes the flush figures into
    //! the last-commit phase slots the next VALID line reads.
    struct LandedPhases {
        uint32_t begin_write{0}, block{0}, txn{0}, after{0};
        //! Steady point the chunk's commit made (syncs 0 or 1, sync_us what it took); sync_fails is the store's
        //! consecutive failed syncs (0 = healthy). sync_us is 64-bit: a hung fsync is minutes.
        uint32_t syncs{0}, sync_fails{0};
        uint64_t sync_us{0};
        //! The flush thread's own major faults over the chunk's commit, and the chunk's dirty
        //! bytes: the per-block commit_now's commit_majflt/commit_bytes, the flush thread's own.
        uint32_t majflt{0};
        uint64_t bytes{0};
    };
    struct Deps {
        HostDb* db{nullptr};
        WitnessStore* witness_store{nullptr};
        std::function<void(uint64_t)> after_commit;
        //! What a landing does (last-commit stamp, pool kick), done at append in no-commit mode. Engine thread.
        std::function<void(uint64_t, const BlockHeader&)> on_append;
        std::function<void()> on_reset;
        std::function<void(uint64_t blocks, uint32_t commit_ms, const LandedPhases& phases)> on_landed;
        //! Per-batch progress line (default stderr).
        std::function<void(const std::string&)> log;
    };

    struct Limits {
        //! Blocks between commits. 1: per-block commit (batch not engaged); 0: never commit; >= 2: batches.
        uint32_t max_blocks{1};
        //! Overlay bytes that force a commit; 0: unbounded.
        size_t max_bytes{0};
        //! The bound follows live memory (memory_budget.hpp); max_bytes holds the first derivation.
        bool auto_mem{false};
        //! The auto shape (see CatchupCommitChoice::batch_auto).
        bool auto_batch{false};
    };

    CatchupBatch() = default;  //!< idle: not started, the overlay answers nothing
    ~CatchupBatch() override;

    CatchupBatch(const CatchupBatch&) = delete;
    CatchupBatch& operator=(const CatchupBatch&) = delete;

    //! Arms the batch and starts its threads (none when max_blocks is 0; with 1 the pipeline never appends).
    void start(Deps deps, const Limits& limits);

    //! Stops and joins the flush and witness threads, persisting the witnesses of blocks the flush committed; unlanded
    //! blocks' staged witnesses go with the batch. Idempotent; the destructor's work, done early enough that d_ outlives the threads.
    void stop();
    //! True from start() until stop(): the pipeline routes write sets here instead of to the commit thread.
    bool active() const noexcept { return started_.load(std::memory_order_acquire); }
    //! The maps hold rows, landed or not: an overlay read can differ from a plain store read.
    bool holds_rows() const noexcept { return nonempty_.load(std::memory_order_relaxed); }
    //! No-commit mode: nothing is ever written, whatever asks.
    bool never_commit() const noexcept { return active() && never_.load(std::memory_order_relaxed); }

    //! The overlay's accounted bytes are at --catchup-commit-mem-gb (when set): the next block must not open its snapshot before
    //! the batch has landed what it can. Applies in both modes; in no-commit mode the caller refuses instead.
    bool over_mem_bound() const {
        if (!active() || lim_.max_bytes == 0) return false;
        return pending_bytes() >= lim_.max_bytes;
    }

    //! Blocks the database does not hold yet: pending plus the chunk landing now (a crash loses exactly these).
    size_t unlanded_blocks() const {
        std::lock_guard lk{mu_};
        return pending_.size() + inflight_.size();
    }

    //! Auto shape only: the catch-up may not run more than max_blocks ahead of the database. False for an explicit N
    //! (the cap is only the append trigger there), in no-commit mode and per-block. Engine thread.
    bool over_block_cap() const {
        if (!active() || never_commit()) return false;
        if (lim_.max_blocks <= 1) return false;
        if (!lim_.auto_batch) return false;  // an explicit N: the cap is the trigger, not a block-start wait
        return unlanded_blocks() >= lim_.max_blocks;
    }

    //! Auto memory mode: the pipeline replaces the bound on the engine thread before the block-start check (0: unbounded).
    void set_max_bytes(size_t bytes) noexcept { lim_.max_bytes = bytes; }
    //! Test only.
    size_t max_bytes() const noexcept { return lim_.max_bytes; }

    //! Batch mode only (no-commit takes append_overlay): one valid block's write set joins the batch; witness_staged: its witness was staged into the witness store, so the witness thread persists it now, in block order.
    void append(BlockWriteSet&& ws, bool witness_staged);
    //! No-commit only: the maps take the rows, the landing hooks fire; ws is left intact (nothing moves, nothing lands).
    void append_overlay(const BlockWriteSet& ws);

    //! Uncommitted blocks and the overlay's accounted bytes.
    size_t pending_blocks() const;
    size_t pending_bytes() const;

    //! Waits until everything pending has landed. No-commit mode: nothing, success.
    Result<void> flush_pending();

    //! flush_pending with a deadline: past it the pending blocks stay unlanded and *dropped carries their
    //! size (a chunk in flight is not dropped -- the caller's abandon lets it commit); the caller abandons
    //! the leftover (the next start replays it). A flush failure is the error. No-commit mode: nothing, success.
    Result<void> flush_pending_until(std::chrono::steady_clock::time_point deadline, size_t& dropped);

    //! Blocks the flush has landed over the batch's life (the reclaim generations' counter).
    uint64_t landed_blocks() const {
        std::lock_guard lk{mu_};
        return blocks_landed_;
    }

    //! Arms the flush and waits only until the overlay is under the byte bound (not for the whole backlog: that held
    //! EngineApi::mu_). A flush failure while waiting is the error. No-commit: nothing. Engine thread, between blocks.
    Result<void> flush_to_bound();

    //! Block-cap twin of flush_to_bound: waits until fewer than max_blocks blocks are unlanded (a popped chunk is not
    //! landed until its transaction commits). Only the auto shape asks; never in no-commit mode. Engine thread, between blocks.
    Result<void> flush_to_cap();

    //! Arms the drain and returns without waiting. A parked catch-up loop calls it (nothing else lands a batch under the cap);
    //! a failed drain stands in err_ for take_error(). No-op in no-commit mode and with nothing pending.
    void arm_flush();

    //! The failed flush's error, once, then abandon_uncommitted() on the calling thread (execute() calls it at its start:
    //! no block is executing then). flush_due_ is cleared only when an error is taken; clearing it on every block start raced the flush's cv wait.
    std::optional<Error> take_error() {
        std::optional<Error> e;
        {
            std::lock_guard lk{mu_};
            e = std::move(err_);
            err_.reset();
            if (e) flush_due_ = false;
        }
        if (e) abandon_uncommitted();
        return e;
    }

    //! Engine thread, between blocks: drops landed rows; before_drop (the flat cache's bump_epoch) runs under mu_ just before each drop. True if dropped.
    bool reclaim(const std::function<void()>& before_drop = {}) {
        if (!nonempty_.load(std::memory_order_relaxed)) return false;
        if (never_commit()) return false;
        std::lock_guard lk{mu_};
        if (pending_.empty() && !flushing_.load(std::memory_order_relaxed)) {
            gas_ = 0;
            window_start_ = std::chrono::steady_clock::time_point{};
            old_mark_ = 0;
            if (before_drop) before_drop();
            clear_maps_();  // holds mu_: an append must not join the maps mid-swap
            return true;
        }
        bool dropped = false;
        if (old_any_.load(std::memory_order_relaxed) && blocks_landed_ >= old_mark_) {
            if (before_drop) before_drop();
            retire_old_();
            dropped = true;
        }
        if (!old_any_.load(std::memory_order_relaxed) && cur_any_.load(std::memory_order_relaxed)) {
            rotate_();
            old_mark_ = blocks_appended_;
        }
        return dropped;
    }

    //! Drops everything uncommitted (pending, maps, staged witnesses) and runs on_reset. Engine thread only. The flush is
    //! halted first (the drain honors it: it stops after the chunk in flight), and that chunk is waited out -- it
    //! commits -- so nothing lands behind the drop.
    void abandon_uncommitted();

    //! Sleeps until the chunk in flight has committed (no halt, no drop): the stop drain counts it.
    void wait_inflight() {
        while (flushing_.load(std::memory_order_acquire)) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    //! Test only: every chunk fails with this error until disarmed (nothing lands, the real failure path runs).
    void fail_flush_for_test(Error e) {
        std::lock_guard lk{mu_};
        fail_flush_with_ = e;
        cv_.notify_all();
    }
    void disarm_fail_for_test() {
        std::lock_guard lk{mu_};
        fail_flush_with_.reset();
    }

    //! Test only: blocks per chunk transaction (default kBatchChunkBlocks).
    void set_chunk_blocks_for_test(uint32_t n) noexcept { chunk_blocks_.store(n, std::memory_order_relaxed); }
    //! Test only: the flush lands at most n more chunks, then holds (-1: unlimited); n > 0 also arms a drain.
    void step_flush_for_test(int n) {
        {
            std::lock_guard lk{mu_};
            flush_budget_.store(n, std::memory_order_relaxed);
            if (n != 0) flush_due_ = true;
        }
        cv_.notify_all();
    }
    //! Test only: blocks the maps hold rows for, both generations (the hash index has one row per block).
    size_t overlay_blocks_for_test() const;

    //! Test only: holds the flush thread (a chunk in flight finishes); whatever is pending then is what a crash loses.
    void pause_flush_for_test(bool pause) {
        {
            std::lock_guard lk{mu_};
            paused_.store(pause, std::memory_order_relaxed);
        }
        cv_.notify_all();
    }

    //! Test only: freezes a popped chunk in flight (before its commit) until released -- the state the
    //! stop deadline runs against. Set it before the flush may pop, release from another thread.
    void hold_inflight_for_test(bool hold) {
        {
            std::lock_guard lk{mu_};
            inflight_hold_ = hold;
        }
        cv_.notify_all();
    }

    // ---- HostDb::Overlay (the read side): each lookup locks its shard, copies or shares, and releases.
    Hit account(const evmc::address&, AccountRow& out) const noexcept override;
    Hit storage(const evmc::address&, const evmc::bytes32&, evmc::bytes32& out) const noexcept override;
    std::shared_ptr<const Bytes> code(const evmc::bytes32&) const noexcept override;
    std::shared_ptr<const Bytes> node(const evmc::bytes32&) const noexcept override;
    NodeAt node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override;
    std::shared_ptr<const Bytes> body(const evmc::bytes32&) const noexcept override;
    std::optional<uint64_t> number_by_hash(const evmc::bytes32&) const noexcept override;

  private:
    //! Per-account entry: the row as the batch leaves it, whether a pending block deleted the account, its written slots.
    struct AccountState {
        std::optional<AccountRow> row;  //!< nullopt: covered, absent
        bool deleted{false};
        bool wiped{false};  //!< a delete cleared its slots: older generations and the database hold none the slots below do not
        //! nullopt values are covered absences (put_storage of a zero).
        std::unordered_map<evmc::bytes32, std::optional<evmc::bytes32>, MemHash<evmc::bytes32>> slots;
    };
    struct PathNode {
        evmc::bytes32 hash{};
        std::shared_ptr<const Bytes> rlp;
    };

    //! One generation of one shard's rows.
    struct Maps {
        std::unordered_map<evmc::address, AccountState, MemHash<evmc::address>> accounts;
        std::unordered_map<evmc::bytes32, std::shared_ptr<const Bytes>, MemHash<evmc::bytes32>> codes;
        std::unordered_map<std::string, PathNode, SvHash, SvEq> nodes_path;
        std::unordered_map<evmc::bytes32, std::shared_ptr<const Bytes>, MemHash<evmc::bytes32>> nodes_hash;
        std::unordered_map<evmc::bytes32, std::shared_ptr<const Bytes>, MemHash<evmc::bytes32>> bodies;
        std::unordered_map<evmc::bytes32, uint64_t, MemHash<evmc::bytes32>> hash2num;
        size_t rows() const { return accounts.size() + codes.size() + nodes_path.size() + nodes_hash.size() + bodies.size() + hash2num.size(); }
        void swap(Maps& o) noexcept {
            accounts.swap(o.accounts);
            codes.swap(o.codes);
            nodes_path.swap(o.nodes_path);
            nodes_hash.swap(o.nodes_hash);
            bodies.swap(o.bodies);
            hash2num.swap(o.hash2num);
        }
    };

    //! Sharded so readers and the engine thread's appends do not serialise; one shard holds every table keyed by the same bytes.
    //! cur takes appends; old is the frozen generation awaiting its landing; a read asks cur, then old, then the database.
    static constexpr size_t kShards = 64;
    struct Shard {
        mutable std::mutex mu;
        Maps cur, old;
    };

    //! One block's rows into the maps in write-set order (last write wins) and its bytes into bytes_.
    void apply_(const BlockWriteSet& ws);
    //! Empties both generations; the entries are swapped out under the shard locks and freed on a thread of their own (~100 ms).
    void clear_maps_();
    //! Drops the old generation (same freeing).
    void retire_old_();
    //! Old (empty) takes the current generation. Engine thread, under mu_.
    void rotate_();
    //! Frees swapped-out generations on a thread of their own, then trims.
    void release_(std::unique_ptr<std::array<Maps, 2 * kShards>> husks, size_t held);
    //! One trigger to one drained batch.
    void flush_run_();
    //! Commits all of pending in chunk transactions. False on the first failure (batch reset, err_ set).
    bool commit_pending_();
    //! Abandons the batch, records err_, runs on_reset.
    bool fail_(std::vector<BlockWriteSet>& chunk, Error e);
    //! Engine thread only, via take_error() / abandon_uncommitted().
    void abandon();
    //! Persists staged witnesses in block order.
    void witness_run_();

    //! Reads use the const form; append and clear take the same shard through shard_w_.
    const Shard& shard_(const void* bytes, size_t n) const noexcept {
        const size_t h = std::hash<std::string_view>{}(std::string_view{static_cast<const char*>(bytes), n});
        return shards_[h % kShards];
    }
    Shard& shard_w_(const void* bytes, size_t n) const noexcept {
        return const_cast<Shard&>(shard_(bytes, n));
    }

    Deps d_;
    Limits lim_{};
    std::atomic<bool> started_{false};
    std::atomic<bool> never_{false};
    std::atomic<bool> stop_{false};
    std::atomic<bool> paused_{false};  //!< test only: the flush thread holds
    bool inflight_hold_{false};  //!< test only, under mu_: a popped chunk freezes before its commit
    std::atomic<uint32_t> chunk_blocks_{static_cast<uint32_t>(kBatchChunkBlocks)};  //!< test only
    std::atomic<int> flush_budget_{-1};  //!< test only: chunks the flush may still land (-1: unlimited)
    std::atomic<bool> halted_{false};  //!< between take_error() and abandon_uncommitted():
                                       //!< the flush thread sleeps, so it cannot commit
                                       //!< the chunks the abandon is dropping

    //! Guards pending, the accounting and the witness queue; the maps have their shard locks.
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<BlockWriteSet> pending_;
    size_t bytes_{0};
    uint64_t gas_{0};
    std::chrono::steady_clock::time_point window_start_{};
    std::deque<uint64_t> witness_q_;  //!< staged witnesses to persist, block order
    //! Block numbers of the chunk landing now: out of pending_ between the drain's pop and its commit (back in on failure).
    std::vector<uint64_t> inflight_;
    //! Last block number a chunk transaction committed: the witness thread's stop pass persists only up to it.
    uint64_t committed_to_{0};
    //! Set by stop() once the flush thread is joined, so committed_to_ is final for the witness thread's stop pass.
    std::atomic<bool> flush_stopped_{false};
    //! A trigger was seen: the flush drains everything that arrives while it works (one trigger per append would spin).
    bool flush_due_{false};
    std::atomic<bool> flushing_{false};  //!< a chunk transaction is in flight
    std::optional<Error> err_;           //!< the flush that failed, until execute() takes it
    std::optional<Error> fail_flush_with_;  //!< test only: the next chunk fails with this

    //! False while the maps are empty: reads then pay one relaxed load and no lock.
    std::atomic<bool> nonempty_{false};
    std::atomic<bool> cur_any_{false}, old_any_{false};  //!< the generations hold rows
    //! Under mu_; old_mark_ = blocks_appended_ at the freeze: old goes once that many have landed.
    uint64_t blocks_appended_{0}, blocks_landed_{0}, old_mark_{0};

    std::array<Shard, kShards> shards_;
    std::thread flush_;
    std::thread witness_;
    //! Last landed chunk's figures, for the per-batch line and the last-commit hand-over.
    std::atomic<uint32_t> last_commit_ms_{0};
    //! Blocks the draining (or just drained) flush carried.
    std::atomic<uint64_t> landed_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC