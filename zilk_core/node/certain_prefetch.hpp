// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --p4-certain: a block's certain keys read at arrival, beside its execution and ahead of the workers. The
// front pass names them once it has decoded the transactions and recovered the senders; a small pool of readers
// takes them in issue order. Reads only: a flat-cache probe, or mdbx when the cache lacks the key, with a fill
// only while the cache is tagged with the head the read transaction sees. Nothing here can change an answer.
// --spec-scout feeds the same readers: scout_add queues the keys a scout run missed (taken before the certain list).

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/thread_pool.hpp>  // cpus::restore_startup
#include <zilk_core/node/warm_recorder.hpp>  // WarmKey

namespace zilkworm::host {

//! One read of a block's certain keys: the key, and whether the account's code body follows (a `to`).
struct CertainJob {
    WarmKey key;
    bool then_code{false};
};

//! The reads one transaction is certain to make: its sender; its `to` and (flagged) that account's code; its
//! access list's accounts and slots; its EIP-7702 authorization targets (a zero address delegates nothing).
inline std::vector<CertainJob> certain_tx_jobs(const silkworm::Transaction& tx) {
    std::vector<CertainJob> out;
    std::optional<evmc::address> sender;
    try {
        sender = tx.sender();
    } catch (...) {
    }
    if (sender) out.push_back({WarmKey::account(*sender), false});
    if (tx.to) out.push_back({WarmKey::account(*tx.to), true});
    for (const auto& e : tx.access_list) {
        out.push_back({WarmKey::account(e.account), false});
        for (const auto& k : e.storage_keys) out.push_back({WarmKey::slot(e.account, k), false});
    }
    for (const auto& a : tx.authorizations) {
        if (!evmc::is_zero(a.address)) out.push_back({WarmKey::account(a.address), false});
    }
    return out;
}

//! The block's reads to issue, in transaction order, each key once. per_tx[i] is tx i's (certain_tx_jobs);
//! skip[i] = 1: the pool pre-executed tx i on this head, so nothing is issued for it. A key another transaction
//! reads stays, and keeps a `to`'s code follow-up if any occurrence had one.
inline std::vector<CertainJob> certain_merge(const std::vector<std::vector<CertainJob>>& per_tx,
                                                const std::vector<uint8_t>& skip) {
    std::vector<CertainJob> out;
    size_t n = 0;
    for (const auto& v : per_tx) n += v.size();
    std::unordered_map<WarmKey, size_t, WarmKeyHash> at;
    out.reserve(n);
    at.reserve(n);
    for (size_t i = 0; i < per_tx.size(); ++i) {
        if (i < skip.size() && skip[i] != 0) continue;
        for (const auto& j : per_tx[i]) {
            const auto [it, inserted] = at.try_emplace(j.key, out.size());
            if (inserted) {
                out.push_back(j);
            } else if (j.then_code) {
                out[it->second].then_code = true;
            }
        }
    }
    return out;
}

//! Per transaction: 1 where its hash is in `warmed` (the pool pre-executed it on this head). `warmed` is sorted in place.
inline std::vector<uint8_t> certain_skip_mask(const std::vector<evmc::bytes32>& hashes,
                                             std::vector<evmc::bytes32>& warmed) {
    std::vector<uint8_t> skip(hashes.size(), 0);
    if (warmed.empty()) return skip;
    std::sort(warmed.begin(), warmed.end());
    for (size_t i = 0; i < skip.size(); ++i) skip[i] = std::binary_search(warmed.begin(), warmed.end(), hashes[i]);
    return skip;
}

//! The reader pool: `threads` threads for life. publish() hands them a block's jobs (the front pass); finish()
//! takes the block's figures and stops its readers (execute(), once its workers are done). The newest publish
//! replaces whatever was pending: one block executes at a time, and only its workers read the keys.
class CertainPrefetch {
  public:
    struct Stats {
        uint64_t n{0};    //!< reads issued (an account's code follow-up counts one)
        uint64_t hit{0};  //!< of them the flat cache answered
        uint64_t us{0};   //!< the readers' time over the keys
        uint64_t scout_keys{0};  //!< distinct keys scout_add queued
        uint64_t scout_n{0};     //!< the scout keys' reads issued (as n)
        uint64_t scout_us{0};    //!< the readers' time over them
    };

    //! `prewake`: --prewake's waker (null when off); an idle reader it nudges spins
    //! kPrewakeSpinUs on its core and waits again.
    CertainPrefetch(HostDb& db, FlatCache& flat, unsigned threads, Prewake* prewake = nullptr)
        : db_{db}, flat_{flat}, prewake_{prewake}, readers_{std::max(1u, threads)} {
        if (prewake_ != nullptr) prewake_->attach(cv_, static_cast<unsigned>(readers_.size()));
        for (auto& t : readers_) t = std::thread([this] { run_(); });
    }
    ~CertainPrefetch() {
        {
            std::lock_guard lk{mu_};
            stop_all_ = true;
            ++gen_;
            if (active_ != nullptr) active_->stop.store(true, std::memory_order_relaxed);  // no reader runs a key past the join
        }
        cv_.notify_all();
        for (auto& t : readers_) {
            if (t.joinable()) t.join();
        }
    }
    CertainPrefetch(const CertainPrefetch&) = delete;
    CertainPrefetch& operator=(const CertainPrefetch&) = delete;

    //! A block's jobs; nothing published for an empty list. The readers drop whatever the previous publish held.
    //! A publish for a block whose execution already ended (a late front driver) is dropped: its workers are gone.
    void publish(uint64_t block_number, std::vector<CertainJob> jobs) {
        if (jobs.empty()) return;
        std::lock_guard lk{mu_};
        ++published_;
        if (block_number != 0 && block_number == finished_) return;
        std::shared_ptr<ScoutQ> scout;
        if (active_ != nullptr) {
            active_->stop.store(true, std::memory_order_relaxed);
            if (active_->number == block_number) scout = active_->scout;  // the block's scout keys stay queued
        }
        active_ = std::make_shared<Block>();
        active_->number = block_number;
        active_->jobs = std::move(jobs);
        active_->scout = scout != nullptr ? std::move(scout) : std::make_shared<ScoutQ>();
        ++gen_;
        cv_.notify_all();
    }

    //! --spec-scout: keys a scout run of `block_number` missed, read before the certain list, each key once a block.
    //! Only the workers of the executing block call it, before its finish(): with no active block it becomes the
    //! active one (a re-execution of a finished number included); another block's list is never displaced.
    //! Returns the keys newly queued.
    size_t scout_add(uint64_t block_number, std::span<const CertainJob> jobs) {
        if (block_number == 0 || jobs.empty()) return 0;
        std::lock_guard lk{mu_};
        if (stop_all_) return 0;
        if (active_ != nullptr && active_->number != block_number) return 0;
        if (active_ == nullptr) {
            active_ = std::make_shared<Block>();
            active_->number = block_number;
            active_->scout = std::make_shared<ScoutQ>();
        }
        ScoutQ& q = *active_->scout;
        size_t added = 0;
        for (const auto& j : jobs) {
            if (!q.seen.insert(j.key).second) continue;
            q.jobs.push_back(j);
            ++added;
        }
        if (added != 0) {
            ++gen_;  // readers waiting for this block's next keys wake
            cv_.notify_all();
        }
        return added;
    }

    //! The block ended without a verdict (SYNCING, an error): its readers stop, but it is not finished --
    //! the same block is retried, and the retry's publish must land (finished_ would drop it).
    void abort(uint64_t block_number) {
        std::lock_guard lk{mu_};
        if (active_ != nullptr && active_->number == block_number) {
            active_->stop.store(true, std::memory_order_relaxed);
            active_ = nullptr;
            ++gen_;
        }
        cv_.notify_all();
    }

    //! The block's execution is over: its readers stop at their next key. Zeros when this block was never
    //! published or was superseded. `us` counts only what had been read by now.
    Stats finish(uint64_t block_number) {
        Stats s;
        std::lock_guard lk{mu_};
        finished_ = block_number;
        if (active_ != nullptr && active_->number == block_number) {
            s.n = active_->n.load(std::memory_order_relaxed);
            s.hit = active_->hit.load(std::memory_order_relaxed);
            s.us = active_->ns.load(std::memory_order_relaxed) / 1000;
            s.scout_keys = active_->scout->seen.size();
            s.scout_n = active_->scout->n.load(std::memory_order_relaxed);
            s.scout_us = active_->scout->ns.load(std::memory_order_relaxed) / 1000;
            active_->stop.store(true, std::memory_order_relaxed);
            active_ = nullptr;
            ++gen_;  // wake the readers to wait for the next block
        }
        cv_.notify_all();
        return s;
    }

    //! The published block's figures so far (a test; readers keep counting).
    Stats stats() const {
        Stats s;
        std::lock_guard lk{mu_};
        if (active_ != nullptr) {
            s.n = active_->n.load(std::memory_order_relaxed);
            s.hit = active_->hit.load(std::memory_order_relaxed);
            s.us = active_->ns.load(std::memory_order_relaxed) / 1000;
            s.scout_keys = active_->scout->seen.size();
            s.scout_n = active_->scout->n.load(std::memory_order_relaxed);
            s.scout_us = active_->scout->ns.load(std::memory_order_relaxed) / 1000;
        }
        return s;
    }

    //! Whether a block's jobs are still published (a test).
    bool active() const {
        std::lock_guard lk{mu_};
        return active_ != nullptr;
    }

    //! Publishes attempted so far, dropped ones included (a test: proves a front driver got that far).
    uint64_t published() const {
        std::lock_guard lk{mu_};
        return published_;
    }

    //! Spin slices actually run (a test: note_spin counts the entries, this the busy ones).
    uint64_t spin_slices() const noexcept { return spin_slices_.load(std::memory_order_relaxed); }

    //! Test only: runs after a chunk's reader is taken and before its read transaction opens -- the
    //! window a head move must not slip through.
    std::function<void()> on_chunk_for_test;
    //! Test only: opens the chunk's read transaction in place of the database (a failure path).
    std::function<Result<HostDb::Txn>()> begin_read_for_test;

  private:
    static constexpr size_t kChunk = 64;  //!< keys per read transaction

    //! A block's scout keys: jobs, next and seen under mu_ (they grow while readers take them).
    struct ScoutQ {
        std::vector<CertainJob> jobs;
        size_t next{0};
        std::unordered_set<WarmKey, WarmKeyHash> seen;
        std::atomic<uint64_t> n{0}, ns{0};
    };

    struct Block {
        uint64_t number{0};
        std::vector<CertainJob> jobs;
        std::atomic<size_t> next{0};
        std::atomic<uint64_t> n{0}, hit{0}, ns{0};  //!< certain jobs only
        std::atomic<bool> stop{false};
        std::shared_ptr<ScoutQ> scout;  //!< never null; shared with a re-publish of the same block
    };

    //! Scout jobs a reader took and did not read: back on the queue, which a re-publish of the block shares. A stop
    //! wakes the readers; a failed read does not (a retry would fail alike: the next scout_add wakes them).
    void requeue_scout_(const Block& b, std::span<const CertainJob> rest, bool wake) noexcept {
        if (rest.empty()) return;
        try {
            std::lock_guard lk{mu_};
            b.scout->jobs.insert(b.scout->jobs.end(), rest.begin(), rest.end());
            if (wake) ++gen_;
        } catch (...) {
        }
        if (wake) cv_.notify_all();
    }

    //! Up to kChunk scout jobs of `b`, taken under mu_.
    void take_scout_(const Block& b, std::vector<CertainJob>& out) {
        out.clear();
        std::lock_guard lk{mu_};
        ScoutQ& q = *b.scout;
        while (q.next < q.jobs.size() && out.size() < kChunk) out.push_back(q.jobs[q.next++]);
    }

    void run_() noexcept {
        cpus::restore_startup();
        uint64_t seen = 0, prewake_seen = 0;
        const auto nudged = [&] { return prewake_ != nullptr && prewake_->nudged(prewake_seen); };
        for (;;) {
            std::shared_ptr<Block> b;
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return stop_all_ || (active_ != nullptr && gen_ != seen) || nudged(); });
                if (stop_all_) return;
                if (!(active_ != nullptr && gen_ != seen)) {  // nudged and no block: spin
                    prewake_seen = prewake_->epoch();
                    prewake_->note_spin();
                    // finish()/abort() bumped gen_ behind the last block: the spin ends on the wake's
                    // next epoch or the next publish, never on those bumps.
                    seen = gen_.load(std::memory_order_relaxed);
                    lk.unlock();  // never spin under the pool's lock
                    // Poll in slices: a block published mid-spin starts at once, never after the spin.
                    uint64_t slices = 0;
                    const auto end = std::chrono::steady_clock::now() + std::chrono::microseconds(kPrewakeSpinUs);
                    while (prewake_->epoch() == prewake_seen && gen_.load(std::memory_order_relaxed) == seen &&
                           std::chrono::steady_clock::now() < end) {
                        prewake_spin_us(kPrewakeSpinSliceUs);
                        ++slices;
                    }
                    spin_slices_.fetch_add(slices, std::memory_order_relaxed);
                    continue;
                }
                b = active_;
                seen = gen_.load(std::memory_order_relaxed);
            }
            read_block_(b);
            // A wake that landed while this reader was busy was for nothing: it was runnable all along.
            if (prewake_ != nullptr) prewake_seen = prewake_->epoch();
        }
    }

    //! One chunk: its own read transaction, and a flat reader only while the cache is tagged with the head
    //! the transaction sees -- a fill from another head could disagree with the workers' answer.
    void read_block_(const std::shared_ptr<Block>& b) noexcept {
        std::vector<CertainJob> scout;
        for (;;) {
            if (b->stop.load(std::memory_order_relaxed)) return;
            try {
                take_scout_(*b, scout);
            } catch (...) {
                scout.clear();
            }
            if (scout.empty() && b->next.load(std::memory_order_relaxed) >= b->jobs.size()) return;
            // The reader comes first (FlatCache's rule: a handle for reads that begin now, before the
            // transaction that serves its misses, so a head move after this point drops its fills), and
            // the tag is checked after the transaction: a mismatch leaves it inert.
            auto fail = [&] { requeue_scout_(*b, scout, false); };
            FlatCache::Reader candidate;
            try {
                candidate = flat_.reader(FlatCache::Src::kBlock);
                if (on_chunk_for_test) on_chunk_for_test();  // a test moves the head here
            } catch (...) {
                fail();
                return;
            }
            std::optional<HostDb::Txn> rt;
            try {
                // The pipeline's own reader: a batched catch-up's overlay when one is live, the
                // database's rows otherwise -- the same answer the workers read.
                auto r = begin_read_for_test ? begin_read_for_test() : db_.begin_read_overlay();
                if (!r) {
                    fail();
                    return;
                }
                rt.emplace(std::move(*r));
            } catch (...) {
                fail();
                return;
            }
            size_t done = 0;
            try {
                const Meta m = db_.get_meta(*rt);
                const auto tag = flat_.tag();
                FlatCache::Reader reader;
                if (tag.valid && tag.number == m.head && tag.hash == m.head_hash) reader = candidate;
                DbHostBackend be{db_, *rt};
                be.set_flat_cache(reader);
                std::atomic<uint64_t>& ns = scout.empty() ? b->ns : b->scout->ns;
                auto timed = [&](const CertainJob& j) {
                    const auto t0 = std::chrono::steady_clock::now();
                    try {
                        read_one_(be, j);
                    } catch (...) {
                    }
                    ns.fetch_add(
                        static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now() - t0).count()),
                        std::memory_order_relaxed);
                };
                // One source a chunk, so its counts are that source's.
                for (; done < scout.size() && !b->stop.load(std::memory_order_relaxed); ++done) timed(scout[done]);
                if (done < scout.size()) {
                    const size_t from = done;
                    done = scout.size();
                    requeue_scout_(*b, std::span<const CertainJob>{scout}.subspan(from), true);
                }
                for (size_t k = 0; scout.empty() && k < kChunk; ++k) {
                    const size_t i = b->next.fetch_add(1);
                    if (i >= b->jobs.size() || b->stop.load(std::memory_order_relaxed)) break;
                    timed(b->jobs[i]);
                }
                const auto r = be.backend_reads();
                uint64_t calls = 0, db = 0;
                for (unsigned k = 0; k < ::silkworm::BackendReads::kKinds; ++k) {
                    calls += r.calls[k];
                    db += r.db[k];
                }
                if (!scout.empty()) {
                    b->scout->n.fetch_add(calls, std::memory_order_relaxed);
                } else {
                    b->n.fetch_add(calls, std::memory_order_relaxed);
                    b->hit.fetch_add(calls - db, std::memory_order_relaxed);
                }
            } catch (...) {
                if (done < scout.size()) requeue_scout_(*b, std::span<const CertainJob>{scout}.subspan(done), false);
            }
        }
    }

    void read_one_(DbHostBackend& be, const CertainJob& j) {
        switch (j.key.kind) {
            case WarmKey::kAccount: {
                ::zilkworm::Account acc{};
                const bool present = be.get_account(j.key.addr(), acc);
                if (present && j.then_code && std::memcmp(acc.code_hash, silkworm::kEmptyHash.bytes, 32) != 0) {
                    evmc::bytes32 h{};
                    std::memcpy(h.bytes, acc.code_hash, 32);
                    read_code_(be, h);
                }
                break;
            }
            case WarmKey::kSlot: {
                evmc::bytes32 v;
                (void)be.get_storage(j.key.addr(), j.key.word(), v);
                break;
            }
            case WarmKey::kCode:
                read_code_(be, j.key.word());
                break;
            default:
                break;
        }
    }

    //! A code body is read page by page: a view into the map faults nothing by itself.
    void read_code_(DbHostBackend& be, const evmc::bytes32& code_hash) {
        const ByteView code = be.get_code(code_hash);
        volatile uint8_t sink = 0;
        for (size_t i = 0; i < code.size(); i += 4096) sink = static_cast<uint8_t>(sink ^ code[i]);
        if (!code.empty()) sink = static_cast<uint8_t>(sink ^ code[code.size() - 1]);
        (void)sink;
    }

    HostDb& db_;
    FlatCache& flat_;
    Prewake* prewake_{nullptr};         // --prewake: null when off
    std::vector<std::thread> readers_;  //!< last: they start in the constructor
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::shared_ptr<Block> active_;
    uint64_t finished_{0};  //!< the last block execute() finished: its late publish is dropped
    uint64_t published_{0};  //!< publishes attempted (a test)
    std::atomic<uint64_t> gen_{0};  //!< one per publish and per finish; atomic so a prewake spin can poll it
    std::atomic<uint64_t> spin_slices_{0};  //!< busy 5 us slices run (a test)
    bool stop_all_{false};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
