// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "block_pipeline.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <mutex>
#include <thread>
#include <cstdio>

#include <magic_enum/magic_enum.hpp>

#ifdef __linux__
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <zilk_core/core/common/util.hpp>

#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/blockchain.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/write_set.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using ::silkworm::cmd::state_transition::RootChecker;

BlockPipeline::BlockPipeline(HostDb& db, Config cfg) : db_{db}, cfg_{std::move(cfg)} {
    if (cfg_.keep_witness > 0 && cfg_.emit_witness) {
        witness_store_ = std::make_unique<WitnessStore>(cfg_.keep_witness, cfg_.witness_dir,
                                                        /*incremental=*/true);
    }
    const unsigned n = std::max({cfg_.prewarm_threads, cfg_.prefetch_threads, 2u});
    pool_threads_ = std::make_unique<ThreadPool>(n);
#ifdef __linux__
    if (!cfg_.pool_cpus.empty()) {
        cpu_set_t set;
        CPU_ZERO(&set);
        // "a-b,c,d-e"
        size_t pos = 0;
        const std::string& l = cfg_.pool_cpus;
        while (pos < l.size()) {
            size_t end = l.find(',', pos);
            if (end == std::string::npos) end = l.size();
            const std::string part = l.substr(pos, end - pos);
            const size_t dash = part.find('-');
            try {
                const int a = std::stoi(part.substr(0, dash));
                const int b = dash == std::string::npos ? a : std::stoi(part.substr(dash + 1));
                for (int c = a; c <= b && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<size_t>(c), &set);
            } catch (...) {
            }
            pos = end + 1;
        }
        if (CPU_COUNT(&set) > 0) {
            std::atomic<unsigned> done{0};
            pool_threads_->parallel_for(n, [&](unsigned) {
                (void)sched_setaffinity(0, sizeof(set), &set);
                done.fetch_add(1);
                while (done.load() < n) std::this_thread::yield();
            });
        }
    }
    if (cfg_.pool_nice > 0) {
        // Every pool thread lowers its own priority once (a thread's nice is
        // its own on Linux). Raising it back would need privileges: these
        // threads only ever help the engine thread, so they stay lowered.
        std::atomic<unsigned> done{0};
        const int nice = cfg_.pool_nice;
        pool_threads_->parallel_for(n, [&](unsigned) {
            (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), nice);
            done.fetch_add(1);
            // Hold until every thread has taken one task, so each sets its own.
            while (done.load() < n) std::this_thread::yield();
        });
    }
#endif
}

BlockPipeline::~BlockPipeline() {
    stop_.store(true);
    {
        std::lock_guard lk{pool_mu_};
        pool_kick_ = true;
    }
    pool_cv_.notify_all();
    if (pool_thread_.joinable()) pool_thread_.join();
    if (commit_.joinable()) commit_.join();
}

void BlockPipeline::set_txpool(TxPool* pool) {
    pool_ = pool;
    if (pool_ != nullptr && !pool_thread_.joinable()) {
        pool_thread_ = std::thread([this] { pool_loop_(); });
    }
}

void BlockPipeline::pool_loop_() {
    using clock = std::chrono::steady_clock;
    while (!stop_.load()) {
        {
            std::unique_lock lk{pool_mu_};
            pool_cv_.wait_for(lk, std::chrono::seconds(2), [&] { return pool_kick_ || stop_.load(); });
            pool_kick_ = false;
        }
        if (stop_.load()) break;
        if (executing_.load() || pool_ == nullptr || cfg_.chain == nullptr) continue;
        {
            const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                clock::now().time_since_epoch()).count();
            if (now_ms - last_commit_at_ms_.load() > cfg_.pool_prewarm_window_ms) continue;
        }
        const HeadInfo head = head_;
        // Small rounds: one must end before the next payload arrives, or its
        // reads compete with the critical path (measured: 2,048-transaction
        // rounds on a backlog were interrupted 29 times in 50).
        auto entries = pool_->to_warm(head.number, 256);
        if (entries.empty()) continue;
        const auto t0 = clock::now();
        try {
            // A template for the next block: the head's header carried
            // forward. Base fee and gas limit are the head's; a transaction
            // the next block would reject on them is one it would not include.
            auto rt0 = db_.begin_read();
            if (!rt0) continue;
            auto hrlp = db_.get_header_rlp(*rt0, head.number);
            if (!hrlp) continue;
            Block tmpl;
            {
                ByteView v{*hrlp};
                if (!silkworm::rlp::decode(v, tmpl.header)) continue;
            }
            std::vector<BlockHeader> ancestors;
            {
                const uint64_t first = head.number > cfg_.ancestors ? head.number - cfg_.ancestors : 1;
                for (uint64_t n = first; n <= head.number; ++n) {
                    auto rlp = db_.get_header_rlp(*rt0, n);
                    if (!rlp) continue;
                    BlockHeader h;
                    ByteView v{*rlp};
                    if (silkworm::rlp::decode(v, h)) ancestors.push_back(h);
                }
            }
            rt0->abort();
            tmpl.header.parent_hash = head.hash;
            tmpl.header.number = head.number + 1;
            tmpl.header.timestamp += 12;
            tmpl.header.gas_used = 0;
            tmpl.transactions.reserve(entries.size());
            for (const auto& e : entries) tmpl.transactions.push_back(e->tx);

            const unsigned W = std::max(2u, std::min<unsigned>(cfg_.pool_prewarm_threads,
                                                               static_cast<unsigned>(tmpl.transactions.size())));
            std::vector<std::vector<size_t>> assign(W);
            for (size_t i = 0; i < tmpl.transactions.size(); ++i) {
                const auto& snd = tmpl.transactions[i].sender();
                if (!snd) continue;
                uint32_t h = 0;
                std::memcpy(&h, snd->bytes + 16, 4);
                assign[h % W].push_back(i);
            }
            std::atomic<size_t> positions{0};
            std::vector<std::thread> workers;
            for (unsigned t = 0; t < W; ++t) {
                if (assign[t].empty()) continue;
                workers.emplace_back([&, t] {
                    try {
                        auto rt = db_.begin_read();
                        if (!rt) return;
                        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
                        if (!st.sanitize()) return;
                        DbHostBackend be{db_, *rt};
                        WitnessRecorder rec;
                        st.attach_host(be, rec);
                        for (const auto& h : ancestors) st.insert_header(h);
                        auto rs = silkworm::protocol::rule_set_factory(*cfg_.chain);
                        if (!rs) return;
                        silkworm::ExecutionProcessor proc{tmpl, *rs, st, *cfg_.chain};
                        for (const size_t i : assign[t]) {
                            if (executing_.load() || stop_.load()) break;  // a payload arrived
                            silkworm::Receipt r;
                            proc.execute_transaction(tmpl.transactions[i], r);
                        }
                        size_t n = 0;
                        for (const auto& [addr, ar] : rec.accounts()) {
                            if (executing_.load() || stop_.load()) break;
                            const auto owner = std::bit_cast<evmc::bytes32>(
                                ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                            n += prefetch::warm_path(db_, *rt, evmc::bytes32{}, owner);
                            for (const auto& [slot, pre] : ar.slots) {
                                n += prefetch::warm_path(db_, *rt, owner, std::bit_cast<evmc::bytes32>(
                                                                              ::silkworm::keccak256(ByteView{slot.bytes, 32})));
                            }
                        }
                        positions.fetch_add(n);
                    } catch (...) {
                    }
                });
            }
            for (auto& w : workers) w.join();
            // Only a round that ran to the end has warmed what it was given;
            // an interrupted one leaves the entries for the next round.
            if (executing_.load() || stop_.load()) {
                pool_stats_.interrupted += 1;
                continue;
            }
            pool_->mark_warmed(entries, head.number);
            pool_stats_.rounds += 1;
            pool_stats_.txs += entries.size();
            pool_stats_.positions += positions.load();
            pool_stats_.ms += static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count());
        } catch (...) {
        }
    }
}

std::optional<Bytes> BlockPipeline::witness(uint64_t block) const {
    return witness_store_ ? witness_store_->get(block) : std::nullopt;
}

Result<void> BlockPipeline::sync() {
    if (commit_.joinable()) commit_.join();
    if (commit_err_) {
        const Error e = *commit_err_;
        commit_err_.reset();
        refresh_head();  // the database is the truth; the failed block is not in it
        return std::unexpected(e);
    }
    return {};
}

namespace {
//! Put the calling thread's IO in the idle class, so the kernel serves the
//! critical path's reads (speculation, prefetch) before the commit's page
//! writes. Every window showed prefetch outliers of 1-2 s coinciding with
//! the previous block's commit. Best effort: ignored where unsupported.
void lower_io_priority() noexcept {
#ifdef __linux__
    constexpr int kIoprioWhoProcess = 1;
    constexpr int kIoprioClassIdle = 3;
    constexpr int kIoprioClassShift = 13;
    (void)syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, kIoprioClassIdle << kIoprioClassShift);
#endif
}
}  // namespace

Result<void> BlockPipeline::commit_now(const BlockWriteSet& ws, uint64_t number) {
    const auto t0 = std::chrono::steady_clock::now();
    auto w = db_.begin_write();
    if (!w) return std::unexpected(w.error());
    if (auto r = db_.commit_block(*w, ws); !r) return r;
    if (auto r = w->commit(); !r) return std::unexpected(r.error());
    if (cfg_.after_commit) {
        try { cfg_.after_commit(number); } catch (...) {}
    }
    last_commit_at_ms_.store(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
    {
        std::lock_guard lk{pool_mu_};
        pool_kick_ = true;
    }
    pool_cv_.notify_one();
    last_commit_ms_.store(static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count()));
    return {};
}

//! Runs on whichever thread committed the block, once its commit has been
//! tried. A witness of a block that did not land goes before any dump, so a
//! dump written after this cannot hold it.
void BlockPipeline::settle_witness(uint64_t number, bool staged, bool dump_due, bool landed) {
    if (!staged) return;
    if (!landed) {
        witness_store_->erase(number);
        return;
    }
    witness_store_->persist(number);  // incremental: this block's witness only
    if (dump_due) witness_store_->flush();
}

void BlockPipeline::refresh_head() {
    auto r = db_.begin_read();
    if (!r) return;
    const Meta m = db_.get_meta(*r);
    head_.number = m.head;
    head_.hash = m.head_hash;
    head_.state_root = m.state_root;
}

BlockPipeline::Outcome BlockPipeline::execute(Block&& block) {
    Outcome out{};
#ifdef __linux__
    if (cfg_.engine_cpu >= 0) {
        // Whichever server thread runs the block: pinned for the duration of
        // its life, which is engine work only.
        thread_local int pinned = -1;
        if (pinned != cfg_.engine_cpu) {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(static_cast<size_t>(cfg_.engine_cpu), &set);
            if (sched_setaffinity(0, sizeof(set), &set) == 0) pinned = cfg_.engine_cpu;
        }
    }
#endif
    executing_.store(true);
    struct Executing {
        std::atomic<bool>& f;
        ~Executing() { f.store(false); }
    } executing_guard{executing_};
    if (cfg_.chain == nullptr) {
        out.status = Outcome::Status::kInternalError;
        out.internal = Error::kBadPayload;
        return out;
    }
    // The previous block's commit may still be running. It must land before
    // this block's snapshot is taken (the snapshot has to include it) and
    // before any write transaction can begin (mdbx has one writer).
    using clock = std::chrono::steady_clock;
    const auto t_sync = clock::now();
    if (auto r = sync(); !r) {
        out.status = Outcome::Status::kInternalError;
        out.internal = r.error();
        return out;
    }
    refresh_head();
    out.sync_ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t_sync).count());
    const auto t_setup = clock::now();
    const auto code_stats0 = silkworm::shared_code_cache_stats();
    struct CodeStats {
        Outcome& o;
        std::pair<uint64_t, uint64_t> s0;
        ~CodeStats() {
            const auto s1 = silkworm::shared_code_cache_stats();
            o.code_hits = s1.first - s0.first;
            o.code_misses = s1.second - s0.second;
        }
    } code_stats{out, code_stats0};
    struct TotalMs {
        Outcome& o;
        clock::time_point t0;
        ~TotalMs() {
            o.pipeline_ms = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count());
        }
    } total_ms{out, t_sync};
    auto ms_since = [](clock::time_point t) {
        return static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t).count());
    };

    // Step 1. The Engine API contract, not an optimisation: a payload whose
    // parent we do not have is SYNCING, which is exactly what a consensus
    // client expects from an execution layer that is behind.
    if (block.header.number != head_.number + 1 || block.header.parent_hash != head_.hash) {
        out.status = Outcome::Status::kSyncing;
        return out;
    }

    try {
        // A read snapshot, not a write transaction: nothing is written until
        // the block has been executed and its root verified, and by then the
        // write set is self-contained and can be committed by another thread.
        auto w = db_.begin_read();
        if (!w) {
            out.status = Outcome::Status::kInternalError;
            out.internal = w.error();
            return out;
        }

        recorder_.reset();
        sink_.reset();

        // Every value the recorder sees is as of the parent block.
        DbHostBackend backend{db_, *w, cfg_.verify_account_trie};

        auto empty_blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        ::zilkworm::DirectState state{
            std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        if (!state.sanitize()) {
            out.status = Outcome::Status::kInternalError;
            out.internal = Error::kWitnessIncomplete;
            return out;
        }
        state.attach_host(backend, recorder_);

        out.setup_ms = ms_since(t_setup);
        // Ancestors, for BLOCKHASH and for check_root's prev-root lookup.
        const auto t_anc = clock::now();
        std::vector<BlockHeader> ancestors;
        const uint64_t first =
            block.header.number > cfg_.ancestors ? block.header.number - cfg_.ancestors : 1;
        for (uint64_t n = first; n < block.header.number; ++n) {
            auto rlp = db_.get_header_rlp(*w, n);
            if (!rlp) continue;
            BlockHeader h;
            ByteView v{*rlp};
            if (!silkworm::rlp::decode(v, h)) continue;
            state.insert_header(h);
            ancestors.push_back(h);
        }
        if (ancestors.empty()) {
            out.status = Outcome::Status::kInternalError;
            out.internal = Error::kNotFound;  // the parent header must be stored
            return out;
        }

        out.ancestors_ms = ms_since(t_anc);

        // Sender recovery is lazy and serial inside execution: one ECDSA
        // recovery per transaction, on the executing thread, as each is
        // reached. The signatures are independent, so recover them first on
        // every core; execution then finds the senders cached.
        const auto t_snd = clock::now();
        // Always, not only for large blocks: the serial execution can now
        // start while speculative workers still run, and Transaction::sender()
        // caches its result without a lock -- every sender must be cached
        // before two threads can reach the same transaction.
        if (block.transactions.size() >= 2) {
            const unsigned nthreads = std::min<unsigned>(
                pool_threads_->size(), std::min<unsigned>(16u, static_cast<unsigned>(block.transactions.size())));
            std::atomic<size_t> next{0};
            pool_threads_->parallel_for(nthreads, [&](unsigned) {
                for (;;) {
                    const size_t i = next.fetch_add(1);
                    if (i >= block.transactions.size()) break;
                    (void)block.transactions[i].sender();
                }
            });
        }
        out.senders_ms = ms_since(t_snd);
        if (pool_ != nullptr) pool_->note_senders(block);

        // Speculative pre-execution. The serial execution below was measured
        // at ~70 % waiting on mdbx: ~2,700 flat-state lookups per block, each
        // a page-cache miss on a 131 GB table. Which keys a block reads is not
        // known until it runs -- so run it first, in parallel, against the
        // parent state, and throw the results away. Each worker gets its own
        // snapshot, state and EVM, and the transactions of one sender stay on
        // one worker in order (so their nonces chain and the later ones are
        // not rejected before they read anything). What the workers read is
        // then in memory for the real execution, and the keys they touched
        // give the trie paths to prefetch while it runs.
        const auto t_pre = clock::now();
        // These outlive the block below: the workers reference them and are
        // joined only before the fold.
        std::vector<prefetch::PathJob> spec_jobs;
        std::vector<std::vector<size_t>> assign;
        std::mutex jobs_mu;
        std::atomic<unsigned> exec_done{0};
        std::atomic<size_t> spec_tx_done{0};
        size_t spec_total = 0;
        std::atomic<size_t> spec_warmed{0};
        unsigned spawned = 0;
        // Nodes the warming threads read go straight into the per-block
        // cache (sharded; no merge).
        prefetch::NodeCache node_cache;
        node_cache.reserve(16384);
        // Per-transaction captures of the speculative pass, for the serial
        // pass to validate (shadow) or apply.
        std::optional<silkworm::ReuseTable> reuse_table;
        if (cfg_.reuse_mode != 0 && !no_reuse_once_ && cfg_.prewarm_threads > 1 && block.transactions.size() >= 4) {
            reuse_table.emplace(block.transactions.size(), cfg_.reuse_mode == 2 ? silkworm::ReuseTable::Mode::kApply
                                                                                : silkworm::ReuseTable::Mode::kShadow);
        }
        // Declared after every local the workers touch, so that on any early
        // exit it is destroyed -- joining them -- before those locals are.
        struct LauncherGuard {
            std::thread* t{nullptr};
            ~LauncherGuard() { if (t != nullptr && t->joinable()) t->join(); }
        } launcher_guard;
        if (cfg_.prewarm_threads > 1 && block.transactions.size() >= 4) {
            const unsigned W = static_cast<unsigned>(
                std::min<size_t>(cfg_.prewarm_threads, block.transactions.size()));
            assign.assign(W, {});
            std::vector<evmc::bytes32> skip = std::move(skip_prewarm_);
            skip_prewarm_.clear();
            std::sort(skip.begin(), skip.end());
            for (size_t i = 0; i < block.transactions.size(); ++i) {
                if (!reuse_table && !skip.empty() &&
                    std::binary_search(skip.begin(), skip.end(), block.transactions[i].hash())) {
                    continue;  // the pool already ran it on this head (and nothing is to be reused)
                }
                const auto& snd = block.transactions[i].sender();
                if (!snd) continue;
                uint32_t h = 0;
                std::memcpy(&h, snd->bytes + 16, 4);
                assign[h % W].push_back(i);
            }
            // Iteration 1 of the speed loop: a worker signals when its
            // transactions have run, then goes on to warm the trie paths of
            // what it touched. The real execution starts as soon as every
            // worker has run (its rows are in memory by then) and overlaps
            // the path warming; the workers are joined only before the fold.
            for (unsigned t = 0; t < W; ++t) {
                if (!assign[t].empty()) ++spawned;
                spec_total += assign[t].size();
                if (reuse_table) {
                    for (const size_t i : assign[t]) reuse_table->queue(i);
                }
            }
            if (reuse_table) {
                reuse_table->pipelined = cfg_.pipeline_walk;
                reuse_table->general_deltas = cfg_.reuse_general_deltas;
            }
            // One launcher thread drives the pool, so the caller can go on to
            // the real execution while the workers are still warming paths.
            auto worker = [&](unsigned t) {
                if (assign[t].empty()) return;
                {
                    struct Done {
                        std::atomic<unsigned>& c;
                        bool fired{false};
                        void fire() { if (!fired) { fired = true; c.fetch_add(1); } }
                        ~Done() { fire(); }
                    } done{exec_done};
                    // Whatever this worker leaves unrun (an early return, a
                    // throw) must not keep the serial pass waiting for it.
                    struct Unqueue {
                        silkworm::ReuseTable* t;
                        const std::vector<size_t>& mine;
                        ~Unqueue() {
                            if (t != nullptr) for (const size_t i : mine) t->unqueue(i);
                        }
                    } unqueue{reuse_table ? &*reuse_table : nullptr, assign[t]};
                    try {
                        auto rt = db_.begin_read();
                        if (!rt) return;
                        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
                        if (!st.sanitize()) return;
                        DbHostBackend be{db_, *rt};
                        WitnessRecorder rec;
                        st.attach_host(be, rec);
                        for (const auto& h : ancestors) st.insert_header(h);
                        auto rs = silkworm::protocol::rule_set_factory(*cfg_.chain);
                        if (!rs) return;
                        silkworm::ExecutionProcessor proc{block, *rs, st, *cfg_.chain};
                        for (const size_t i : assign[t]) {
                            silkworm::Receipt r;
                            if (reuse_table) proc.set_capture(&reuse_table->slot(i));
                            proc.execute_transaction(block.transactions[i], r);
                            if (reuse_table) reuse_table->publish(i);
                            spec_tx_done.fetch_add(1, std::memory_order_relaxed);
                        }
                        done.fire();
                        std::vector<prefetch::PathJob> mine;
                        mine.reserve(rec.accounts().size() * 2);
                        for (const auto& [addr, ar] : rec.accounts()) {
                            const auto owner = std::bit_cast<evmc::bytes32>(
                                ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                            mine.emplace_back(evmc::bytes32{}, owner);
                            for (const auto& [slot, pre] : ar.slots) {
                                mine.emplace_back(owner, std::bit_cast<evmc::bytes32>(
                                                             ::silkworm::keccak256(
                                                                 ByteView{slot.bytes, 32})));
                            }
                        }
                        {
                            std::lock_guard lk{jobs_mu};
                            spec_jobs.insert(spec_jobs.end(), mine.begin(), mine.end());
                        }
                        size_t n = 0;
                        for (const auto& j : mine) n += prefetch::warm_path(db_, *rt, j.first, j.second, nullptr, &node_cache);
                        spec_warmed.fetch_add(n);
                    } catch (...) {
                        // Speculation only; nothing to recover.
                    }
                }
            };
            prewarm_launcher_ = std::thread([this, W, worker] { pool_threads_->parallel_for(W, worker); });
            // Every exit from this function must join the launcher: the
            // workers reference this frame's locals.
            launcher_guard.t = &prewarm_launcher_;
            // Released when every worker has run (the old barrier), or when
            // enough of the speculated transactions have, or at the cap: the
            // slowest worker's chain no longer sets the start of the serial
            // pass, which goes on behind the stragglers.
            const size_t need = cfg_.exec_start_frac >= 1.0
                                    ? spec_total
                                    : static_cast<size_t>(cfg_.exec_start_frac * static_cast<double>(spec_total) + 0.999);
            while (!(reuse_table && reuse_table->pipelined) && exec_done.load() < spawned &&
                   spec_tx_done.load(std::memory_order_relaxed) < need &&
                   (cfg_.exec_start_cap_ms == 0 || ms_since(t_pre) < cfg_.exec_start_cap_ms)) {
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
            out.prewarm_ms = ms_since(t_pre);
            {
                const size_t done_now = spec_tx_done.load(std::memory_order_relaxed);
                out.spec_left = exec_done.load() < spawned && done_now < spec_total ? spec_total - done_now : 0;
            }
            spec_warmed_ptr_ = &spec_warmed;
        }
        if (out.prewarm_ms == 0) out.prewarm_ms = ms_since(t_pre);
        // The speculative read set's trie paths are prefetched while the real
        // execution runs; the fold's own prefetch below then only has the
        // difference left to pull.
        const auto t_run = clock::now();
        for (const auto& a : cfg_.preload) {
            (void)state.get_balance(a);  // materializes through the DB
        }
        for (const auto& [a, k] : cfg_.preload_storage) {
            (void)state.read_storage(a, k);
        }

        // Step 5. check_state_root=false: the root check happens below, where
        // the sink is attached and the result is inspectable.
        silkworm::protocol::Blockchain chain{state, *cfg_.chain, cfg_.genesis};
        if (reuse_table) chain.set_reuse(&*reuse_table);
        const auto err = chain.insert_block(block, /*check_state_root=*/false);
        if (reuse_table) {
            const auto& rs = reuse_table->stats;
            out.reuse_used = true;
            out.reuse_ready = rs.ready;
            out.reuse_valid = rs.valid;
            out.reuse_conflict = rs.conflict;
            out.reuse_mismatch = rs.mismatch;
            out.reuse_applied = rs.applied;
            out.reuse_wait_ms = static_cast<uint32_t>(reuse_table->waited_us / 1000);
            out.reuse_first_mismatch = rs.first_mismatch;
            std::vector<std::pair<uint32_t, std::string>> top;
            for (const auto& [k, n] : rs.conflict_keys) top.emplace_back(n, k);
            std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
            for (size_t i = 0; i < top.size() && i < 4; ++i) {
                if (i) out.reuse_top_conflicts += ' ';
                out.reuse_top_conflicts += top[i].second + "x" + std::to_string(top[i].first);
            }
        }
        // A capture applied that should not have been is our bug, never the
        // block's: before any verdict, the block runs again from scratch
        // without reuse, and that run's answer is the answer.
        auto rerun_without_reuse = [&](const std::string& why) -> Outcome {
            if (prewarm_launcher_.joinable()) prewarm_launcher_.join();
            w->abort();  // one read transaction per thread; the re-run opens its own
            sys_println(std::string{"{\"reuse_fallback\":{\"block\":"} + std::to_string(block.header.number) +
                        ",\"why\":\"" + why + "\",\"applied\":" +
                        std::to_string(reuse_table ? reuse_table->stats.applied : 0) + "}}");
            no_reuse_once_ = true;
            Outcome again = execute(std::move(block));
            no_reuse_once_ = false;
            again.reuse_fallback = true;
            return again;
        };
        if (err != silkworm::ValidationResult::kOk) {
            if (reuse_table && reuse_table->stats.applied > 0) {
                // Assigned, not returned: every exit returns `out` itself, so the
                // guards that finish its timings on the way out write into the
                // object the caller gets (NRVO).
                out = rerun_without_reuse(std::string{magic_enum::enum_name(err)});
                return out;
            }
            out.status = Outcome::Status::kInvalid;
            out.latest_valid_hash = head_.hash;
            out.validation_error = std::string{magic_enum::enum_name(err)};
            return out;  // the write txn rolls back on destruction
        }

        out.exec_ms = ms_since(t_run);
        {
            const auto& rs = backend.read_stats();
            out.db_accounts = rs.accounts;
            out.db_slots = rs.slots;
            out.db_codes = rs.codes;
            out.db_account_ms = static_cast<uint32_t>(rs.account_ns / 1000000);
            out.db_slot_ms = static_cast<uint32_t>(rs.slot_ns / 1000000);
            out.db_code_ms = static_cast<uint32_t>(rs.code_ns / 1000000);
        }

        const evmc_revision rev =
            cfg_.chain->revision(block.header.number, block.header.timestamp);

        // Between execution and the fold, the touched keys are known and the
        // fold's trie reads are not yet issued: pull their paths into the page
        // cache with every core, so the fold -- which is serial -- finds them
        // in memory. This is what keeps the disk out of witness generation.
        const auto t_pf = clock::now();
        if (prewarm_launcher_.joinable()) prewarm_launcher_.join();
        out.prewarm_keys = spec_jobs.size();  // after the join: workers append under jobs_mu
        if (spec_warmed_ptr_) {
            out.prefetched += spec_warmed_ptr_->load();
            spec_warmed_ptr_ = nullptr;
        }
        if (cfg_.prefetch_threads > 1) {
            std::vector<prefetch::PathJob> jobs;
            jobs.reserve(recorder_.accounts().size() * 2);
            for (const auto& [addr, rec] : recorder_.accounts()) {
                const auto owner = std::bit_cast<evmc::bytes32>(
                    ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                jobs.emplace_back(evmc::bytes32{}, owner);
                for (const auto& [slot, pre] : rec.slots) {
                    jobs.emplace_back(owner, std::bit_cast<evmc::bytes32>(
                                                 ::silkworm::keccak256(ByteView{slot.bytes, 32})));
                }
            }
            if (!jobs.empty()) {
                std::atomic<size_t> next{0}, positions{0};
                const unsigned nt = std::min<unsigned>(pool_threads_->size(), cfg_.prefetch_threads);
                pool_threads_->parallel_for(nt, [&](unsigned) {
                    auto rt = db_.begin_read();
                    if (!rt) return;
                    size_t mine = 0;
                    for (;;) {
                        const size_t i = next.fetch_add(64);
                        if (i >= jobs.size()) break;
                        for (size_t j = i; j < std::min(i + 64, jobs.size()); ++j) {
                            mine += prefetch::warm_path(db_, *rt, jobs[j].first, jobs[j].second, nullptr, &node_cache);
                        }
                    }
                    positions.fetch_add(mine);
                });
                out.prefetched += positions.load();
            }
        }
        out.prefetch_ms = ms_since(t_pf);
        // Merge what the threads read into the per-block node cache and serve
        // the fold from it.
        const auto t_merge = clock::now();
        backend.set_node_cache(&node_cache);
        out.node_cache_size = node_cache.size();
        out.cache_merge_ms = ms_since(t_merge);
        const auto t_root = clock::now();

        if (!cfg_.dump_reads_path.empty()) {
            if (std::FILE* f = std::fopen(cfg_.dump_reads_path.c_str(), "w")) {
                for (const auto& [addr, rec] : recorder_.accounts()) {
                    std::fprintf(f, "A %s\n",
                                 silkworm::to_hex(ByteView{addr.bytes, 20}).c_str());
                    for (const auto& [k, v] : rec.slots) {
                        (void)v;
                        std::fprintf(f, "S %s %s\n",
                                     silkworm::to_hex(ByteView{addr.bytes, 20}).c_str(),
                                     silkworm::to_hex(k).c_str());
                    }
                }
                std::fclose(f);
            }
        }

        RootChecker rc{state};
        rc.set_node_sink(&sink_);
        // collect_write_set reads the change journal and must run after the
        // check, which is what computes the storage roots (§8.3).
        rc.retain_journal(true);
        const auto res = rc.check(block.header, rev);
        out.missing_nodes = res.missing_nodes;
        out.missing_node_hashes = state.missing_node_hashes();
        out.state_root = res.computed_root;

        if (!res.ok) {
            if (reuse_table && reuse_table->stats.applied > 0) {
                out = rerun_without_reuse(res.missing_nodes > 0 ? "missing nodes" : "state root");
                return out;
            }
            if (res.missing_nodes > 0) {
                // Our database is missing data. NOT an invalid block: answering
                // INVALID would tell the consensus layer a good block is bad.
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kWitnessIncomplete;
            } else {
                out.status = Outcome::Status::kInvalid;
                out.latest_valid_hash = head_.hash;
                out.validation_error = "state root mismatch";
            }
            return out;
        }

        out.root_ms = ms_since(t_root);
        out.root_storage_ms = res.storage_ms;
        out.root_account_ms = res.account_ms;
        out.node_cache_hits = backend.node_cache_hits();
        out.node_cache_misses = backend.node_cache_misses();
        const auto t_ws = clock::now();
        auto ws = collect_write_set(state, sink_, rc.computed_storage_roots(), block.header, rev);
        out.nodes_put = ws.nodes_put.size();
        out.nodes_unlinked = ws.nodes_unlink.size();
        out.node_positions = sink_.distinct_positions();
        out.path_checks = res.path_checks;
        out.path_bad = res.path_walk_bad;
        out.consumed_drift = res.path_consumed_drift;
        {
            const auto& ns = state.node_source_stats();
            out.node_path_hits = ns.path_hits;
            out.node_hash_fallbacks = ns.hash_fallbacks;
            out.node_path_bad = ns.path_hash_bad;
        }
        {
            const auto& ta = backend.trie_agreement();
            out.acc_trie_agree = ta.agree + ta.absent_agree;
            out.acc_trie_disagree = ta.value_disagree + ta.presence_disagree;
            out.acc_trie_unresolved = ta.missing_node + ta.malformed;
        }
        out.writeset_ms = ms_since(t_ws);
        const auto t_undo = clock::now();
        ws.undo = project_undo(recorder_, ws);
        out.undo_ms = ms_since(t_undo);
        const auto t_body = clock::now();
        silkworm::rlp::encode(ws.body_rlp, static_cast<const silkworm::BlockBody&>(block));
        out.body_ms = ms_since(t_body);
        const auto t_wit = clock::now();

        Bytes wit;  // staged once the block is valid; without a store it rides ws
        if (cfg_.emit_witness && !recorder_.over_budget()) {
            Bytes genesis_rlp;
            silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
            Bytes block_rlp;
            silkworm::rlp::encode(block_rlp, block);
            auto built = assemble_from_recorder(recorder_, ByteView{block_rlp},
                                                ByteView{genesis_rlp}, ancestors, cfg_.network);
            if (built) {
                out.witness_bytes = built->size();
                // With a WitnessStore, the MFBD stays out of the commit
                // transaction -- it goes to memory once the block is valid, so
                // 127 of every 128 blocks write no witness to disk at all.
                // Without one, it rides the write set into the db's table.
                if (witness_store_) {
                    wit = std::move(*built);
                } else {
                    ws.witness = std::move(*built);
                }
            } else {
                // A witness we cannot assemble is our bug, never a bad block.
                out.status = Outcome::Status::kInternalError;
                out.internal = built.error();
                return out;
            }
        }

        out.witness_ms = ms_since(t_wit);
        {
            const auto& at = last_assembly_timing();
            out.wit_codes_ms = at.codes_ms;
            out.wit_blob_ms = at.blob_ms;
            out.wit_nodes_ms = at.nodes_ms;
            out.wit_rest_ms = at.rest_ms;
        }
        const auto t_tail = clock::now();
        out.commit_ms = last_commit_ms_.load();
        w->abort();  // the snapshot is no longer needed; free the reader slot

        const uint64_t number = block.header.number;
        head_.number = number;
        head_.hash = block.header.hash();
        head_.state_root = res.computed_root;

        // Servable from VALID on, not from the commit: the RPC wants the witness
        // as soon as the block is valid. The commit path takes it back out if
        // the block does not land.
        const bool staged = witness_store_ && !wit.empty();
        const bool dump_due = staged && witness_store_->stage(number, std::move(wit));

        if (cfg_.async_commit) {
            // VALID goes back now; the write set lands in the background. A
            // crash in between loses this block, which is what SAFE_NOSYNC
            // already allows: on restart the head is the parent and the CL
            // sends the block again.
            commit_ = std::thread([this, ws = std::move(ws), number, staged, dump_due]() mutable {
                lower_io_priority();
                const auto r = commit_now(ws, number);
                settle_witness(number, staged, dump_due, r.has_value());
                if (!r) {
                    commit_err_ = r.error();
                    sys_println(std::string{"{\"commit_failed\":{\"block\":"} +
                                std::to_string(number) + ",\"error\":\"" +
                                to_string(r.error()) + "\"}}");
                }
            });
        } else {
            const auto r = commit_now(ws, number);
            settle_witness(number, staged, dump_due, r.has_value());
            if (!r) {
                refresh_head();
                out.status = Outcome::Status::kInternalError;
                out.internal = r.error();
                return out;
            }
            out.commit_ms = last_commit_ms_.load();
        }

        out.status = Outcome::Status::kValid;
        out.latest_valid_hash = head_.hash;
        out.tail_ms = ms_since(t_tail);
        return out;
    } catch (...) {
        // The one place catching (...) is right: Blockchain, evmone and RLP
        // decoding can all throw, and a throw here must abort a transaction,
        // not the process.
        out.status = Outcome::Status::kInternalError;
        out.internal = Error::kDbIo;
        return out;
    }
}

}  // namespace zilkworm::host
