// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// See parallel_folds.hpp.

#include "parallel_folds.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstring>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/inline_vec.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/print.hpp>

namespace silkworm::cmd::state_transition {

using ::zilkworm::Account;
using ::zilkworm::DirectState;
using ::zilkworm::NodeSink;

namespace {

    using clock = std::chrono::steady_clock;

    uint32_t us_since(clock::time_point t) {
        return static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t).count());
    }

    //! Stands in for the witness recorder in a worker's private DirectState. find_node_at
    //! reports every node it serves; they are kept here, in order, and replayed into the
    //! real recorder when the fold's result is adopted. The bytes are copied, because the
    //! view find_node_at hands in dies with the worker's read transaction and this log
    //! outlives it.
    class NoteLog final : public ::zilkworm::WitnessSink {
      public:
        struct Rec {
            evmc::bytes32 hash;
            size_t off, len;
        };

        void note_node(const evmc::bytes32& hash, ByteView rlp) noexcept override {
            try {
                recs_.push_back(Rec{hash, bytes_.size(), rlp.size()});
                bytes_.insert(bytes_.end(), rlp.begin(), rlp.end());
            } catch (...) {
                bad_ = true;  // out of memory: the fold that was running is thrown away
            }
        }
        // A fold reads nodes. Reaching any of these means it did something this log was not
        // made for, which is as good as a failure: its result is not used.
        void note_account(const evmc::address&, const Account&) noexcept override { bad_ = true; }
        void note_absent_account(const evmc::address&) noexcept override { bad_ = true; }
        void note_storage(const evmc::address&, const evmc::bytes32&, const evmc::bytes32&) noexcept override {
            bad_ = true;
        }
        void note_code(const evmc::bytes32&, ByteView) noexcept override { bad_ = true; }

        size_t size() const noexcept { return recs_.size(); }
        const Rec& rec(size_t i) const noexcept { return recs_[i]; }
        ByteView bytes(const Rec& r) const noexcept { return ByteView{bytes_.data() + r.off, r.len}; }
        bool bad() const noexcept { return bad_; }

      private:
        std::vector<Rec> recs_;
        Bytes bytes_;
        bool bad_{false};
    };

    //! One worker's own state: a DirectState with nothing in it, attached to the worker's
    //! backend and to its log, and the GridMPT that folds against it.
    struct Worker {
        std::vector<uint8_t> blob;
        std::unique_ptr<DirectState> state;
        NoteLog notes;
        std::unique_ptr<mpt::GridMPT<true>> trie;
        std::vector<mpt::TrieNodeFlat> spill;
        uint32_t claimed{0};

        Worker() : blob{DirectState::build_blob_from_accounts({}, {}, {})} {
            state = std::make_unique<DirectState>(std::span<uint8_t>{blob.data(), blob.size()});
            trie = std::make_unique<mpt::GridMPT<true>>(*state, kEmptyRoot);
            trie->set_trie_label("storage");
        }
    };

    struct Task {
        evmc::address addr;
        const Account* pa{nullptr};
        bool has_existing{false}, acc_modified{false}, readonly{false};
        size_t entry{0};  //!< where the account's leaf sits in acc_updates
        size_t need{0};   //!< slot updates, the cost estimate

        enum class Res : uint8_t {
            kNone,   //!< no worker ran it
            kClean,  //!< a worker ran it and nothing went wrong: the result below is used
            kRedo,   //!< a worker ran it and something did: the result is discarded
        };
        Res res{Res::kNone};
        bytes32 root{};
        uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0}, path_hits{0};
        std::unique_ptr<NodeSink> sink;  //!< the fork this fold put into
        unsigned worker{0};
        size_t note_begin{0}, note_end{0};  //!< its range in that worker's NoteLog
    };

    //! What one fold adds to the check's totals.
    struct FoldOut {
        //! The walk failed, or an unmodified account's walk did not come back to its root
        //! (check()'s two rejections; zilkworm #35/#37).
        bool failed{false};
        unsigned missing{0};
        uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0};
    };

    //! One account's storage fold: the update set from the slots the block touched, then
    //! the trie. This is the body of RootChecker::check()'s loop, host variant, for one
    //! account -- the same statements, reading `state` (the real DirectState, which a
    //! worker only reads) for the slots and `trie` for the nodes. The two must be kept in
    //! step: the serial path stays as it was so that it is the reference, and
    //! chain_replay_test.cpp folds random blocks both ways and compares everything.
    bytes32 fold_account(const DirectState& state, const Task& t, mpt::GridMPT<true>& storage_trie,
                         std::vector<mpt::TrieNodeFlat>& storage_spill, FoldOut& out) {
        const evmc::address& addr = t.addr;
        const Account* pa = t.pa;
        const bool acc_modified = t.acc_modified;

        std::span<const zilkworm::Slot> existing_slots;
        if (t.has_existing && pa->slot_count > 0) {
            existing_slots = state.slots_for(*pa).first(pa->slot_count);
        }
        const auto* created_slots = state.overflow_slots_for(addr);

        bytes32 storage_root = std::bit_cast<bytes32>(pa->storage_root);
        const std::size_t need = existing_slots.size() + (created_slots != nullptr
                                                              ? created_slots->size()
                                                              : 0);
        zilkworm::InlineVec<mpt::TrieNodeFlat, 32> storage_updates(need, storage_spill);
        for (const auto& slot : existing_slots) {
            const auto& key = *reinterpret_cast<const bytes32*>(slot.key);
            auto& node = storage_updates.emplace_back(keccak_bytes32(key));
            node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                node.buf + 0, zeroless_view(ByteView{slot.initial, 32})));
            if (acc_modified && !zilkworm::eq_hash32(slot.initial, slot.current)) [[unlikely]] {
                node.current_off = 40;
                node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                    node.buf + 40, zeroless_view(ByteView{slot.current, 32})));
            }
        }
        const auto* db_init = state.db_initial_slots_for(addr);
        if (db_init != nullptr) {
            // Every slot the block READ, carrying its pre-block value (check() has the
            // reasoning; unit 05 §5.3b).
            for (const auto& [k, init] : *db_init) {
                evmc::bytes32 cur0{};
                if (created_slots != nullptr) {
                    if (const auto it = created_slots->find(k); it != created_slots->end()) {
                        cur0 = it->second;
                    }
                }
                if (evmc::is_zero(init) && evmc::is_zero(cur0)) continue;
                auto& node = storage_updates.emplace_back(keccak_bytes32(k));
                if (!evmc::is_zero(init)) {
                    node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                        node.buf + 0, zeroless_view(ByteView{init.bytes, 32})));
                }
                const evmc::bytes32 cur = cur0;
                if (cur != init) {
                    if (evmc::is_zero(cur)) {
                        node.buf[40] = 0x80;  // leaf deletion
                        node.current_off = 40;
                        node.current_len = 1;
                    } else {
                        node.current_off = 40;
                        node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                            node.buf + 40, zeroless_view(ByteView{cur.bytes, 32})));
                    }
                }
            }
        }
        if (created_slots != nullptr) {
            for (const auto& [k, v] : *created_slots) {
                // Slots written without ever being read: pure insertions.
                if (db_init != nullptr && db_init->contains(k)) continue;
                if (evmc::is_zero(v)) continue;
                auto& node = storage_updates.emplace_back(keccak_bytes32(k));
                node.current_off = 40;
                node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                    node.buf + 40, zeroless_view(ByteView{v.bytes, 32})));
            }
        }
        // Raw-key order != keccak(key) order; sort required.
        if (storage_updates.size() > 1) [[likely]] {
            auto* const data = storage_updates.data();
            const std::size_t n = storage_updates.size();
            if (n <= 16) [[likely]] {
                for (std::size_t i = 1; i < n; ++i) {
                    mpt::TrieNodeFlat key = std::move(data[i]);
                    std::size_t j = i;
                    while (j > 0 && key < data[j - 1]) {
                        data[j] = std::move(data[j - 1]);
                        --j;
                    }
                    data[j] = std::move(key);
                }
            } else {
                std::sort(data, data + n);
            }
        }
        if (mpt::is_zero_quick(storage_root)) {  // new account
            storage_root = kEmptyRoot;
        }
        // Before reset(), which reads the root node: see check().
        storage_trie.set_owner(std::bit_cast<bytes32>(keccak_bytes(addr.bytes)));
        storage_trie.reset(storage_root);
        const bytes32 walked = storage_trie.calc_root_from_updates(
            {storage_updates.data(), storage_updates.size()});
        out.failed = storage_trie.failed() || (!acc_modified && walked != storage_root);
        storage_root = walked;
        out.missing = storage_trie.missing_count();
        const auto& ps = storage_trie.path_stats();
        out.path_checks = ps.checks;
        out.path_walk_bad = ps.walk_bad + ps.bad_walk + ps.key_len_bad;
        out.path_consumed_drift = ps.consumed_drift;
        return storage_root;
    }

}  // namespace

struct DeferredFolds::Impl {
    DirectState& state;
    NodeSink* sink;
    const ParallelFolds& cfg;
    std::vector<Task> tasks;
    size_t total_need{0};
};

namespace {

    //! One task on a worker thread, against the worker's own state. Sets the task's
    //! result; never throws.
    void fold_in_worker(DeferredFolds::Impl& m, Worker& wk, Task& t, unsigned w) noexcept {
        try {
            wk.state->reset_for_block();  // the missing-hash list is per fold
            const auto before = wk.state->node_source_stats();
            t.worker = w;
            t.note_begin = wk.notes.size();
            if (m.sink != nullptr) t.sink = m.sink->fork();
            wk.trie->set_node_sink(t.sink.get());
            FoldOut fo;
            t.root = fold_account(m.state, t, *wk.trie, wk.spill, fo);
            t.note_end = wk.notes.size();
            const auto& after = wk.state->node_source_stats();
            // Clean: nothing failed, nothing was missing, and every node came from the
            // position its parent gave. A stale position or a hash fallback is correct
            // here but is what the pipeline's checks and counters look at, and their
            // diagnostics print where it happens: the serial pass will have to say it.
            const bool clean = !wk.trie->failed() && !fo.failed && fo.missing == 0 &&
                               wk.state->missing_node_hashes().empty() && !wk.notes.bad() &&
                               after.path_hash_bad == before.path_hash_bad &&
                               after.hash_fallbacks == before.hash_fallbacks &&
                               (m.sink == nullptr || t.sink != nullptr);
            if (!clean) {
                t.sink.reset();
                t.res = Task::Res::kRedo;
                return;
            }
            if (t.sink) t.sink->seal();
            t.path_checks = fo.path_checks;
            t.path_walk_bad = fo.path_walk_bad;
            t.path_consumed_drift = fo.path_consumed_drift;
            t.path_hits = after.path_hits - before.path_hits;
            t.res = Task::Res::kClean;
        } catch (...) {
            t.sink.reset();
            t.res = Task::Res::kRedo;
        }
    }

    //! Worker `w` of a run: claims folds, largest first, until there are none.
    void run_worker(DeferredFolds::Impl& m, std::vector<std::unique_ptr<Worker>>& workers, unsigned w,
                    const std::vector<uint32_t>& order, std::atomic<size_t>& next) noexcept {
        try {
            // The backend holds this thread's read transaction, so it is made here and
            // goes here, before this thread's part of the run ends.
            std::unique_ptr<::zilkworm::HostBackend> backend = m.cfg.open_backend();
            if (!backend) return;  // this worker cannot read: it takes no fold
            auto wk = std::make_unique<Worker>();
            wk->state->attach_host(*backend, wk->notes);
            for (;;) {
                const size_t k = next.fetch_add(1, std::memory_order_relaxed);
                if (k >= order.size()) break;
                ++wk->claimed;
                fold_in_worker(m, *wk, m.tasks[order[k]], w);
            }
            workers[w] = std::move(wk);
        } catch (...) {
            // No backend or no memory before this worker had taken a fold: it takes none.
        }
    }

}  // namespace

DeferredFolds::DeferredFolds(std::unique_ptr<Impl> m) : m_{std::move(m)} {}
DeferredFolds::~DeferredFolds() = default;

std::unique_ptr<DeferredFolds> DeferredFolds::make(DirectState& state, NodeSink* sink,
                                                   const ParallelFolds* cfg) {
    if (cfg == nullptr || cfg->threads == 0 || !cfg->run || !cfg->open_backend ||
        cfg->recorder == nullptr) {
        return nullptr;
    }
    // The workers read through a backend of their own, and note into a log: both stand in
    // for what the state is attached to. Without a backend there is nothing to stand in for.
    if (!state.host_backed()) return nullptr;
    // A sink that cannot fork keeps the folds where they were.
    if (sink != nullptr && sink->fork() == nullptr) return nullptr;
    return std::unique_ptr<DeferredFolds>(new DeferredFolds(std::unique_ptr<Impl>(new Impl{state, sink, *cfg, {}, 0})));
}

void DeferredFolds::add(const evmc::address& addr, const Account* pa, bool has_existing, bool acc_modified,
                        size_t entry) {
    Task t;
    t.addr = addr;
    t.pa = pa;
    t.has_existing = has_existing;
    t.acc_modified = acc_modified;
    t.entry = entry;
    const auto* created = m_->state.overflow_slots_for(addr);
    t.need = (has_existing ? pa->slot_count : 0u) + (created != nullptr ? created->size() : 0u);
    m_->total_need += t.need;
    m_->tasks.push_back(std::move(t));
}

void DeferredFolds::leaf_done(bool readonly) noexcept { m_->tasks.back().readonly = readonly; }

DeferredFolds::Totals DeferredFolds::finish(std::vector<mpt::TrieNodeFlat>& acc_updates,
                                            ::silkworm::FlatHashMap<evmc::address, evmc::bytes32>& storage_roots) {
    Impl& m = *m_;
    Totals tot;
    tot.stats.tasks = static_cast<uint32_t>(m.tasks.size());
    tot.stats.updates = static_cast<uint32_t>(m.total_need);

    // ---- the folds, on the pool ----------------------------------------------------
    const auto t_run = clock::now();
    std::vector<std::unique_ptr<Worker>> workers;
    if (m.tasks.size() >= 2 && m.total_need >= m.cfg.min_updates) {
        // Largest first: a block's cost is one or two contracts with hundreds of slots and a
        // tail of accounts with one, and the longest fold is what the run waits for.
        std::vector<uint32_t> order(m.tasks.size());
        std::iota(order.begin(), order.end(), 0u);
        std::stable_sort(order.begin(), order.end(),
                         [&](uint32_t a, uint32_t b) { return m.tasks[a].need > m.tasks[b].need; });
        const unsigned n = static_cast<unsigned>(std::min<size_t>(m.cfg.threads, m.tasks.size()));
        workers.resize(n);
        std::atomic<size_t> next{0};
        m.cfg.run(n, [&](unsigned w) { run_worker(m, workers, w, order, next); });
        for (const auto& wk : workers) {
            if (wk && wk->claimed > 0) ++tot.stats.workers;
        }
        tot.stats.run_us = us_since(t_run);
    }

    // ---- in the order the walk met the accounts -------------------------------------
    const auto t_merge = clock::now();
    std::optional<mpt::GridMPT<true>> inline_trie;
    std::vector<mpt::TrieNodeFlat> inline_spill;
    for (Task& t : m.tasks) {
        bytes32 root;
        // A clean result names the worker that made it, and that worker's log: run_worker
        // keeps the worker once it has taken a fold. Were that ever not so, redo.
        if (t.res == Task::Res::kClean && (t.worker >= workers.size() || !workers[t.worker])) {
            t.sink.reset();
            t.res = Task::Res::kRedo;
        }
        if (t.res == Task::Res::kClean) {
            // What the fold did to the sink and the recorder, as if it had done it here.
            if (m.sink != nullptr && t.sink) m.sink->join(*t.sink);
            t.sink.reset();
            const Worker& wk = *workers[t.worker];
            for (size_t i = t.note_begin; i < t.note_end; ++i) {
                const auto& r = wk.notes.rec(i);
                m.cfg.recorder->note_node(r.hash, wk.notes.bytes(r));
            }
            tot.path_checks += t.path_checks;
            tot.path_walk_bad += t.path_walk_bad;
            tot.path_consumed_drift += t.path_consumed_drift;
            tot.stats.path_hits += t.path_hits;
            ++tot.stats.parallel;
            root = t.root;
        } else {
            // The serial pass's own fold, against the real state and the real sink.
            if (!inline_trie) {
                inline_trie.emplace(m.state, kEmptyRoot);
                inline_trie->set_trie_label("storage");
                inline_trie->set_node_sink(m.sink);
            }
            FoldOut fo;
            root = fold_account(m.state, t, *inline_trie, inline_spill, fo);
            tot.failed = tot.failed || fo.failed;
            tot.missing_nodes += fo.missing;
            tot.path_checks += fo.path_checks;
            tot.path_walk_bad += fo.path_walk_bad;
            tot.path_consumed_drift += fo.path_consumed_drift;
            if (t.res == Task::Res::kRedo) ++tot.stats.redo; else ++tot.stats.inlined;
        }
        // What the walk left for after the fold (see check()): the leaf that carries the
        // root, and the row that publishes it.
        if (!t.readonly) {
            auto& leaf = acc_updates[t.entry];
            leaf.current_off = 0;
            leaf.current_len = t.pa->rlp_into(leaf.buf + 0, root);
        }
        storage_roots[t.addr] = root;
    }
    tot.stats.merge_us = us_since(t_merge);
    // A fold that had to be run again is not expected: the node's log should say so, beside
    // whatever the failed read printed where it happened.
    if (tot.stats.redo > 0) {
        sys_println(std::string{"{\"parallel_folds_redo\":{\"folds\":"} + std::to_string(tot.stats.tasks) +
                    ",\"redone\":" + std::to_string(tot.stats.redo) + ",\"workers\":" +
                    std::to_string(tot.stats.workers) + "}}");
    }
    return tot;
}

}  // namespace silkworm::cmd::state_transition

#endif  // HOST_EXEC
