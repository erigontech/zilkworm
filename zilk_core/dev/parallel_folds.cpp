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
#include <zilk_core/core/trie_zz/rlp_sw.hpp>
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
        //! One node, copied by the worker that read it, so that the thread that merges can hand the copy to the recorder
        //! (WitnessSink::adopt_node) instead of copying it again.
        struct Rec {
            evmc::bytes32 hash;
            Bytes body;
        };

        //! --root-writes-only: the fold that computes the root before the reply notes no
        //! nodes, so the copies are not made either. The rest of the log stands: the
        //! clean check reads it (a fold that notes an account did something it was not
        //! made for), and the counters around it do not move.
        void set_record(bool v) noexcept { record_ = v; }

        void note_node(const evmc::bytes32& hash, ByteView rlp) noexcept override {
            if (!record_) return;
            try {
                recs_.push_back(Rec{hash, Bytes{rlp.data(), rlp.size()}});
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
        //! Hands note `i` to `sink`, which may keep its bytes: each note is handed over once.
        void replay(size_t i, ::zilkworm::WitnessSink& sink) noexcept { sink.adopt_node(recs_[i].hash, std::move(recs_[i].body)); }
        bool bad() const noexcept { return bad_; }

      private:
        std::vector<Rec> recs_;
        bool record_{true};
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
        //! --root-writes-only: the block's written keys of this account, or null when the
        //! check did not run writes-only. A slot the block only read has its pre-value
        //! proven by the second check, after the reply; its update changes nothing, so
        //! the fold leaves it out.
        const ::silkworm::FlatHashSet<evmc::bytes32>* journaled{nullptr};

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
        EarlyFoldSource::Claim early{EarlyFoldSource::kNone};
        std::unique_ptr<EarlyResult> early_res;  //!< a fold made before the check, taken in finish()
    };

    //! What one fold adds to the check's totals.
    struct FoldOut {
        //! The walk failed, or an unmodified account's walk did not come back to its root
        //! (check()'s two rejections; zilkworm #35/#37).
        bool failed{false};
        unsigned missing{0};
        bool absent_row{false};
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
        // Claims of absence (check()): none under an empty root, where every key is absent.
        const bool claims = !mpt::is_zero_quick(storage_root) && storage_root != kEmptyRoot;
        const auto* db_init = state.db_initial_slots_for(addr);
        // An upper bound on the updates below (InlineVec writes past `need` unchecked): a destructed or recreated
        // account's reads are no longer in overflow_slots_.
        const std::size_t need = existing_slots.size() + (created_slots != nullptr ? created_slots->size() : 0) +
                                 (db_init != nullptr ? db_init->size() : 0);
        zilkworm::InlineVec<mpt::TrieNodeFlat, 32> storage_updates(need, storage_spill);
        for (const auto& slot : existing_slots) {
            // --root-writes-only: an unchanged slot (its pre-value is what the fold
            // proves) is the second check's work, like a slot the block never wrote.
            if (t.journaled != nullptr &&
                (t.journaled->find(*reinterpret_cast<const evmc::bytes32*>(slot.key)) ==
                     t.journaled->end() ||
                 zilkworm::eq_hash32(slot.initial, slot.current)))
                continue;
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
        if (db_init != nullptr) {
            // Every slot the block READ, carrying its pre-block value (check() has the
            // reasoning; unit 05 §5.3b).
            for (const auto& [k, init] : *db_init) {
                // --root-writes-only: a slot that is not in the journal was only read:
                // its current value is its initial one (nothing wrote it), so its update
                // is a proof walk, and the check that keeps it runs after the reply.
                if (t.journaled != nullptr && t.journaled->find(k) == t.journaled->end()) continue;
                evmc::bytes32 cur0{};
                if (created_slots != nullptr) {
                    if (const auto it = created_slots->find(k); it != created_slots->end()) {
                        cur0 = it->second;
                    }
                }
                if (evmc::is_zero(init) && evmc::is_zero(cur0)) {
                    // Read as zero and left so: the claim that the key is absent, walked read-only (check()).
                    if (claims) {
                        auto& claim = storage_updates.emplace_back(keccak_bytes32(k));
                        claim.buf[0] = 0x80;
                        claim.self_initial_len = 1;
                    }
                    continue;
                }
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
        out.absent_row = storage_trie.absent_row();
        const auto& ps = storage_trie.path_stats();
        out.path_checks = ps.checks;
        out.path_walk_bad = ps.walk_bad + ps.bad_walk + ps.key_len_bad;
        out.path_consumed_drift = ps.consumed_drift;
        return storage_root;
    }

    //! fold_account over a copy of the slots (FoldSlots): the same updates, the same walk. The two must be kept in step;
    //! account_fold_test.cpp folds random accounts both ways.
    bytes32 fold_rows(const FoldSlots& in, mpt::GridMPT<true>& storage_trie, std::vector<mpt::TrieNodeFlat>& storage_spill,
                      FoldOut& out) {
        bytes32 storage_root = in.storage_root;
        const bool claims = !mpt::is_zero_quick(storage_root) && storage_root != kEmptyRoot;
        zilkworm::InlineVec<mpt::TrieNodeFlat, 32> storage_updates(in.rows.size(), storage_spill);
        for (const auto& r : in.rows) {
            if (r.in_init) {
                const evmc::bytes32 cur = r.in_cur ? r.cur : evmc::bytes32{};
                if (evmc::is_zero(r.init) && evmc::is_zero(cur)) {
                    if (claims) {
                        auto& claim = storage_updates.emplace_back(keccak_bytes32(r.key));
                        claim.buf[0] = 0x80;
                        claim.self_initial_len = 1;
                    }
                    continue;
                }
                auto& node = storage_updates.emplace_back(keccak_bytes32(r.key));
                if (!evmc::is_zero(r.init)) {
                    node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                        node.buf + 0, zeroless_view(ByteView{r.init.bytes, 32})));
                }
                if (cur != r.init) {
                    if (evmc::is_zero(cur)) {
                        node.buf[40] = 0x80;
                        node.current_off = 40;
                        node.current_len = 1;
                    } else {
                        node.current_off = 40;
                        node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                            node.buf + 40, zeroless_view(ByteView{cur.bytes, 32})));
                    }
                }
            } else if (r.in_cur && !evmc::is_zero(r.cur)) {
                auto& node = storage_updates.emplace_back(keccak_bytes32(r.key));
                node.current_off = 40;
                node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                    node.buf + 40, zeroless_view(ByteView{r.cur.bytes, 32})));
            }
        }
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
        if (mpt::is_zero_quick(storage_root)) storage_root = kEmptyRoot;
        storage_trie.set_owner(std::bit_cast<bytes32>(keccak_bytes(in.addr.bytes)));
        storage_trie.reset(storage_root);
        const bytes32 walked = storage_trie.calc_root_from_updates({storage_updates.data(), storage_updates.size()});
        out.failed = storage_trie.failed();
        out.missing = storage_trie.missing_count();
        out.absent_row = storage_trie.absent_row();
        const auto& ps = storage_trie.path_stats();
        out.path_checks = ps.checks;
        out.path_walk_bad = ps.walk_bad + ps.bad_walk + ps.key_len_bad;
        out.path_consumed_drift = ps.consumed_drift;
        return walked;
    }

}  // namespace

struct DeferredFolds::Impl {
    DirectState& state;
    NodeSink* sink;
    const ParallelFolds& cfg;
    std::vector<Task> tasks;
    size_t total_need{0};
    bool writes_only{false};  //!< the check's: read-only slot proofs stay out of the folds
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
            wk->notes.set_record(m.cfg.notes);  // --root-writes-only: the notes are the second check's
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

bool FoldSlots::capture(const DirectState& state, const evmc::address& addr, FoldSlots& out) {
    const auto& created_accounts = state.created_accounts();
    const auto ait = created_accounts.find(addr);
    if (ait == created_accounts.end()) return false;
    const Account& pa = ait->second;
    if (pa.deleted || pa.slot_count > 0 || pa.absent_reads != 0) return false;
    const auto& journals = state.changed_storage_journal();
    const auto jit = journals.find(addr);
    if (jit == journals.end() || jit->second.empty()) return false;
    const auto* created = state.overflow_slots_for(addr);
    const auto* db_init = state.db_initial_slots_for(addr);
    out.addr = addr;
    out.storage_root = std::bit_cast<bytes32>(pa.storage_root);
    out.rows.clear();
    out.rows.reserve(jit->second.size());
    size_t in_cur = 0;
    for (const auto& k : jit->second) {
        FoldSlots::Row r;
        r.key = k;
        if (db_init != nullptr) {
            if (const auto it = db_init->find(k); it != db_init->end()) {
                r.in_init = true;
                r.init = it->second;
            }
        }
        if (created != nullptr) {
            if (const auto it = created->find(k); it != created->end()) {
                r.in_cur = true;
                r.cur = it->second;
                ++in_cur;
            }
        }
        out.rows.push_back(r);
    }
    return in_cur == (created != nullptr ? created->size() : 0);
}

struct EarlyFoldWorker::Impl {
    std::unique_ptr<::zilkworm::HostBackend> backend;  // outlives `wk`, which reads through it
    Worker wk;
    std::vector<mpt::TrieNodeFlat> spill;
};

EarlyFoldWorker::EarlyFoldWorker(std::unique_ptr<::zilkworm::HostBackend> backend) : m_{std::make_unique<Impl>()} {
    m_->backend = std::move(backend);
    m_->wk.state->attach_host(*m_->backend, m_->wk.notes);
    m_->wk.notes.set_record(false);
}

EarlyFoldWorker::~EarlyFoldWorker() = default;

bool EarlyFoldWorker::run(const FoldSlots& in, NodeSink* parent, EarlyResult& out) noexcept {
    try {
        const auto t0 = clock::now();
        Worker& wk = m_->wk;
        wk.state->reset_for_block();
        const auto before = wk.state->node_source_stats();
        out.sink.reset();
        if (parent != nullptr) out.sink = parent->fork();
        wk.trie->set_node_sink(out.sink.get());
        FoldOut fo;
        out.root = fold_rows(in, *wk.trie, m_->spill, fo);
        const auto& after = wk.state->node_source_stats();
        const bool clean = !wk.trie->failed() && !fo.failed && fo.missing == 0 && wk.state->missing_node_hashes().empty() &&
                           !wk.notes.bad() && after.path_hash_bad == before.path_hash_bad &&
                           after.hash_fallbacks == before.hash_fallbacks && (parent == nullptr || out.sink != nullptr);
        if (!clean) {
            out.sink.reset();
            return false;
        }
        if (out.sink) out.sink->seal();
        out.path_checks = fo.path_checks;
        out.path_walk_bad = fo.path_walk_bad;
        out.path_consumed_drift = fo.path_consumed_drift;
        out.path_hits = after.path_hits - before.path_hits;
        out.run_us = us_since(t0);
        return true;
    } catch (...) {
        out.sink.reset();
        return false;
    }
}

std::unique_ptr<DeferredFolds> DeferredFolds::make(DirectState& state, NodeSink* sink,
                                                   const ParallelFolds* cfg, bool writes_only) {
    if (cfg == nullptr || cfg->threads == 0 || !cfg->run || !cfg->open_backend ||
        cfg->recorder == nullptr) {
        return nullptr;
    }
    // The workers read through a backend of their own, and note into a log: both stand in
    // for what the state is attached to. Without a backend there is nothing to stand in for.
    if (!state.host_backed()) return nullptr;
    // A sink that cannot fork keeps the folds where they were.
    if (sink != nullptr && sink->fork() == nullptr) return nullptr;
    return std::unique_ptr<DeferredFolds>(
        new DeferredFolds(std::unique_ptr<Impl>(new Impl{state, sink, *cfg, {}, 0, writes_only})));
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
    if (m_->writes_only) {
        // The block's written slots of this account, if it wrote any: what keeps the
        // read-only proofs out of the fold (fold_account). An account whose journal
        // holds no slot wrote none, and its check's caller has not deferred one at all.
        const auto& journals = m_->state.changed_storage_journal();
        if (const auto js = journals.find(addr); js != journals.end()) t.journaled = &js->second;
    }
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

    // ---- folds made before the check (--early-storage-fold) -------------------------
    const bool use_early = m.cfg.early != nullptr && m.writes_only && !m.cfg.notes;
    size_t left_tasks = m.tasks.size(), left_need = m.total_need;
    if (use_early) {
        for (Task& t : m.tasks) {
            t.early = m.cfg.early->claim(t.addr);
            if (t.early != EarlyFoldSource::kNone) {
                --left_tasks;
                left_need -= t.need;
            }
        }
    }

    // ---- the folds, on the pool ----------------------------------------------------
    const auto t_run = clock::now();
    std::vector<std::unique_ptr<Worker>> workers;
    if (left_tasks >= 2 && left_need >= m.cfg.min_updates) {
        // Largest first: a block's cost is one or two contracts with hundreds of slots and a
        // tail of accounts with one, and the longest fold is what the run waits for.
        std::vector<uint32_t> order;
        order.reserve(left_tasks);
        for (uint32_t i = 0; i < m.tasks.size(); ++i) {
            if (m.tasks[i].early == EarlyFoldSource::kNone) order.push_back(i);
        }
        std::stable_sort(order.begin(), order.end(),
                         [&](uint32_t a, uint32_t b) { return m.tasks[a].need > m.tasks[b].need; });
        const unsigned n = static_cast<unsigned>(std::min<size_t>(m.cfg.threads, left_tasks));
        workers.resize(n);
        std::atomic<size_t> next{0};
        m.cfg.run(n, [&](unsigned w) { run_worker(m, workers, w, order, next); });
        for (const auto& wk : workers) {
            if (wk && wk->claimed > 0) ++tot.stats.workers;
        }
        tot.stats.run_us = us_since(t_run);
    }
    if (use_early) {
        const auto t_wait = clock::now();
        for (Task& t : m.tasks) {
            if (t.early == EarlyFoldSource::kNone) continue;
            t.early_res = m.cfg.early->take(t.addr);
            if (!t.early_res) t.res = Task::Res::kRedo;
        }
        tot.stats.early_wait_us = us_since(t_wait);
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
        if (t.early_res) {
            // A fold made before the check, from the account's final slots.
            if (m.sink != nullptr && t.early_res->sink) m.sink->join(*t.early_res->sink);
            t.early_res->sink.reset();
            tot.path_checks += t.early_res->path_checks;
            tot.path_walk_bad += t.early_res->path_walk_bad;
            tot.path_consumed_drift += t.early_res->path_consumed_drift;
            tot.stats.path_hits += t.early_res->path_hits;
            ++tot.stats.early;
            root = t.early_res->root;
        } else if (t.res == Task::Res::kClean) {
            // What the fold did to the sink and the recorder, as if it had done it here.
            if (m.sink != nullptr && t.sink) m.sink->join(*t.sink);
            t.sink.reset();
            Worker& wk = *workers[t.worker];
            if (m.cfg.notes) {
                for (size_t i = t.note_begin; i < t.note_end; ++i) wk.notes.replay(i, *m.cfg.recorder);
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
            tot.absent_row = tot.absent_row || fo.absent_row;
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

// ======================================================================================
// The account trie's fold on the workers. See run_account_fold in the header for why the
// result is the serial fold's.
// ======================================================================================

namespace {

    //! A part's view of the sink: what its fold puts below the root's child goes to a fork of the real sink as it
    //! comes, and the rest is held, because the merge writes it somewhere else in the order: the fold of the root's
    //! child (a row at a path of one nibble, and the unlink that follows it in the same fold_line), and the part's
    //! own root (path empty), which is not the real root and is dropped.
    class PartSink final : public NodeSink {
      public:
        explicit PartSink(std::unique_ptr<NodeSink> inner) noexcept : inner_{std::move(inner)} {}

        void put(const evmc::bytes32& owner, std::span<const uint8_t> path, const evmc::bytes32& hash,
                 ByteView rlp) override {
            after_child_put_ = false;
            if (path.size() >= 2) {
                inner_->put(owner, path, hash, rlp);
                return;
            }
            if (path.empty()) return;  // the part's root, which is only one slot of the real one
            // The root's child: its fold happens once, so a second row here is not the shape this was made for.
            if (child_put_) {
                bad_ = true;
                return;
            }
            child_put_ = true;
            child_owner_ = owner;
            child_nib_ = path[0];
            child_hash_ = hash;
            child_rlp_.assign(rlp.begin(), rlp.end());
            after_child_put_ = true;  // fold_line's unlink of the ref it replaced follows at once
        }

        void unlink(const evmc::bytes32& old_hash) override {
            if (after_child_put_) {
                after_child_put_ = false;
                if (child_unlink_) bad_ = true;
                child_unlink_ = true;
                child_old_ = old_hash;
                return;
            }
            inner_->unlink(old_hash);
        }

        void seal() override { inner_->seal(); }

        NodeSink& inner() noexcept { return *inner_; }
        bool bad() const noexcept { return bad_; }
        bool child_put() const noexcept { return child_put_; }
        bool child_unlink() const noexcept { return child_unlink_; }

        //! The held rows, written to `real` in the order the fold of the root's child writes them.
        void write_child_rows(NodeSink& real) const {
            if (child_put_) {
                const uint8_t nib = child_nib_;
                real.put(child_owner_, std::span<const uint8_t>{&nib, 1}, child_hash_, ByteView{child_rlp_.data(), child_rlp_.size()});
            }
            if (child_unlink_) real.unlink(child_old_);
        }

      private:
        std::unique_ptr<NodeSink> inner_;
        bool after_child_put_{false}, child_put_{false}, child_unlink_{false}, bad_{false};
        evmc::bytes32 child_owner_{}, child_hash_{}, child_old_{};
        uint8_t child_nib_{0};
        Bytes child_rlp_;
    };

    //! One run of the sorted updates, the ones whose keys begin with `slot`.
    struct AcctPart {
        uint8_t slot{0};
        size_t begin{0}, end{0};  //!< its range in the updates
        enum class Res : uint8_t { kNone, kClean, kRedo } res{Res::kNone};
        unsigned worker{0};
        size_t note_begin{0}, note_end{0};  //!< its range in that worker's NoteLog
        std::unique_ptr<PartSink> sink;
        //! The root's slot as the part's fold left it.
        bool modified{false};
        uint8_t len{0};
        evmc::bytes32 ref{};
        uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0}, path_hits{0};
    };

    struct AcctRun {
        DirectState& state;
        NodeSink* sink;
        const ParallelFolds& cfg;
        evmc::bytes32 prev_root;
        std::span<const mpt::TrieNodeFlat> updates;
        mpt::GridMPT<true>::RootView root;  //!< the pre-state root, as the calling thread unfolded it
        std::vector<AcctPart> parts;
    };

    bool same_ref(const mpt::GridMPT<true>::RootView& a, const mpt::GridMPT<true>::RootView& b, unsigned i) {
        return a.len[i] == b.len[i] && std::memcmp(a.ref[i].bytes, b.ref[i].bytes, a.len[i]) == 0;
    }

    //! One part on a worker thread, against the worker's own state. Sets the part's result; never throws.
    void fold_part_in_worker(AcctRun& r, Worker& wk, AcctPart& p, unsigned w) noexcept {
        try {
            wk.state->reset_for_block();  // the missing-hash list is per fold
            const auto before = wk.state->node_source_stats();
            p.worker = w;
            p.note_begin = wk.notes.size();
            if (r.sink != nullptr) {
                auto fork = r.sink->fork();
                if (!fork) {
                    p.res = AcctPart::Res::kRedo;
                    return;
                }
                p.sink = std::make_unique<PartSink>(std::move(fork));
            }
            wk.trie->set_node_sink(p.sink.get());
            wk.trie->reset(r.prev_root);  // reads and unfolds the root, as every fold of this trie does
            (void)wk.trie->calc_root_from_updates(r.updates.subspan(p.begin, p.end - p.begin));
            p.note_end = wk.notes.size();
            const auto& after = wk.state->node_source_stats();
            const auto rv = wk.trie->root_view();
            const auto& ps = wk.trie->path_stats();
            bool clean = !wk.trie->failed() && wk.trie->missing_count() == 0 &&
                         wk.state->missing_node_hashes().empty() && !wk.notes.bad() &&
                         after.path_hash_bad == before.path_hash_bad && after.hash_fallbacks == before.hash_fallbacks &&
                         (r.sink == nullptr || (p.sink && !p.sink->bad())) && rv.present && rv.branch && !rv.has_value;
            if (clean) {
                // Only its own slot may have moved, and only to a ref: no inserts-only fold deletes one.
                for (unsigned i = 0; i < 16 && clean; ++i) {
                    if (i != p.slot) clean = same_ref(rv, r.root, i);
                }
                clean = clean && rv.len[p.slot] != 0;
                // A fold that changed the root's child wrote its row, and one that did not wrote none. (A child
                // that is embedded has no row, and is a shape the account trie cannot have.)
                if (clean && p.sink) {
                    clean = rv.modified == p.sink->child_put() && (!p.sink->child_unlink() || p.sink->child_put());
                }
                if (clean && !rv.modified) clean = same_ref(rv, r.root, p.slot);
            }
            if (!clean) {
                p.sink.reset();
                p.res = AcctPart::Res::kRedo;
                return;
            }
            if (p.sink) p.sink->seal();
            p.modified = rv.modified;
            p.len = rv.len[p.slot];
            p.ref = rv.ref[p.slot];
            p.path_checks = ps.checks;
            p.path_walk_bad = ps.walk_bad + ps.bad_walk + ps.key_len_bad;
            p.path_consumed_drift = ps.consumed_drift;
            p.path_hits = after.path_hits - before.path_hits;
            p.res = AcctPart::Res::kClean;
        } catch (...) {
            p.sink.reset();
            p.res = AcctPart::Res::kRedo;
        }
    }

    //! Worker `w` of the run: claims parts, largest first, until there are none.
    void run_acct_worker(AcctRun& r, std::vector<std::unique_ptr<Worker>>& workers, unsigned w,
                         const std::vector<uint32_t>& order, std::atomic<size_t>& next) noexcept {
        try {
            std::unique_ptr<::zilkworm::HostBackend> backend = r.cfg.open_backend();
            if (!backend) return;  // this worker cannot read: it takes no part
            auto wk = std::make_unique<Worker>();
            wk->state->attach_host(*backend, wk->notes);
            wk->notes.set_record(r.cfg.notes);  // --root-writes-only: the notes are the second check's
            wk->trie->set_trie_label("account");
            for (;;) {
                const size_t k = next.fetch_add(1, std::memory_order_relaxed);
                if (k >= order.size()) break;
                ++wk->claimed;
                fold_part_in_worker(r, *wk, r.parts[order[k]], w);
            }
            workers[w] = std::move(wk);
        } catch (...) {
            // No backend or no memory before this worker had taken a part: it takes none.
        }
    }

    //! The delete mark -- 0x80 as an update's current value, which no account's RLP is -- of a leaf that is to leave the trie.
    bool is_delete_mark(const mpt::TrieNodeFlat& n) noexcept {
        return n.current_len == 1 && n.buf[n.current_off] == 0x80;
    }

}  // namespace

bool run_account_fold(DirectState& state, NodeSink* sink, const ParallelFolds& cfg, mpt::GridMPT<true>& trie,
                      const evmc::bytes32& prev_root, const evmc::bytes32* expected_root,
                      std::span<const mpt::TrieNodeFlat> updates, FoldStats& stats, AccountFoldOut& out) {
    stats.acct_updates = static_cast<uint32_t>(std::min<size_t>(updates.size(), UINT32_MAX));
    const auto why = [&](AccountFoldWhy y) {
        stats.acct_why = static_cast<uint8_t>(y);
        return false;
    };
    if (updates.size() < cfg.account_min_updates || updates.empty()) return why(AccountFoldWhy::kSmall);
    // The workers read through a backend of their own and note into a log: both stand in for what the state is
    // attached to, so there must be something to stand in for; and a sink that cannot fork cannot be written
    // from other threads.
    if (cfg.threads == 0 || !cfg.run || !cfg.open_backend || cfg.recorder == nullptr || !state.host_backed() ||
        (sink != nullptr && sink->fork() == nullptr)) {
        return why(AccountFoldWhy::kNoWorkers);
    }
    // The root: a branch of two children or more with no value of its own, which reading it unfolds (a root that
    // is missing or malformed makes `trie` fail, and a leaf or an extension is not a branch). zilkworm's GridMPT
    // reads it at its first walk, which has not run yet: read it now, as the constructor once did.
    trie.read_root();
    const auto root = trie.root_view();
    if (trie.failed() || !root.present || !root.branch || root.has_value || std::popcount(root.mask) < 2) {
        return why(AccountFoldWhy::kRoot);
    }
    // The runs: the updates whose keys begin with each nibble. A delete mark anywhere declines the split.
    AcctRun run{state, sink, cfg, prev_root, updates, root, {}};
    {
        int last = -1;
        for (size_t i = 0; i < updates.size(); ++i) {
            const auto& u = updates[i];
            if (is_delete_mark(u)) return why(AccountFoldWhy::kDeletion);
            const int slot = u.key.bytes[0] >> 4;
            if (slot < last) return why(AccountFoldWhy::kOrder);
            if (slot != last) {
                run.parts.emplace_back();
                run.parts.back().slot = static_cast<uint8_t>(slot);
                run.parts.back().begin = i;
                last = slot;
            }
            run.parts.back().end = i + 1;
        }
    }
    const size_t nparts = run.parts.size();

    // ---- the parts, on the pool ----------------------------------------------------------
    const auto t_run = clock::now();
    std::vector<std::unique_ptr<Worker>> workers;
    {
        // Largest first: the part that takes longest is what the run waits for.
        std::vector<uint32_t> order(nparts);
        std::iota(order.begin(), order.end(), 0u);
        std::stable_sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            return run.parts[a].end - run.parts[a].begin > run.parts[b].end - run.parts[b].begin;
        });
        const unsigned n = static_cast<unsigned>(std::min<size_t>(cfg.threads, nparts));
        workers.resize(n);
        std::atomic<size_t> next{0};
        cfg.run(n, [&](unsigned w) { run_acct_worker(run, workers, w, order, next); });
    }
    stats.acct_run_us = us_since(t_run);

    // Every part clean and from a worker that is still there, or none is used.
    bool all_clean = true;
    for (const auto& p : run.parts) {
        all_clean = all_clean && p.res == AcctPart::Res::kClean && p.worker < workers.size() && workers[p.worker];
    }
    if (!all_clean) return why(AccountFoldWhy::kPart);
    for (const auto& wk : workers) {
        if (wk && wk->claimed > 0) ++stats.acct_workers;
    }

    // ---- the merge, in the order the serial walk made its effects --------------------------
    const auto t_merge = clock::now();
    // The root: the pre-state's, each part's slot put in it.
    auto fin = root;
    for (const auto& p : run.parts) {
        fin.len[p.slot] = p.len;
        fin.ref[p.slot] = p.ref;
    }
    ::zilkworm::BranchNode b;
    b.child_ptr.fill(nullptr);
    for (unsigned i = 0; i < 16; ++i) {
        b.child_len[i] = fin.len[i];
        if (fin.len[i] == 0) continue;
        std::memcpy(b.child[i].bytes, fin.ref[i].bytes, fin.len[i]);
        b.mask = static_cast<uint16_t>(b.mask | (1u << i));
    }
    // The encoder keeps its result in a buffer of its own that the next encode overwrites.
    const Bytes encoded{::zilkworm::encode_branch(b)};  // the encoder returns a view of its own buffer
    out.root = ::zilkworm::keccak_bytes(encoded);
    // Nothing of the parts has been written anywhere yet. If their root is not the one the block names, none of it will
    // be: the serial fold runs, and decides (a block that is going to be INVALID, or a split that is wrong).
    if (expected_root != nullptr && out.root != *expected_root) return why(AccountFoldWhy::kMismatch);

    // The sink: the rows below the root's children, run after run; the children of the root, last run first; the root.
    if (sink != nullptr) {
        for (auto& p : run.parts) {
            if (p.sink) sink->join(p.sink->inner());
        }
        for (auto it = run.parts.rbegin(); it != run.parts.rend(); ++it) {
            if (it->sink) it->sink->write_child_rows(*sink);
        }
        // The closing encode writes the root when the fold changed it (zilkworm's fold_line leaves the root to
        // calc_root_impl, so it is written once); a root of under 32 bytes has no row at all. A fold that changed
        // nothing -- read-only proofs, claims of absence -- leaves every slot's ref as it was, so the encoded root
        // is the node the store already holds: putting it again would rewrite an identical row, which the serial
        // fold's sink path no longer does (grid_mpt.cpp's unchanged-root shortcut, whose root_row_bound_ the
        // merge has no case for: a part is clean only when its own read of the root was a position read that
        // matched -- a fallback or a stale row redoes it, and all parts redone declines the split for the serial
        // fold to repair the position), so the merge does not either.
        bool root_changed = false;
        for (const auto& p : run.parts) root_changed = root_changed || p.modified;
        if (encoded.size() >= 32 && root_changed) {
            sink->put(evmc::bytes32{}, std::span<const uint8_t>{}, out.root, ByteView{encoded.data(), encoded.size()});
        }
    }
    for (auto& p : run.parts) p.sink.reset();

    // The recorder: every node the parts read, as if the walk had read them here. --root-writes-only
    // keeps none: the second check, after the reply, is what notes for the witness.
    if (cfg.notes) {
        for (const auto& p : run.parts) {
            Worker& wk = *workers[p.worker];
            for (size_t i = p.note_begin; i < p.note_end; ++i) wk.notes.replay(i, *cfg.recorder);
        }
    }

    // The counters: sums, except what one walk does once and each part did: reading the root and folding it.
    uint64_t checks = 0;
    for (const auto& p : run.parts) {
        checks += p.path_checks;
        out.path_walk_bad += p.path_walk_bad;
        out.path_consumed_drift += p.path_consumed_drift;
        stats.path_hits += p.path_hits;
    }
    out.path_checks = checks - (nparts - 1);  // each part's fold of its root is the one the serial walk makes once
    stats.path_hits -= nparts;                // each part's read of the root; the calling thread's own read stands
    stats.acct_parts = static_cast<uint32_t>(nparts);
    stats.acct_merge_us = us_since(t_merge);
    stats.acct_why = static_cast<uint8_t>(AccountFoldWhy::kNone);
    return true;
}

}  // namespace silkworm::cmd::state_transition

#endif  // HOST_EXEC
