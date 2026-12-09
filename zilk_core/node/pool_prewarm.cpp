// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The txpool prewarm: BlockPipeline::pool_loop_, its round (a template block,
//! the buckets its transactions are split into) and its thread. Moved out of
//! block_pipeline.cpp (pure move); the redesign turns it into pool_session.

#include "block_pipeline.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstring>
#include <span>
#include <thread>
#include <unordered_set>
#include <utility>

#include <zilk_core/core/common/util.hpp>  // keccak256, ByteView
#include <zilk_core/core/common_zz/keccak_memo.hpp>  // keccak256_memo_batch
#include <zilk_core/core/execution/processor.hpp>  // ExecutionProcessor, Receipt
#include <zilk_core/core/protocol/rule_set.hpp>  // rule_set_factory
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/db_trace.hpp>            // --db-trace roles
#include <zilk_core/node/pool_warm_dump.hpp>  // --pool-warm-dump
#include <zilk_core/print.hpp>                  // sys_println
#include <zilk_core/node/host_backend_db.hpp>  // DbHostBackend
#include <zilk_core/node/spec_buckets.hpp>  // SpecBuckets, the round's split
#include <zilk_core/node/spec_pass.hpp>  // SpecLimits, spec_limits (the speculative pass shares them)

namespace zilkworm::host {

void BlockPipeline::pool_loop_() {
    const dbtrace::RoleScope role{dbtrace::kRolePoolPrewarm};
    using clock = std::chrono::steady_clock;
    auto window_open = [this] {
        const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            clock::now().time_since_epoch()).count();
        return now_ms - last_commit_at_ms_.load() <= static_cast<int64_t>(cfg_.pool_prewarm_window_ms);
    };
    bool budget_set = false;
    uint64_t budget_head = 0;
    size_t budget_left = 0;
    uint64_t gas_left = 0;  // --pool-warm-gas-mult: this head's declared-gas allowance left; 0 with the cap off
    bool gas_capped = false;
    bool again = false;  // the last round filled its batch: run the next one without waiting
    pool_dump::Sel head_sel, dumped;  // --pool-warm-dump: this head's selection so far, the last dumped one
    uint64_t dump_head = 0, last_dump_head = 0, probed_head = 0;
    bool landed_due = false;
    const auto dump_out = [this](const std::string& s) {
        if (cfg_.pool_warm_dump_sink) cfg_.pool_warm_dump_sink(s); else sys_println(s);
    };
    while (!stop_.load()) {
        if (!again) {
            // Open window: poll every pool_prewarm_idle_ms, so a transaction accepted
            // mid-window is warmed within a poll (a fixed 2 s timer left most of the
            // window idle). Closed: the long timer.
            std::unique_lock lk{pool_mu_};
            const auto wait = window_open() ? std::chrono::milliseconds(cfg_.pool_prewarm_idle_ms)
                                            : std::chrono::milliseconds(2000);
            pool_cv_.wait_for(lk, wait, [&] { return pool_kick_ || stop_.load(); });
            pool_kick_ = false;
        }
        again = false;
        if (stop_.load()) break;
        if (executing_.load() || pool_ == nullptr || cfg_.chain == nullptr) continue;
        if (!window_open()) continue;
        const HeadInfo head = this->head();
        if (cfg_.mem_pressure_adapt && !cfg_.log_detail && head.number != probed_head) {
            probed_head = head.number;
            (void)take_refault();  // feeds the pressure detector, a block late and off the engine thread
        }
        // the engine drops a block's transactions from the pool just after the head moves: wait for it (one head at most)
        if (landed_due && head.number > dump_head &&
            (pool_settled_.load(std::memory_order_acquire) >= head.number || head.number > dump_head + 1)) {
            std::vector<uint8_t> gone(dumped.size());
            for (size_t i = 0; i < dumped.size(); ++i) gone[i] = !pool_->has(dumped[i]->hash);
            dump_out(pool_dump::landed_json(head.number, dump_head, gone));
            landed_due = false;
            dumped.clear();
        }
        if (!budget_set || budget_head != head.number) {
            head_sel.clear();
            budget_set = true;
            budget_head = head.number;
            budget_left = cfg_.pool_prewarm_budget;  // entries per head: bounds the reads it adds
            gas_capped = cfg_.pool_warm_gas_mult > 0 && head_gas_limit_.load() != 0;
            gas_left = gas_capped ? static_cast<uint64_t>(cfg_.pool_warm_gas_mult * static_cast<double>(head_gas_limit_.load())) : 0;
        }
        if (budget_left == 0) continue;
        // Small rounds: one must end before the next payload arrives, or its
        // reads compete with the critical path (measured: 2,048-transaction
        // rounds on a backlog were interrupted 29 times in 50).
        const size_t round_cap = std::min<size_t>(256, budget_left);
        // This round reads the head the pool warms on: on the batch's overlay
        // when a batched catch-up is live (its maps hold the head's unlanded
        // rows), mdbx's alone otherwise. Captured once here and handed to the
        // round's workers below, so one round reads one state.
        const bool round_overlay = batch_active();
        bool gas_skipped = false;
        const TxPool::WarmPolicy pol{.rank_first_tip = cfg_.pool_warm_rank_first,
                                     .sender_cap = cfg_.pool_warm_sender_cap,
                                     .gas_cap = gas_capped ? gas_left : 0,
                                     .gas_skipped = &gas_skipped,
                                     .max_age = cfg_.pool_warm_max_age};
        auto entries = pool_->to_warm(head.number, round_cap, intx::uint256{head_base_fee_lo_.load()}, pol);
        if (entries.empty()) {
            if (gas_skipped) budget_left = 0;  // what is cold does not fit the gas left: no rescans for the rest of the head
            continue;
        }
        uint64_t cold_gas = 0;  // declared gas of what this round runs for the first time (the warmed prefix of a chain is not new)
        pool_dump::Sel cold;    // --pool-warm-dump: those entries
        for (const auto& e : entries) {
            if (e->warmed_at == head.number) continue;
            cold_gas += e->tx.gas_limit;
            if (cfg_.pool_warm_dump > 0) cold.push_back(e);
        }
        const auto t0 = clock::now();
        pool_round_.store(true, std::memory_order_relaxed);
        struct RoundFlag {
            std::atomic<bool>& f;
            ~RoundFlag() { f.store(false, std::memory_order_relaxed); }
        } round_flag{pool_round_};
        try {
            // A template for the next block: the head's header carried
            // forward. Base fee and gas limit are the head's; a transaction
            // the next block would reject on them is one it would not include.
            // One reader for the round, noted before any transaction of it is begun: a round
            // that spans a commit is simply no longer served (FlatCache).
            const FlatCache::Reader round_flat = flat_cache_.reader(FlatCache::Src::kPool);
            Block tmpl;
            // What BLOCKHASH answers in the workers' states, hashed once for all of them.
            std::vector<::zilkworm::BlockHashEntry> window;
            const auto kept = ancestor_cache_.get();
            if (kept && kept->head_number == head.number && kept->head_hash == head.hash && !kept->headers.empty()) {
                // The cache moves to a head only once its block has landed in the database, so a
                // match is also what the read of the head's row proves in the other branch: the
                // round runs on the head's state, not on its parent's while the commit is going.
                tmpl.header = kept->headers.back();
                window = kept->hashes;
            } else {
                auto rt0 = round_overlay ? db_.begin_read_overlay() : db_.begin_read();
                if (!rt0) continue;
                auto hrlp = db_.get_header_rlp(*rt0, head.number);
                if (!hrlp) continue;
                {
                    ByteView v{*hrlp};
                    if (!silkworm::rlp::decode(v, tmpl.header)) continue;
                }
                const uint64_t first = head.number > cfg_.ancestors ? head.number - cfg_.ancestors : 1;
                for (uint64_t n = first; n <= head.number; ++n) {
                    auto rlp = db_.get_header_rlp(*rt0, n);
                    if (!rlp) continue;
                    BlockHeader h;
                    ByteView v{*rlp};
                    if (silkworm::rlp::decode(v, h)) window.push_back(block_hash_entry(h.number, h.hash()));
                }
                rt0->abort();
            }
            tmpl.header.parent_hash = head.hash;
            tmpl.header.number = head.number + 1;
            tmpl.header.timestamp += 12;
            tmpl.header.gas_used = 0;
            tmpl.transactions.reserve(entries.size());
            for (const auto& e : entries) tmpl.transactions.push_back(e->tx);

            const unsigned W = std::max(2u, std::min<unsigned>(cfg_.pool_prewarm_threads,
                                                               static_cast<unsigned>(tmpl.transactions.size())));
            // The pool admits a transaction for what its sender can pay, not for
            // what a block can hold, and a round cannot be interrupted inside a
            // transaction: one that declares more gas than the head's limit is
            // not run (the next block could not include it), and no worker is
            // given more than that in all.
            const SpecLimits lim = spec_limits(tmpl.header, tmpl.header.gas_limit, *cfg_.chain);
            SpecBuckets buckets{W, lim.gas_cap};
            for (size_t i = 0; i < tmpl.transactions.size(); ++i) {
                const auto& tx = tmpl.transactions[i];
                if (lim.admits(tx)) {
                    buckets.place(i, tx);
                } else {
                    buckets.leave_out(tx);
                }
            }
            const std::vector<std::vector<size_t>> assign = buckets.take();
            std::atomic<size_t> positions{0};
            std::vector<std::thread> workers;
            // The workers reference this frame's locals, so whatever started is
            // joined on every way out of here -- a failed thread creation
            // included, which would otherwise destroy joinable threads.
            struct Joiner {
                std::vector<std::thread>& v;
                ~Joiner() {
                    for (auto& w : v) {
                        if (w.joinable()) w.join();
                    }
                }
            } joiner{workers};
            workers.reserve(W);
            for (unsigned t = 0; t < W; ++t) {
                if (assign[t].empty()) continue;
                workers.emplace_back([&, t] {
                    const dbtrace::RoleScope worker_role{dbtrace::kRolePoolPrewarm};
                    try {
                        auto rt = round_overlay ? db_.begin_read_overlay() : db_.begin_read();
                        if (!rt) return;
                        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
                        if (!st.sanitize()) return;
                        DbHostBackend be{db_, *rt};
                        be.set_crit_gate(&crit_gate_, CritReadGate::Role::kBackground);  // --crit-read-gate: the pool's pre-execution
                        be.set_flat_cache(round_flat);
                        WitnessRecorder rec;
                        st.attach_host(be, rec);
                        st.insert_block_hashes(window);
                        auto rs = silkworm::protocol::rule_set_factory(*cfg_.chain);
                        if (!rs) return;
                        silkworm::ExecutionProcessor proc{tmpl, *rs, st, *cfg_.chain};
                        for (const size_t i : assign[t]) {
                            if (executing_.load() || stop_.load()) break;  // a payload arrived
                            silkworm::Receipt r;
                            proc.execute_transaction(tmpl.transactions[i], r);
                        }
                        size_t n = 0;
                        // A payload may have arrived while the transactions
                        // ran: test it before the next chunk of work, the
                        // batched hashing (the warm loop's per-account
                        // cancellation checks keep their place).
                        if (executing_.load() || stop_.load()) return;
                        // The entry's keys hashed batched (4-way AVX2 where
                        // available), memoized.
                        std::vector<const uint8_t*> akeys, skeys;
                        std::vector<size_t> asizes, ssizes;
                        asizes.reserve(rec.accounts().size());
                        for (const auto& [addr, ar] : rec.accounts()) {
                            akeys.push_back(addr.bytes);
                            asizes.push_back(20);
                            for (const auto& [slot, pre] : ar.slots) {
                                (void)pre;
                                skeys.push_back(slot.bytes);
                                ssizes.push_back(32);
                            }
                        }
                        std::vector<ethash::hash256> ahash(akeys.size()), shash(skeys.size());
                        zilkworm::keccak256_memo_batch(akeys.data(), asizes.data(), ahash.data(),
                                                       akeys.size());
                        zilkworm::keccak256_memo_batch(skeys.data(), ssizes.data(), shash.data(),
                                                       skeys.size());
                        size_t ai = 0, si = 0;
                        for (const auto& [addr, ar] : rec.accounts()) {
                            if (executing_.load() || stop_.load()) break;
                            const auto owner = std::bit_cast<evmc::bytes32>(ahash[ai].bytes);
                            ++ai;
                            {
                                const CritReadGate::ReadScope unit{&crit_gate_, CritReadGate::Role::kBackground};
                                n += prefetch::warm_path(db_, *rt, evmc::bytes32{}, owner);
                            }
                            for (size_t k = 0; k < ar.slots.size(); ++k) {
                                const CritReadGate::ReadScope unit{&crit_gate_, CritReadGate::Role::kBackground};
                                n += prefetch::warm_path(db_, *rt, owner,
                                                         std::bit_cast<evmc::bytes32>(shash[si++].bytes));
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
                pool_stats_.interrupted.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            pool_->mark_warmed(entries, head.number);
            budget_left -= std::min(budget_left, entries.size());
            if (gas_capped) {
                gas_left -= std::min(gas_left, cold_gas);
                if (gas_left < 21000) budget_left = 0;  // not even a transfer fits: the head is done
            }
            if (cfg_.pool_warm_dump > 0) {
                head_sel.insert(head_sel.end(), cold.begin(), cold.end());
                if (budget_left == 0 && !landed_due &&
                    (last_dump_head == 0 || head.number >= last_dump_head + cfg_.pool_warm_dump)) {
                    dump_out(pool_dump::selected_json(head.number, head_sel, intx::uint256{head_base_fee_lo_.load()}));
                    dumped = head_sel;
                    dump_head = last_dump_head = head.number;
                    landed_due = true;
                }
            }
            again = entries.size() == round_cap;
            pool_stats_.rounds.fetch_add(1, std::memory_order_relaxed);
            pool_stats_.txs.fetch_add(entries.size(), std::memory_order_relaxed);
            pool_stats_.positions.fetch_add(positions.load(), std::memory_order_relaxed);
            pool_stats_.ms.fetch_add(static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count()),
                std::memory_order_relaxed);
        } catch (...) {
        }
    }
}

}  // namespace zilkworm::host
