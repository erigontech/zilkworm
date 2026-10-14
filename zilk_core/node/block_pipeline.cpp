// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "block_pipeline.hpp"

#include <bit>
#include <chrono>
#include <cstdio>

#include <magic_enum/magic_enum.hpp>

#include <zilk_core/core/common/util.hpp>

#include <zilk_core/core/protocol/blockchain.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/write_set.hpp>

namespace zilkworm::host {

using ::silkworm::cmd::state_transition::RootChecker;

BlockPipeline::BlockPipeline(HostDb& db, Config cfg) : db_{db}, cfg_{std::move(cfg)} {
    if (cfg_.keep_witness > 0 && cfg_.emit_witness) {
        witness_store_ = std::make_unique<WitnessStore>(cfg_.keep_witness, cfg_.witness_dir);
    }
}

BlockPipeline::~BlockPipeline() {
    if (commit_.joinable()) commit_.join();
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

Result<void> BlockPipeline::commit_now(const BlockWriteSet& ws, Bytes witness, uint64_t number) {
    const auto t0 = std::chrono::steady_clock::now();
    auto w = db_.begin_write();
    if (!w) return std::unexpected(w.error());
    if (auto r = db_.commit_block(*w, ws); !r) return r;
    if (auto r = w->commit(); !r) return std::unexpected(r.error());
    // Only after the block is durably committed: a witness for a block that
    // did not land would be servable for a state that never existed.
    if (witness_store_ && !witness.empty()) witness_store_->put(number, std::move(witness));
    last_commit_ms_.store(static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count()));
    return {};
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
    if (cfg_.chain == nullptr) {
        out.status = Outcome::Status::kInternalError;
        out.internal = Error::kBadPayload;
        return out;
    }
    // The previous block's commit may still be running. It must land before
    // this block's snapshot is taken (the snapshot has to include it) and
    // before any write transaction can begin (mdbx has one writer).
    if (auto r = sync(); !r) {
        out.status = Outcome::Status::kInternalError;
        out.internal = r.error();
        return out;
    }
    refresh_head();
    using clock = std::chrono::steady_clock;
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
        const auto err = chain.insert_block(block, /*check_state_root=*/false);
        if (err != silkworm::ValidationResult::kOk) {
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
                const size_t n = jobs.size();
                prefetch::PathPrefetcher pf{db_, std::move(jobs), cfg_.prefetch_threads, n + 1,
                                            &prefetch::read_path};
                pf.finish();
                out.prefetched = pf.positions();
            }
        }
        out.prefetch_ms = ms_since(t_pf);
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
        ws.undo = project_undo(recorder_, ws);
        out.writeset_ms = ms_since(t_ws);
        const auto t_wit = clock::now();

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
                // transaction -- it goes to memory after the commit succeeds, so
                // 127 of every 128 blocks write no witness to disk at all.
                // Without one, it rides the write set into the db's table.
                if (witness_store_) {
                    pending_witness_ = std::move(*built);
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
        out.commit_ms = last_commit_ms_.load();
        w->abort();  // the snapshot is no longer needed; free the reader slot

        const uint64_t number = block.header.number;
        head_.number = number;
        head_.hash = block.header.hash();
        head_.state_root = res.computed_root;

        if (cfg_.async_commit) {
            // VALID goes back now; the write set lands in the background. A
            // crash in between loses this block, which is what SAFE_NOSYNC
            // already allows: on restart the head is the parent and the CL
            // sends the block again.
            commit_ = std::thread(
                [this, ws = std::move(ws), wit = std::move(pending_witness_), number]() mutable {
                    if (auto r = commit_now(ws, std::move(wit), number); !r) {
                        commit_err_ = r.error();
                    }
                });
            pending_witness_.clear();
        } else {
            if (auto r = commit_now(ws, std::move(pending_witness_), number); !r) {
                pending_witness_.clear();
                refresh_head();
                out.status = Outcome::Status::kInternalError;
                out.internal = r.error();
                return out;
            }
            pending_witness_.clear();
            out.commit_ms = last_commit_ms_.load();
        }

        out.status = Outcome::Status::kValid;
        out.latest_valid_hash = head_.hash;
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
