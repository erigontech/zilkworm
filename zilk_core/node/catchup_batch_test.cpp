// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --catchup-commit-batch: the batched catch-up commit and the no-commit mode
// (catchup_batch.hpp), against the same test chains the fork tests use.
//
// What the tests show:
//   - A batch (every 4 blocks, with the flush running beside the catch-up)
//     lands byte-for-byte the store that per-block commits land: the same
//     rows, the same undo journals, the same hash index, the same meta.
//   - No-commit mode (--catchup-commit-batch 0) writes nothing anywhere: the
//     store's head and every table are exactly what they were, while the
//     in-memory head and every answer walk the overlay. Exited or killed, the
//     store is what it started as -- which is what makes the same payloads an
//     A/B rig: run again on the same file and the landed store matches the
//     run that committed every block.
//   - A crash in the middle of a batched catch-up (the process drops with
//     blocks unflushed) leaves a store whose head is the last landed chunk,
//     and replaying the rest from there ends on the store the uninterrupted
//     run ended on.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/common_zz/data_byte_count.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/node/trie_reader.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/print.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using silkworm::Block;

namespace {

//! One mangler step of an FNV-1a over raw bytes: the digest is a stable hash
//! of every table's rows, in scan order.
void mix(uint64_t& h, const void* p, size_t n) noexcept {
    const auto* b = static_cast<const uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) {
        h ^= b[i];
        h *= 0x100000001b3ull;
    }
}
void mix(uint64_t& h, const std::string& s) noexcept { mix(h, s.data(), s.size()); }
void mix(uint64_t& h, uint64_t v) noexcept { mix(h, &v, sizeof v); }

//! The digest of a store's content: every table that a commit writes, walked
//! in key order. Two stores that agree here agree everywhere the node can
//! tell apart.
//! `with_stats` includes the tables' page and byte counts: a straight run's
//! two stores allocate alike, but an unwind + replay cannot reproduce the
//! page layout of a run that never unwound -- the rows still match exactly.
uint64_t store_digest(const HostDb& db, bool with_stats = true) {
    uint64_t h = 0xcbf29ce484222325ull;
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    const Meta m = db.get_meta(*rt);
    mix(h, m.head);
    mix(h, m.head_hash.bytes, sizeof m.head_hash.bytes);
    mix(h, m.state_root.bytes, sizeof m.state_root.bytes);
    mix(h, m.safe_hash.bytes, sizeof m.safe_hash.bytes);
    mix(h, m.finalized_hash.bytes, sizeof m.finalized_hash.bytes);
    mix(h, m.chain_id);
    mix(h, static_cast<uint64_t>(m.schema_version));
    mix(h, m.next_owner_id);
    mix(h, static_cast<uint64_t>(m.extent_k));
    mix(h, m.extent_seq);

    db.for_each_account(*rt, [&](const evmc::address& a, const AccountRow& row) {
        mix(h, a.bytes, sizeof a.bytes);
        uint8_t buf[kAccountRowMaxEncoded];
        mix(h, buf, encode(row, buf));
        return true;
    });
    db.for_each_storage(*rt, [&](const evmc::address& a, const evmc::bytes32& slot, const evmc::bytes32& v) {
        mix(h, a.bytes, sizeof a.bytes);
        mix(h, slot.bytes, sizeof slot.bytes);
        mix(h, v.bytes, sizeof v.bytes);
        return true;
    });
    db.for_each_code_hash(*rt, [&](const evmc::bytes32& ch) {
        mix(h, ch.bytes, sizeof ch.bytes);
        if (auto body = db.get_code(*rt, ch)) {
            const uint64_t len = body->size();
            mix(h, len);
            mix(h, body->data(), body->size());
        } else {
            mix(h, uint64_t{0xdead});
        }
        return true;
    });
    // The path-keyed node rows, in key order: owner id, path, and the row as
    // stored (a stub stays a stub -- its synthesis is a function of the flat
    // row, which the digest above already carries).
    if (auto cur = db.node_cursor(*rt)) {
        for (bool ok = cur->first(); ok; ok = cur->next()) {
            mix(h, cur->owner_id());
            const auto p = cur->path();
            mix(h, static_cast<uint64_t>(p.size()));
            mix(h, p.data(), p.size());
            const ByteView raw = cur->raw();
            mix(h, static_cast<uint64_t>(raw.size()));
            mix(h, raw.data(), raw.size());
        }
    }
    const uint64_t head = m.head;
    for (uint64_t n = 1; n <= head; ++n) {
        if (auto rlp = db.get_header_rlp(*rt, n)) {
            mix(h, uint64_t{1});
            mix(h, rlp->data(), rlp->size());
        } else {
            mix(h, uint64_t{2});
        }
        const auto c = db.get_canonical(*rt, n);
        mix(h, c.has_value());
        if (c) {
            mix(h, c->bytes, sizeof c->bytes);
            const auto by_hash = db.block_number_by_hash(*rt, *c);
            mix(h, by_hash.has_value());
            if (by_hash) mix(h, *by_hash);
            if (auto body = db.get_body_rlp(*rt, *c)) {
                mix(h, static_cast<uint64_t>(body->size()));
                mix(h, body->data(), body->size());
            }
        }
        const auto undo = db.get_undo(*rt, n);
        mix(h, undo.has_value());
        if (undo) {
            mix(h, undo->accounts.size());
            for (const auto& [a, row] : undo->accounts) {
                mix(h, a.bytes, sizeof a.bytes);
                mix(h, row.has_value());
                if (row) {
                    uint8_t buf[kAccountRowMaxEncoded];
                    mix(h, buf, encode(*row, buf));
                }
            }
            mix(h, undo->storage.size());
            for (const auto& [a, s, v] : undo->storage) {
                mix(h, a.bytes, sizeof a.bytes);
                mix(h, s.bytes, sizeof s.bytes);
                mix(h, v.bytes, sizeof v.bytes);
            }
            mix(h, undo->nodes.size());
            for (const auto& nu : undo->nodes) {
                mix(h, nu.owner.bytes, sizeof nu.owner.bytes);
                mix(h, nu.path_len);
                mix(h, nu.path.data(), nu.path_len);
                mix(h, nu.present);
                mix(h, static_cast<uint64_t>(nu.raw.size()));
                mix(h, nu.raw.data(), nu.raw.size());
            }
            mix(h, undo->has_node_journal);
        }
        if (auto wit = db.get_witness(*rt, n)) {
            mix(h, static_cast<uint64_t>(wit->size()));
            mix(h, wit->data(), wit->size());
        }
        if (auto bal = db.get_bal(*rt, n)) {
            mix(h, static_cast<uint64_t>(bal->size()));
            mix(h, bal->data(), bal->size());
        }
    }
    if (with_stats) {
        for (const auto& [name, st] : db.table_stats(*rt)) {
            mix(h, name);
            mix(h, st.entries);
            mix(h, st.pages);
            mix(h, st.bytes);
        }
    }
    REQUIRE(db.verify_head_root(*rt).has_value());
    return h;
}

//! Like Rig, but around a database file that already exists: a batched
//! catch-up that dies and is restarted opens the same file again.
struct Reopened {
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> engine;

    Reopened(const std::filesystem::path& p, uint32_t retention, uint32_t catchup_commit_batch) {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = retention;
        auto d = HostDb::open(p, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = true;  // witnesses in the database, like keep_witness 0
        pc.prefetch_threads = 4;
        pc.prewarm_threads = 2;
        pc.catchup_commit_batch = catchup_commit_batch;
        pc.catchup_commit_mem_bytes = 0;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        engine = std::make_unique<EngineApi>(*pipe, *db, chain);
        engine->set_log_interval(std::chrono::milliseconds{0});
    }
    BlockPipeline::HeadInfo head() const { return pipe->head(); }
    uint64_t db_head() const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return db->get_meta(*rt).head;
    }
};

//! A chain of `n+1` blocks: one that funds the sender (a withdrawal) and then
//! one block each with a withdrawal and a transfer, so that accounts,
//! storage-free flat rows, undo records and witnesses all move.
std::vector<Block> withdrawal_chain(int n, uint64_t seed) {
    Signer s{seed};
    const auto funded = build_branch({}, {BlockSpec{{{0, 1000, s.address, 1'000'000'000'000}}, {}}});
    std::vector<BlockSpec> specs;
    for (uint64_t i = 0; i < static_cast<uint64_t>(n); ++i) {
        specs.push_back(BlockSpec{{pay(i + 1, i % 5, 1'000'000'000 + i)},
                                  {transfer(s, i, addr(90), 1'000 + i)}});
    }
    std::vector<Block> out{funded.begin(), funded.end()};
    for (const auto& b : build_branch(funded, specs)) out.push_back(b);
    return out;
}

}  // namespace

TEST_CASE("cl-catchup-commit batch N lands the same store as per-block commits", "[node][catchup][batch]") {
    const auto chain = withdrawal_chain(17, 1);

    Rig per_block{"batch-base", /*retention=*/512};
    Rig batched{"batch-n", /*retention=*/512, /*async_commit=*/false, /*keep_witness=*/0, /*with_pool=*/false,
                /*catchup_commit_batch=*/4};
    REQUIRE(batched.pipe->batch_active());

    for (const auto& b : chain) {
        const auto out = per_block.engine->execute_locked(silkworm::Block{b});
        INFO("per-block " << b.header.number << " -> " << static_cast<int>(out.status));
        REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    }
    for (const auto& b : chain) {
        const auto out = batched.engine->execute_locked(silkworm::Block{b}, /*catchup=*/true);
        INFO("batched " << b.header.number << " -> " << static_cast<int>(out.status));
        REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(batched.pipe->flush_batch().has_value());
    REQUIRE(batched.pipe->batch_pending_blocks() == 0);
    REQUIRE(per_block.head().number == chain.back().header.number);
    REQUIRE(batched.head().number == chain.back().header.number);

    // The state root at the committed head, the trie against it, and the whole
    // content: the batched store is the per-block store.
    {
        auto rt1 = per_block.db->begin_read();
        auto rt2 = batched.db->begin_read();
        const Meta m1 = per_block.db->get_meta(*rt1);
        const Meta m2 = batched.db->get_meta(*rt2);
        REQUIRE(m2.head == m1.head);
        REQUIRE(m2.state_root == m1.state_root);
        REQUIRE(m2.head_hash == m1.head_hash);
    }
    REQUIRE(store_digest(*per_block.db) == store_digest(*batched.db));
}

TEST_CASE("cl-catchup-commit batch: the refill's overlay gate holds through a catch-up and opens after the drain",
          "[node][catchup][batch][warm][pipeline]") {
    const auto chain = withdrawal_chain(8, 3);
    Rig r{"batch-refill-gate", /*retention=*/512, /*async_commit=*/false, /*keep_witness=*/0, /*with_pool=*/false,
          /*catchup_commit_batch=*/4};
    REQUIRE(r.pipe->batch_active());
    CHECK(r.pipe->refill_overlay_held());  // a restart begins with a catch-up
    const auto run = [&](size_t i, bool catchup) {
        const auto out = r.engine->execute_locked(silkworm::Block{chain[i]}, catchup);
        REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    };
    for (size_t i = 0; i < 6; ++i) {
        run(i, true);
        CHECK(r.pipe->refill_overlay_held());
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    CHECK(r.pipe->refill_overlay_held());  // landed, but no per-block start yet
    run(6, false);
    CHECK_FALSE(r.pipe->refill_overlay_held());
    CHECK(r.pipe->batch_pending_blocks() == 0);
    run(7, true);  // a later catch-up
    CHECK(r.pipe->refill_overlay_held());
    run(8, false);
    CHECK_FALSE(r.pipe->refill_overlay_held());
    Rig per_block{"batch-refill-gate-1", /*retention=*/512};
    CHECK_FALSE(per_block.pipe->refill_overlay_held());  // no batch: never held
}

TEST_CASE("cl-catchup-commit batch N keeps witnesses identical", "[node][catchup][batch]") {
    // In the database (keep_witness 0) and in the witness store (16 kept), the
    // witness of every block is what the per-block path produced.
    const auto chain = withdrawal_chain(9, 2);

    Rig per_block_db{"batch-wit-base", 512};
    Rig batched_db{"batch-wit-n", 512, false, 0, false, /*catchup_commit_batch=*/3};
    Rig per_block_st{"batch-store-base", 512, false, /*keep_witness=*/16};
    Rig batched_st{"batch-store-n", 512, false, /*keep_witness=*/16, false, /*catchup_commit_batch=*/4};

    for (const auto& b : chain) {
        REQUIRE(per_block_db.engine->execute_locked(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    for (const auto& b : chain) {
        REQUIRE(batched_db.engine->execute_locked(silkworm::Block{b}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    for (const auto& b : chain) {
        REQUIRE(per_block_st.engine->execute_locked(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    for (const auto& b : chain) {
        REQUIRE(batched_st.engine->execute_locked(silkworm::Block{b}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(batched_db.pipe->flush_batch().has_value());
    REQUIRE(batched_st.pipe->flush_batch().has_value());
    for (const auto& b : chain) {
        const auto n = b.header.number;
        REQUIRE(batched_db.witness_of(n) == b.header.hash());
        REQUIRE(batched_db.witness(n) == per_block_db.witness(n));
        REQUIRE(batched_st.witness_of(n) == b.header.hash());
        REQUIRE(batched_st.witness(n) == per_block_st.witness(n));
    }
    REQUIRE(store_digest(*per_block_db.db) == store_digest(*batched_db.db));
}

TEST_CASE("cl-catchup-commit 0 writes nothing, and the same payloads replay identically",
          "[node][catchup][batch][nocommit]") {
    const auto chain = withdrawal_chain(12, 3);
    const bool async = GENERATE(false, true);  // true: no deferred witness takes the commit thread
    CAPTURE(async);

    // What the store looked like before anything ran. The rig's environment is
    // closed here (mdbx refuses a second environment on the same file while
    // one is open, and the reopens below need the file free) -- engine and
    // pipeline first, they read the database -- while the rig itself stays
    // alive holding the path, and cleans it up at the end.
    Rig fresh{"nocommit-fresh", 512};
    const uint64_t before = store_digest(*fresh.db);
    const std::filesystem::path store_path = fresh.tmp.path;
    fresh.engine.reset();
    fresh.pipe.reset();
    fresh.db.reset();

    // A no-commit node: every payload answers VALID, the forkchoice that names
    // the head it built answers VALID from the overlay, the store never moves.
    {
        Rig r{"nocommit", 512, async, /*keep_witness=*/async ? 16u : 0u, false, /*catchup_commit_batch=*/0};
        REQUIRE(r.pipe->batch_never_commit());
        for (const auto& b : chain) {
            const json s = r.np(b);
            INFO("block " << b.header.number << " answered " << s.dump());
            REQUIRE(s["status"] == "VALID");
            REQUIRE(r.fcu(b.header.hash())["status"] == "VALID");
        }
        REQUIRE(r.head().number == chain.back().header.number);
        if (async) {
            r.settle();
            for (const auto& b : chain) REQUIRE(r.witness_of(b.header.number) == b.header.hash());
        }
        // The last block's body lives in the overlay (the database does not
        // hold it): a reader that opts in to the overlay sees it, a plain
        // read does not -- the RPC readers answer null for a block whose
        // body never landed, by design now (host_db.hpp begin_read_overlay).
        REQUIRE(r.has_body_overlay(chain.back().header.hash()));
        REQUIRE(!r.has_body(chain.back().header.hash()));
        // The store: head, root, every table -- exactly what they were. The
        // digest reads the store through plain reads, which never see the
        // overlay (per-Txn capture), so nothing needs dropping first.
        REQUIRE(r.db_head() == 1);
        REQUIRE(store_digest(*r.db) == before);
    }
    // Exited: nothing landed. A node reopened on the same file sees the store
    // as it was; in no-commit mode it re-executes the same blocks and still
    // writes nothing, however hard it is asked to flush. One environment on
    // the file at a time: each reopen closes with its scope.
    {
        Reopened again{store_path, 512, 0};
        REQUIRE(again.db_head() == 1);
        REQUIRE(again.head().number == 1);
        for (const auto& b : chain) {
            const auto out = again.engine->execute_locked(silkworm::Block{b}, true);
            INFO("replayed " << b.header.number << " -> " << static_cast<int>(out.status));
            REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(again.head().number == chain.back().header.number);
        REQUIRE(again.db_head() == 1);  // still nothing written
        REQUIRE(again.pipe->flush_batch().has_value());
        REQUIRE(again.db_head() == 1);  // a flush asked for in no-commit mode writes nothing either
    }
    // The overlay carried what the per-block commits would have carried: a
    // batched reopen of the same file re-executes the same blocks and lands
    // them onto the store the per-block run ends on.
    {
        Reopened landed{store_path, 512, /*catchup_commit_batch=*/4};
        REQUIRE(landed.db_head() == 1);
        for (const auto& b : chain) {
            REQUIRE(landed.engine->execute_locked(silkworm::Block{b}, true).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(landed.pipe->flush_batch().has_value());
        REQUIRE(landed.db_head() == chain.back().header.number);
        {
            Rig committed{"nocommit-committed", 512};
            for (const auto& b : chain) {
                REQUIRE(committed.engine->execute_locked(silkworm::Block{b}).status ==
                        BlockPipeline::Outcome::Status::kValid);
            }
            REQUIRE(store_digest(*landed.db) == store_digest(*committed.db));
        }
    }
}

TEST_CASE("cl-catchup-commit batch: dropping the node mid-batch resumes from the landed head",
          "[node][catchup][batch][crash]") {
    const auto chain = withdrawal_chain(20, 4);

    // The uninterrupted reference: per-block commits to the end.
    uint64_t reference = 0;
    {
        Rig ref{"crash-ref", 512};
        for (const auto& b : chain) {
            REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        }
        reference = store_digest(*ref.db);
    }
    // Execute twelve, land them, then execute the rest with the flush held and
    // die: the store keeps a prefix, the overlay's rest is lost -- the crash
    // without the kill, deterministic because the flush cannot drain.
    TempDb resumed_store{"crash-resumed"};
    {
        Rig r{"crash-run", 512, false, 0, false, /*catchup_commit_batch=*/4};
        for (size_t i = 0; i < 12; ++i) {
            REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}, true).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(r.pipe->flush_batch().has_value());
        const uint64_t landed_head = r.head().number;
        REQUIRE(r.db_head() == landed_head);  // the database holds what the head claims
        r.pipe->pause_batch_flush_for_test(true);
        for (size_t i = 12; i < chain.size(); ++i) {
            const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
            INFO("paused " << chain[i].header.number << " -> " << static_cast<int>(o.status) << " " << o.validation_error);
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(r.pipe->batch_pending_blocks() == chain.size() - 12);  // uncommitted, in the overlay
        REQUIRE(r.db_head() == 13);                                   // the store moved no further
        // <- the crash: the destructor drops everything pending, and what a
        // restart finds is the store's data file -- the landed prefix; the
        // lck died with the process and the pending was never written. The
        // test cannot keep the rig's files, so it takes the data file's bytes
        // now: the flush is held and the batch is drained, so the disk holds
        // exactly what a crash would leave.
        {
            std::error_code ec;
            std::filesystem::copy_file(r.tmp.path, resumed_store.path, std::filesystem::copy_options::none, ec);
            REQUIRE(!ec);
        }
    }
    // A node restarted on that store: its head is what the flush landed; it
    // re-executes the lost blocks from the consensus client and lands them.
    Reopened resumed{resumed_store.path, 512, 4};
    REQUIRE(resumed.db_head() == 13);
    REQUIRE(resumed.head().number == 13);
    for (size_t i = 12; i < chain.size(); ++i) {
        const auto out = resumed.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("resumed " << chain[i].header.number << " -> " << static_cast<int>(out.status));
        REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(resumed.pipe->flush_batch().has_value());
    REQUIRE(resumed.db_head() == chain.back().header.number);
    REQUIRE(store_digest(*resumed.db) == reference);
}

TEST_CASE("cl-catchup-commit batch: the overlay keeps a landed block's rows for a reader whose snapshot predates the landing",
          "[node][catchup][batch][race]") {
    // The flush may land a chunk while a block whose read snapshot predates
    // the landing is still executing: the snapshot does not hold the landed
    // rows, so the overlay must keep answering for them until that reader is
    // gone. A clear beside a live reader (the flush's own, after a drained
    // batch, was exactly that) drops them, and the read falls through to mdbx
    // -- the state as of before the landing. Deterministic here: the test
    // opens the snapshot, makes the flush land under it, and reads after the
    // drain.
    const auto chain = withdrawal_chain(2, 5);
    const Signer s{5};  // the account the chain funds, then pays from

    Rig r{"overlay-race", 512, false, 0, false, /*catchup_commit_batch=*/4};
    // Hold the flush: block 2 joins the overlay and stays pending.
    r.pipe->pause_batch_flush_for_test(true);
    REQUIRE(r.engine->execute_locked(silkworm::Block{chain[0]}, true).status ==
            BlockPipeline::Outcome::Status::kValid);
    REQUIRE(r.pipe->batch_pending_blocks() == 1);
    // A reader whose snapshot predates the landing -- as a block's is when its
    // execute() spans the flush's commit. A block's reader opts in to the
    // overlay (begin_read_overlay); the point of the test is that its answers
    // survive the landing, so this reader opts in too.
    auto stale = r.db->begin_read_overlay();
    REQUIRE(stale.has_value());
    // The flush lands block 2 and drains; flush_pending() returns only once
    // the drain is over, so whatever the drain does on the way out (a clear
    // among it) has already happened by then.
    r.pipe->pause_batch_flush_for_test(false);
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.pipe->batch_pending_blocks() == 0);
    // The snapshot predates the commit: mdbx under it says the account is not
    // there. The overlay must say it is -- the rows the block wrote, which the
    // database now holds too.
    const auto row = r.db->get_account(*stale, s.address);
    REQUIRE(row.has_value());
    REQUIRE(row->balance == intx::uint256{1'000'000'000'000ull} * intx::uint256{1'000'000'000ull});  // the withdrawal's 1e12 gwei
    REQUIRE(row->nonce == 0);
    stale->abort();  // one transaction per thread; the catch-up below opens its own
    // The catch-up goes on, and the store still lands whole.
    for (size_t i = 1; i < chain.size(); ++i) {
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);
}

TEST_CASE("cl-catchup-commit batch: an unwind below the batched head succeeds and the store lands whole",
          "[node][catchup][batch][unwind]") {
    // The batch's rows were in the overlay when the global hook answered every
    // read: the unwind's verify_head_root compared the trie it had just rolled
    // back against the PRE-unwind root the overlay held, and kRootMismatch
    // wedged every reorg for good. The write transaction never sees the
    // overlay now (per-Txn capture), and sync() reclaims what a full flush
    // landed. The test runs with the maps full -- the flush landed everything
    // and no execute() has reclaimed yet -- which is the state that used to
    // break it.
    const auto chain = withdrawal_chain(14, 6);
    REQUIRE(chain.size() == 15);

    // Reference: per-block commits, no unwind -- the store the replay must
    // land again, byte for byte.
    uint64_t reference = 0;
    {
        Rig ref{"unwind-ref", 512};
        for (const auto& b : chain) {
            REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        ref.pipe->sync();
        reference = store_digest(*ref.db, /*with_stats=*/false);
    }
    {
        Rig r{"unwind-batch", 512, false, 0, false, /*catchup_commit_batch=*/4};
        for (const auto& b : chain) {
            REQUIRE(r.engine->execute_locked(silkworm::Block{b}, true).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(r.pipe->flush_batch().has_value());  // landed; the maps still hold it all
        REQUIRE(r.db_head() == chain.back().header.number);
        // Unwind below the batched head.
        REQUIRE(r.engine->unwind_locked(9).has_value());
        REQUIRE(r.head().number == 9);
        REQUIRE(r.db_head() == 9);
        // The store verifies (verify_head_root ran inside unwind_to), and the
        // replay of the unwound range -- on the batch -- lands the same store
        // the uninterrupted run ended on.
        for (size_t i = 8; i < chain.size(); ++i) {
            const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
            INFO("replayed " << chain[i].header.number << " -> " << static_cast<int>(o.status));
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(r.pipe->flush_batch().has_value());
        REQUIRE(r.db_head() == chain.back().header.number);
        REQUIRE(store_digest(*r.db, /*with_stats=*/false) == reference);
    }
}

TEST_CASE("cl-catchup-commit batch: a forkchoiceUpdated reorg below the batched head succeeds",
          "[node][catchup][batch][fcu-reorg]") {
    // The FCU path: keep a fork on top of an unlanded-then-landed block, name
    // it with a forkchoiceUpdated, and let the engine unwind to the fork point
    // and execute the fork. Same state as the unwind test: the batch's rows
    // are in the maps (flushed, not reclaimed).
    const auto chain = withdrawal_chain(14, 6);
    REQUIRE(chain.size() == 15);
    // A fork of two blocks on top of block 9 (chain[0..7] are blocks 2..9).
    const auto fork = build_branch({chain.begin(), chain.begin() + 8},
                                   {BlockSpec{{pay(20, 21, 2'000'000'000)}, {}},
                                    BlockSpec{{{22, 23, addr(31), 3'000'000'000}}, {}}});
    REQUIRE(fork.size() == 2);
    REQUIRE(fork[0].header.number == 10);
    REQUIRE(fork[1].header.number == 11);

    uint64_t reference = 0;
    {
        Rig ref{"fcu-ref", 512};
        for (const auto& b : chain) {
            REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(ref.np(fork[0])["status"] == "ACCEPTED");
        REQUIRE(ref.np(fork[1])["status"] == "ACCEPTED");
        // Naming fork[1] joins through fork[0]: the unwind goes to the fork
        // point and both fork blocks execute.
        REQUIRE(ref.fcu(fork[1].header.hash())["status"] == "VALID");
        REQUIRE(ref.head().hash == fork[1].header.hash());
        reference = store_digest(*ref.db, /*with_stats=*/false);
    }
    {
        Rig r{"fcu-batch", 512, false, 0, false, /*catchup_commit_batch=*/4};
        for (const auto& b : chain) {
            REQUIRE(r.engine->execute_locked(silkworm::Block{b}, true).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(r.pipe->flush_batch().has_value());
        REQUIRE(r.db_head() == chain.back().header.number);
        REQUIRE(r.np(fork[0])["status"] == "ACCEPTED");
        REQUIRE(r.np(fork[1])["status"] == "ACCEPTED");
        REQUIRE(r.fcu(fork[1].header.hash())["status"] == "VALID");
        REQUIRE(r.head().hash == fork[1].header.hash());
        REQUIRE(r.db_head() == 11);
        REQUIRE(store_digest(*r.db, /*with_stats=*/false) == reference);
    }
}

TEST_CASE("cl-catchup-commit batch: the first catch-up block joins the per-block commit of the payload before it",
          "[node][catchup][batch][transition]") {
    // A payload answered VALID hands its write set to the commit thread and
    // moves the head at once; the catch-up's first block used to open its
    // snapshot before that landing, and executed on the state as of the block
    // before it. Here the commit is held deterministically: the test holds a
    // write transaction, so the commit thread stands in begin_write until the
    // test lets go. The batch branch must JOIN it (and wait), which is what
    // the not-ready check proves.
    const auto chain = withdrawal_chain(4, 7);

    Rig r{"np-to-catchup", 512, /*async_commit=*/true, 0, false, /*catchup_commit_batch=*/4};
    {
        // Hold the writer from its own thread: mdbx gives a thread one
        // transaction at a time, and the engine thread (this one, and the
        // async one below) must be free to read. Block 2's commit cannot land
        // while this transaction is open.
        std::promise<void> held, release;
        std::future<void> held_f = held.get_future(), release_f = release.get_future();
        std::thread holder{[&] {
            auto w = r.db->begin_write();
            if (w) {
                held.set_value();
                release_f.wait();
                (void)w->commit();
            } else {
                held.set_exception(std::make_exception_ptr(std::runtime_error{"no write txn"}));
            }
        }};
        held_f.wait();
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[0]}).status ==
                BlockPipeline::Outcome::Status::kValid);
        REQUIRE(r.db_head() == 1);  // the commit is held: the store still at block 1
        // The catch-up block, on its own thread: the fixed branch waits for
        // the held commit; a branch without the join would run at once and
        // answer on a snapshot that predates block 2's landing.
        std::future<BlockPipeline::Outcome> late = std::async(std::launch::async, [&] {
            return r.engine->execute_locked(silkworm::Block{chain[1]}, /*catchup=*/true);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds{150});
        REQUIRE(late.wait_for(std::chrono::milliseconds{0}) != std::future_status::ready);
        // Let the commit land; the join releases and the block executes on it.
        release.set_value();
        holder.join();
        const auto out = late.get();
        INFO("catch-up block 3 -> " << static_cast<int>(out.status));
        REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    }
    // The batch goes on, and the store lands the whole chain.
    for (size_t i = 2; i < chain.size(); ++i) {
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());

    Rig ref{"np-to-catchup-ref", 512};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.db_head() == chain.back().header.number);
    REQUIRE(store_digest(*r.db) == store_digest(*ref.db));
}

namespace {

//! The file with its trailer's generated_at value (YYYY-MM-DDTHH:MM:SSZ) blanked.
std::string mask_generated_at(std::string s) {
    const std::string key = "\"generated_at\":\"";
    const auto p = s.find(key);
    REQUIRE(p != std::string::npos);
    const size_t v = p + key.size();
    REQUIRE(s.size() >= v + 20);
    REQUIRE((s[v + 4] == '-' && s[v + 10] == 'T' && s[v + 13] == ':' && s[v + 19] == 'Z'));
    s.replace(v, 20, std::string(20, '#'));
    return s;
}

}  // namespace

TEST_CASE("cl-catchup-commit batch: a diff written during a batch matches the per-block mode's",
          "[node][catchup][batch][diff]") {
    // The diff saver writes on the flush's after_commit and the diff API reads
    // through plain reads: with the global overlay they read POST values out
    // of the pending blocks' maps -- the state of the batch's head, not of the
    // range's end -- and the file was wrong during a catch-up. Reads through a
    // transaction that never opted in see the committed store (per-Txn
    // capture), so a diff of landed blocks is what the per-block mode wrote.
    // The test runs with the maps full (flushed, not reclaimed), the state
    // that used to leak into these reads.
    const auto chain = withdrawal_chain(12, 8);
    REQUIRE(chain.size() == 13);  // blocks 2..14

    TempDir diff_dir;
    const auto path_of = [&](const char* name) { return diff_dir.path / name; };
    uint64_t reference = 0;
    {
        Rig ref{"diff-ref", 512};
        for (const auto& b : chain) {
            REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        ref.pipe->sync();
        const auto rep = bal::write_diff(*ref.db, bal::WriteOptions{path_of("ref.z6sd"), 3, 12});
        REQUIRE(rep.has_value());
        reference = store_digest(*ref.db, /*with_stats=*/false);
    }
    TempDir batched_dir;
    Rig r{"diff-batch", 512, false, 0, false, /*catchup_commit_batch=*/4};
    for (const auto& b : chain) {
        REQUIRE(r.engine->execute_locked(silkworm::Block{b}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);
    REQUIRE(r.pipe->batch_pending_blocks() == 0);
    {
        const auto rep = bal::write_diff(*r.db, bal::WriteOptions{batched_dir.path / "batch.z6sd", 3, 12});
        REQUIRE(rep.has_value());
    }
    REQUIRE(store_digest(*r.db, /*with_stats=*/false) == reference);
    // The two files, byte for byte, but for the trailer's generated_at (the write time, whole seconds).
    const auto slurp = [](const std::filesystem::path& p) {
        std::ifstream f{p, std::ios::binary};
        REQUIRE(f.good());
        return std::string{std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
    };
    const std::string sa = slurp(path_of("ref.z6sd")), sb = slurp(batched_dir.path / "batch.z6sd");
    REQUIRE(sa.size() == sb.size());
    const bool same = mask_generated_at(sa) == mask_generated_at(sb);  // a bool: a failed REQUIRE would print both binary files
    REQUIRE(same);
    // A write a second later differs in that stamp alone: a second boundary between two writes (slow TSan runs) is not a diff.
    std::this_thread::sleep_for(std::chrono::milliseconds{1100});
    REQUIRE(bal::write_diff(*r.db, bal::WriteOptions{batched_dir.path / "later.z6sd", 3, 12}).has_value());
    const std::string sc = slurp(batched_dir.path / "later.z6sd");
    REQUIRE(sc.size() == sb.size());
    CHECK(sc != sb);
    const bool same_later = mask_generated_at(sc) == mask_generated_at(sb);
    CHECK(same_later);
}

//! A whole file's bytes, hashed the same way the store digest is.
uint64_t file_digest(const std::filesystem::path& p) {
    std::ifstream f{p, std::ios::binary};
    REQUIRE(f.good());
    uint64_t h = 0xcbf29ce484222325ull;
    std::string all{std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
    mix(h, all);
    return h;
}

TEST_CASE("cl-catchup-commit 0: forkchoices, forks, unwinds and exits write nothing anywhere",
          "[node][catchup][batch][nocommit-writes]") {
    // The no-commit mode's promise, attacked from every side the store can be
    // written from: a forkchoice below the head (the forkchoice path that used
    // to run unwind_to and commit), a kept fork executed and named, a direct
    // unwind, a begin_write by hand, and the exit. The store's bytes -- the
    // data file, and every file the run could have touched -- are what they
    // were. The witness store and the extent region are not opened at all in
    // this mode (the pipeline skips the first, the options open the second
    // read-only), so there is nothing for them to have written.
    const auto chain = withdrawal_chain(10, 9);
    REQUIRE(chain.size() == 11);  // blocks 2..11
    // A fork of two blocks on top of block 9 (chain[0..7] are blocks 2..9).
    const auto fork = build_branch({chain.begin(), chain.begin() + 8},
                                   {BlockSpec{{pay(30, 31, 5'000'000'000)}, {}},
                                    BlockSpec{{{32, 33, addr(41), 6'000'000'000}}, {}}});
    REQUIRE(fork.size() == 2);

    // The untouched store, on a path the no-commit node reopens: a Rig commits
    // block 1 and is closed, as the [nocommit] test does.
    Rig fresh{"nocommit-w-fresh", 512};
    const std::filesystem::path store_path = fresh.tmp.path;
    fresh.engine.reset();
    fresh.pipe.reset();
    fresh.db.reset();
    // After the close: a clean close turns the meta page once (SAFE_NOSYNC);
    // what the no-commit run must leave alone is the file as it opens it.
    const uint64_t before = file_digest(store_path);

    uint64_t reference_digest = 0;
    {
        Reopened r{store_path, 512, /*catchup_commit_batch=*/0};
        REQUIRE(r.pipe->batch_never_commit());
        // The guard, by hand: a write transaction is refused, with the error
        // that names the mode.
        const auto w = r.db->begin_write();
        REQUIRE(!w.has_value());
        REQUIRE(w.error() == Error::kDbNoWrite);

        auto np = [&](const silkworm::Block& b) {
            const json res = json::parse(r.engine->handle(new_payload_request(b).dump()));
            REQUIRE(res.contains("result"));
            return res["result"];
        };
        auto fcu = [&](const evmc::bytes32& h) {
            const json res = json::parse(r.engine->handle(forkchoice_request(h).dump()));
            REQUIRE(res.contains("result"));
            return res["result"]["payloadStatus"];
        };
        // The first eight chain blocks, on the overlay; the forkchoice that
        // names each head.
        for (size_t i = 0; i < 8; ++i) {
            REQUIRE(np(chain[i])["status"] == "VALID");
            REQUIRE(fcu(chain[i].header.hash())["status"] == "VALID");
        }
        REQUIRE(r.head().number == 9);
        // A forkchoice naming the one block the store holds (an ancestor of
        // the overlay head): VALID, the head stays, nothing lands.
        REQUIRE(fcu(chain[0].header.parent_hash)["status"] == "VALID");
        // The fork extends the head as any payload would; the forkchoice that
        // names it executes it (its anchor is the head: no unwind, no write).
        REQUIRE(np(fork[0])["status"] == "VALID");
        REQUIRE(np(fork[1])["status"] == "VALID");
        REQUIRE(fcu(fork[1].header.hash())["status"] == "VALID");
        REQUIRE(r.head().number == 11);
        // The original chain's blocks, now on another branch: kept or SYNCING,
        // never written. A forkchoice below the head in no-commit mode is
        // answered from what the store and the kept chains hold, and unwinds
        // nothing.
        REQUIRE(np(chain[8])["status"] == "SYNCING");
        REQUIRE(np(chain[9])["status"] == "SYNCING");
        REQUIRE(fcu(chain[9].header.hash())["status"] == "SYNCING");
        // A direct unwind below the overlay head: refused by the guard.
        const auto u = r.engine->unwind_locked(5);
        REQUIRE(!u.has_value());
        REQUIRE(u.error() == Error::kDbNoWrite);
        // A flush asked for in no-commit mode: success, nothing to do.
        REQUIRE(r.pipe->flush_batch().has_value());
        REQUIRE(r.db_head() == 1);
        // What the overlay holds is what a committing run would have: a
        // batching reopen of the same store lands the same rows (the digest
        // comes after the reopen below; the reference run's digest now).
        {
            Rig committed{"nocommit-w-committed", 512};
            for (const auto& b : chain) {
                REQUIRE(committed.engine->execute_locked(silkworm::Block{b}).status ==
                        BlockPipeline::Outcome::Status::kValid);
            }
            reference_digest = store_digest(*committed.db, /*with_stats=*/false);
        }
        // The bytes, while the environment is still open: the data file
        // exactly what it was, and nothing else beside it (the witness store
        // is not opened here, and the extent region is not configured). A
        // clean close turns the meta page afterwards (MDBX_SAFE_NOSYNC), which
        // is not this run's doing -- so the check lives inside the scope.
        {
            std::error_code ec;
            const auto before_bytes = std::filesystem::file_size(store_path, ec);
            REQUIRE(!ec);
            REQUIRE(before_bytes > 0);
            REQUIRE(file_digest(store_path) == before);
            // Everything the store could own sits beside its data file and
            // carries its name: the -lck and (when configured) the extent
            // directory. The temp directory holds other tests' scratch, so
            // the check is by name.
            for (const auto& e : std::filesystem::directory_iterator{store_path.parent_path()}) {
                const auto name = e.path().filename().string();
                if (name.rfind(store_path.filename().string(), 0) != 0) continue;
                INFO("store-dir entry: " << name);
                REQUIRE((name == store_path.filename().string() || name == store_path.filename().string() + "-lck"));
            }
        }
    }
    // And what the no-commit run carried is what committing it would land:
    // a batching reopen re-executes the chain and the fork never came back --
    // the store it would have built from the chain alone is the reference.
    {
        Reopened landed{store_path, 512, /*catchup_commit_batch=*/4};
        for (const auto& b : chain) {
            REQUIRE(landed.engine->execute_locked(silkworm::Block{b}, true).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(landed.pipe->flush_batch().has_value());
        REQUIRE(store_digest(*landed.db, /*with_stats=*/false) == reference_digest);
    }
}



TEST_CASE("cl-catchup-commit batch: a request below the head is answered from the database -- the batch does not land for it",
          "[node][catchup][batch][flush]") {
    // A forkchoiceUpdated that does not name our head and a newPayload whose
    // parent is not our head are decided on the database and the kept chains
    // (forkchoice_to_nolock / side_payload_nolock): every row those decisions read is a landed one, and a block the batch still holds is not
    // found, which answers SYNCING (the payload kept) -- legal, and the CL retries once the chunks have landed it. A request must not land
    // the batch: that drained the whole pending batch (up to the auto cap, ~4 GB) under EngineApi::mu_ at every such request. The pin: after
    // each request the batch is exactly what it was -- pending 2, the database head still at the landed prefix -- and the ancestor forkchoice
    // still answers VALID with the head staying.
    const auto chain = withdrawal_chain(11, 14);
    REQUIRE(chain.size() == 12);  // blocks 2..13
    Rig r{"req-land", 512, false, 0, false, /*catchup_commit_batch=*/4};
    // Blocks 2..9 commit per block (catchup=false: the batch is not engaged);
    // 10 and 11 join the batch and stay pending -- 2 < the cap of 4, so the
    // append trigger never arms and nothing can land. No pause hook, no
    // timing: the state at the request is exact.
    for (size_t i = 0; i < 8; ++i) {
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.db_head() == 9);
    for (size_t i = 8; i < 10; ++i) {
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->batch_pending_blocks() == 2);
    REQUIRE(r.db_head() == 9);  // the database is behind the overlay head
    REQUIRE(r.head().number == 11);
    // A forkchoice naming a landed ancestor: VALID, the head stays -- and the
    // batch must still be pending (before the fix the request landed it).
    const auto a = r.fcu(chain[7].header.hash());  // block 9
    INFO("fcu ancestor -> " << a.dump());
    REQUIRE(a["status"] == "VALID");
    REQUIRE(r.pipe->batch_pending_blocks() == 2);  // FAILS before the fix: 0
    REQUIRE(r.db_head() == 9);
    REQUIRE(r.head().number == 11);  // the head stays either way
    // A payload whose parent is held nowhere: SYNCING, kept -- the batch is
    // still exactly what it was.
    silkworm::BlockHeader ghost{};
    ghost.number = 12;
    ghost.timestamp = 1000 + 12 * 12;
    ghost.gas_limit = 30'000'000;
    ghost.base_fee_per_gas = 1'000'000'000;
    ghost.gas_used = 15'000'000;
    const silkworm::Block stranger = make_block(ghost, pay(90, 91, 7'000'000'000), base_header().state_root);
    const auto p = r.np(stranger);
    INFO("np stranger -> " << p.dump());
    REQUIRE(p["status"] == "SYNCING");
    REQUIRE(r.pipe->batch_pending_blocks() == 2);  // FAILS before the fix: 0
    REQUIRE(r.db_head() == 9);
    // The catch-up's own landing is untouched: the run's blocks land at the stop.
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == 11);
    REQUIRE(r.pipe->batch_pending_blocks() == 0);
}

TEST_CASE("cl-catchup-commit batch: the memory bound lands what is pending and the accounting follows it",
          "[node][catchup][batch][bound]") {
    // A bound of one byte makes every block land before the next begins: the
    // execute-start flush is what keeps the bound a bound. The accounting
    // follows the landing -- bytes_ drops when the chunk leaves pending (the
    // drain subtracts; fail_ adds back) -- so the bound does not pin the
    // flush on forever, and the store is the per-block run's.
    const auto chain = withdrawal_chain(8, 10);
    {
        Rig r{"bound-batch", 512, false, 0, false, /*catchup_commit_batch=*/4,
              /*catchup_commit_mem_bytes=*/1};
        for (const auto& b : chain) {
            const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
            INFO("bound " << b.header.number << " -> " << static_cast<int>(o.status));
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(r.pipe->flush_batch().has_value());
        REQUIRE(r.pipe->batch_pending_bytes() == 0);
        REQUIRE(r.db_head() == chain.back().header.number);
        {
            Rig ref{"bound-ref", 512};
            for (const auto& b : chain) {
                REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                        BlockPipeline::Outcome::Status::kValid);
            }
            REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
        }
    }
    // No-commit mode at the bound: nothing can land, so the catch-up stops
    // there -- loudly, with a refusal naming the block and the bound -- instead
    // of growing until the OOM killer ends it. The write sets are dropped at
    // append (nothing can flush them), so the overlay's memory is the maps'
    // alone; the first block joins, the second is refused, the store untouched.
    {
        Rig n{"bound-nocommit", 512, false, 0, false, /*catchup_commit_batch=*/0,
              /*catchup_commit_mem_bytes=*/1};
        REQUIRE(n.engine->execute_locked(silkworm::Block{chain[0]}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
        const auto o = n.engine->execute_locked(silkworm::Block{chain[1]}, true);
        INFO("refused " << chain[1].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kInternalError);
        REQUIRE(o.internal == Error::kOverlayFull);
        // The refusal repeats, the node lives, the store never moved.
        REQUIRE(n.engine->execute_locked(silkworm::Block{chain[2]}, true).internal == Error::kOverlayFull);
        REQUIRE(n.pipe->flush_batch().has_value());
        REQUIRE(n.db_head() == 1);
        REQUIRE(n.pipe->batch_pending_blocks() == 0);  // the write sets were dropped at append
        // The rows the first block wrote are the overlay's: the next open (the
        // committing path) re-executes and lands them.
        const Signer s{10};
        const auto row = n.db->get_account(*n.db->begin_read_overlay(), s.address);
        REQUIRE(row.has_value());  // funded by block 2, on the overlay
    }
}


TEST_CASE("cl-catchup-commit batch: the flush thread lands chunks while the catch-up runs",
          "[node][catchup][batch][bgflush]") {
    // The block-count trigger alone (no mem bound): blocks 8, 16, 24 of a
    // 30-block chain each arm the flush thread. The engine thread must not be
    // able to swallow the trigger: take_error() at the next block's start once
    // cleared flush_due_ before the flush thread's wait ever saw it, and then
    // nothing landed until the run's end -- the whole catch-up rode the
    // overlay (seen on the bench: one drain, at shutdown, of every block).
    // What must hold here: past two triggers, what is pending is under the
    // chunk size, and the chunks are IN THE DATABASE, not dropped.
    const auto chain = withdrawal_chain(30, 8);
    Rig r{"bgflush", 512, false, 0, false, /*catchup_commit_batch=*/8};
    // A small sleep between blocks is the window the engine thread gives the
    // flush thread on a real catch-up (the payload fetch); without it the
    // engine reaches the next block's take_error before the woken thread gets
    // the lock at all. What must hold DURING the run: a trigger's chunks land
    // while blocks keep executing -- the old take_error cleared flush_due_
    // under this window and nothing landed until the run's end (the bench's
    // single drain, of every block, at shutdown).
    size_t min_pending = SIZE_MAX;
    for (size_t i = 0; i < 20; ++i) {
        const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("batched " << chain[i].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
        min_pending = std::min(min_pending, r.pipe->batch_pending_blocks());
    }
    CHECK(min_pending < 8);  // a mid-run flush landed something while blocks kept coming
    // The flush is asynchronous: wait it out, then the trigger's chunks must
    // have landed. A dead trigger leaves every block pending forever.
    bool landed = false;
    for (int i = 0; i < 200 && !landed; ++i) {  // ~2 s
        if (r.pipe->batch_pending_blocks() < 8) landed = true;
        else std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    CHECK(landed);
    CHECK(r.pipe->batch_pending_blocks() < 8);
    CHECK(r.db_head() >= 8);  // the landed chunks are in the database
    for (size_t i = 20; i < chain.size(); ++i) {
        const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("batched " << chain[i].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);
    Rig ref{"bgflush-ref", 512};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
}

TEST_CASE("cl-catchup-commit batch: take_error keeps the armed trigger -- a rejected block loses nothing",
          "[node][catchup][batch][bgflush]") {
    // Deterministic pin of the take_error fix: the flush is HELD while 8
    // blocks arm the trigger (pending == the 8-block cap); the next block is
    // REJECTED, so it runs take_error() at its start and appends nothing --
    // nothing re-arms the trigger after it. Past the unpause the trigger must
    // still be set and the 8 blocks must be IN the database. The old
    // take_error cleared flush_due_ on every take -- the engine reaches the
    // next block's start before the woken flush thread ever sees the trigger
    // -- so there nothing ever landed until the run's end, and this test
    // fails (pending stays 8, the database head stays at genesis).
    const auto chain = withdrawal_chain(9, 8);
    REQUIRE(chain.size() == 10);  // numbers 2..11: 8 to batch, then one to reject
    Rig r{"bgflush-take", 512, false, 0, false, /*catchup_commit_batch=*/8};
    r.pipe->pause_batch_flush_for_test(true);
    for (size_t i = 0; i < 8; ++i) {
        const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("batched " << chain[i].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->batch_pending_blocks() == 8);  // the 8th armed the trigger; the flush is held
    // The rejected block: a state root the block does not produce -- the
    // pipeline executes it, finds the mismatch, and appends nothing.
    silkworm::Block wrong{chain[8]};
    wrong.header.state_root.bytes[0] ^= 0xff;
    const auto o = r.engine->execute_locked(std::move(wrong), true);
    INFO("rejected " << chain[8].header.number << " -> " << static_cast<int>(o.status) << " " << o.validation_error);
    REQUIRE(o.status == BlockPipeline::Outcome::Status::kInvalid);
    REQUIRE(r.pipe->batch_pending_blocks() == 8);  // still nothing landed: the armed trigger is what lands it
    r.pipe->pause_batch_flush_for_test(false);
    // The flush thread wakes with the trigger still set and lands the 8.
    bool landed = false;
    for (int i = 0; i < 500 && !landed; ++i) {  // ~5 s, generously
        if (r.pipe->batch_pending_blocks() == 0) {
            landed = true;
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
    }
    REQUIRE(landed);
    REQUIRE(r.db_head() == 9);  // genesis 1 + the 8 blocks; genesis 1 alone is the old code's answer
    REQUIRE(r.pipe->flush_batch().has_value());
}


TEST_CASE("cl-catchup-commit: the CLI's flag resolution (the default matrix)",
          "[node][catchup][automem]") {
    // resolve_catchup_commit is z6m_node.cpp's resolution, pure. The inputs
    // are the parsed flags: `_given` true when the flag was on the line at
    // all, `_auto` true when its last value was 'auto' (a repeated flag's
    // last value wins -- a number after 'auto' cleared the _auto flag in the
    // parse, which is why the auto shapes below arrive with batch_auto true
    // or false exactly as the parse leaves them).
    // Bare line: the auto shape -- the cap is the auto cap, the bound follows
    // the machine, nothing is demoted.
    {
        const auto c = resolve_catchup_commit(1, false, false, false, false, false);
        CHECK(c.batch == kAutoBatchBlocks);
        CHECK(c.mem_auto);
        CHECK_FALSE(c.demoted);
    }
    // --catchup-commit-mem-gb auto alone: batching turns on at the cap too.
    {
        const auto c = resolve_catchup_commit(1, false, false, true, true, false);
        CHECK(c.batch == kAutoBatchBlocks);
        CHECK(c.mem_auto);
        CHECK_FALSE(c.demoted);
    }
    // Explicit numbers keep their meanings.
    {
        const auto c = resolve_catchup_commit(8, false, true, false, false, false);
        CHECK(c.batch == 8);  // batches of 8, the fixed 8 GiB bound it always had
        CHECK_FALSE(c.mem_auto);
        CHECK_FALSE(c.demoted);
    }
    CHECK(resolve_catchup_commit(0, false, true, false, false, false).batch == 0);  // no-commit
    CHECK(resolve_catchup_commit(1, false, true, false, false, false).batch == 1);  // per-block
    // The legal mixes: an auto cap with a fixed bound, both auto.
    CHECK(resolve_catchup_commit(1, true, true, false, true, false).batch == kAutoBatchBlocks);
    CHECK_FALSE(resolve_catchup_commit(1, true, true, false, true, false).mem_auto);
    CHECK(resolve_catchup_commit(1, true, true, true, true, false).mem_auto);
    // The parse rule the resolution rides on: a number after 'auto' on the
    // same flag cleared batch_auto (last value wins) -- the resolution then
    // sees an explicit number, exactly like the explicit case above.
    CHECK(resolve_catchup_commit(8, false, true, false, false, false).batch == 8);
    // --verify-account-trie demotes the defaulted auto batch (and the auto
    // bound with it), never an explicit one.
    {
        const auto c = resolve_catchup_commit(1, false, false, false, false, true);
        CHECK(c.batch == 1);
        CHECK_FALSE(c.mem_auto);
        CHECK(c.demoted);
    }
    {
        const auto c = resolve_catchup_commit(8, false, true, false, false, true);
        CHECK(c.batch == 8);  // explicit: not demoted; the caller refuses it
        CHECK_FALSE(c.demoted);
    }
    // mem-auto alone with the cross-check: the promotion happens first, the
    // demote lands on the promoted batch.
    {
        const auto c = resolve_catchup_commit(1, false, false, true, true, true);
        CHECK(c.batch == 1);
        CHECK_FALSE(c.mem_auto);
        CHECK(c.demoted);
    }
    // The SHAPE each case gives Config::catchup_commit_batch_auto (z6m_node.cpp assigns
    // cc.batch_auto straight to it). The shape is the block-cap promise: only the auto shape waits
    // at a block start for a chunk to commit (CatchupBatch::Limits::auto_batch, and the [cap] case
    // pins what the flag does inside the batch); an explicit N keeps the flag's own shape, batches
    // of N with the flush overlapping. A demoted batch is per-block, where the shape is invisible
    // either way, so it keeps the caller's.
    CHECK(resolve_catchup_commit(1, false, false, false, false, false).batch_auto);   // bare line
    CHECK(resolve_catchup_commit(1, false, false, true, true, false).batch_auto);     // bound alone
    CHECK_FALSE(resolve_catchup_commit(8, false, true, false, false, false).batch_auto);  // explicit N
    CHECK_FALSE(resolve_catchup_commit(0, false, true, false, false, false).batch_auto);  // no-commit
    CHECK(resolve_catchup_commit(1, true, true, false, true, false).batch_auto);      // auto cap, fixed bound
    CHECK(resolve_catchup_commit(1, true, true, true, true, false).batch_auto);       // both auto
    CHECK(resolve_catchup_commit(1, false, false, false, false, true).batch_auto);    // demoted default
    CHECK_FALSE(resolve_catchup_commit(8, false, true, false, false, true).batch_auto);
    // And the wiring as a whole: main's old in-place expression, over every combination of the two
    // flags. This is what a dropped or flipped wiring line trips.
    for (unsigned i = 0; i < 16; ++i) {
        const bool batch_given = i & 1, batch_auto = i & 2, mem_given = i & 4, mem_auto = i & 8;
        const auto c = resolve_catchup_commit(7, batch_auto, batch_given, mem_auto, mem_given, false);
        INFO("batch_given=" << batch_given << " batch_auto=" << batch_auto << " mem_given=" << mem_given
                             << " mem_auto=" << mem_auto << " batch=" << c.batch);
        CHECK(c.batch_auto == (!batch_given || batch_auto));
    }
}

TEST_CASE("block plan: commit kind and late path per mode", "[node][catchup][nocommit][plan]") {
    using C = BlockPlan::Commit;
    struct Row {
        uint32_t batch;
        bool catchup, active, defer, rwo, emit;
        C commit;
        bool exp_defer, exp_rwo;
    };
    const Row rows[] = {
        // per-block: the late path follows the flags, catch-up or not, armed or not
        {1, false, false, true, true, true, C::per_block, true, true},
        {1, true, false, true, true, true, C::per_block, true, true},
        {1, true, false, true, false, true, C::per_block, true, false},
        {1, true, false, false, true, true, C::per_block, false, false},  // rwo needs the deferred witness
        {1, true, false, true, true, false, C::per_block, false, false},  // no witness to defer
        // N >= 2: only catch-up blocks batch, and the batch never takes the late path
        {64, true, true, true, true, true, C::batch, false, false},
        {2, true, true, true, false, true, C::batch, false, false},
        {64, false, true, true, true, true, C::per_block, true, true},  // a payload at the head
        {64, true, false, true, true, true, C::per_block, true, true},  // the flush failed: disarmed
        // no-commit: every block is overlay_only; defer and rwo follow the flags
        {0, false, true, true, true, true, C::overlay_only, true, true},
        {0, true, true, true, true, true, C::overlay_only, true, true},
        {0, true, true, true, false, true, C::overlay_only, true, false},
        {0, true, true, false, true, true, C::overlay_only, false, false},
        {0, true, true, true, true, false, C::overlay_only, false, false},
        {0, true, false, true, true, true, C::per_block, true, true},  // not armed
    };
    for (const auto& r : rows) {
        BlockPipeline::Config cfg;
        cfg.catchup_commit_batch = r.batch;
        cfg.witness_defer = r.defer;
        cfg.root_writes_only = r.rwo;
        cfg.emit_witness = r.emit;
        const auto p = BlockPipeline::plan_block(cfg, r.catchup, r.active);
        INFO("batch=" << r.batch << " catchup=" << r.catchup << " active=" << r.active << " defer=" << r.defer
                      << " rwo=" << r.rwo << " emit=" << r.emit);
        CHECK(p.commit == r.commit);
        CHECK(p.defer_witness == r.exp_defer);
        CHECK(p.root_writes_only == r.exp_rwo);
        CHECK(p.on_overlay() == (r.commit != C::per_block));
    }
}

TEST_CASE("cl-catchup-commit batch: the block-cap wait is the auto shape's -- an explicit N keeps executing",
          "[node][catchup][batch][cap]") {
    // over_block_cap is the block-start wait's gate (block_pipeline execute():
    // over_block_cap -> flush_to_cap, and only a chunk's COMMIT releases the wait). The AUTO shape holds the cap as a promise at every
    // block start: a crash replays at most the auto cap. An explicit --catchup-commit-batch N never made that promise: the engine never waits
    // at a block start, the flush lags execution freely and every chunk's transaction overlaps the blocks after it (a wait there would stall
    // every (N+1)th block start behind the previous chunk's commit). The pin, at the gate itself: with unlanded == max_blocks the explicit-N
    // gate is FALSE (the append trigger arms the flush; the byte bound holds the overlay), the auto gate is TRUE -- and the engine may append
    // past an explicit cap that nothing is landing from.
    // CatchupBatch is neither copyable nor movable: the batch is passed in.
    auto arm = [](CatchupBatch& b, uint32_t cap, bool auto_batch) {
        b.pause_flush_for_test(true);  // the flush never runs: nothing lands, no database behind the batch
        CatchupBatch::Limits lim{};
        lim.max_blocks = cap;
        lim.auto_batch = auto_batch;
        b.start(CatchupBatch::Deps{}, lim);  // no db, no witness store: the paused flush never touches either
    };
    auto append = [](CatchupBatch& b, uint64_t n) {
        BlockWriteSet ws{};
        ws.number = n;
        ws.header.number = n;
        b.append(std::move(ws), false);
    };
    {
        // An explicit N=8: the 8th block armed the append trigger (the flush
        // is held), and the cap is that trigger and nothing more.
        CatchupBatch b;
        arm(b, 8, false);
        for (uint64_t n = 2; n <= 9; ++n) append(b, n);
        REQUIRE(b.pending_blocks() == 8);
        CHECK_FALSE(b.over_block_cap());  // FAILS before the fix: the wait fired here
        CHECK(b.unlanded_blocks() == 8);
        for (uint64_t n = 10; n <= 13; ++n) append(b, n);  // the engine keeps executing; nothing waits
        CHECK(b.pending_blocks() == 12);
        CHECK_FALSE(b.over_block_cap());
    }
    {
        // The auto shape, same state: the cap promise holds -- this is the
        // block start that must wait for the chunk's commit.
        CatchupBatch b;
        arm(b, 8, true);
        for (uint64_t n = 2; n <= 9; ++n) append(b, n);
        REQUIRE(b.pending_blocks() == 8);
        CHECK(b.over_block_cap());
    }
}

TEST_CASE("cl-catchup-commit batch auto: the bound is the machine's and follows it",
          "[node][catchup][batch][automem]") {
    // --catchup-commit-mem-gb auto: the pipeline re-derives the bound from the
    // machine's sample at each block start (the sample is pinned here), and
    // the catch-up on the auto path lands the same store the per-block path
    // does. The machine's numbers move: a sample change at block 3 is the
    // bound block 4 reads.
    const auto chain = withdrawal_chain(6, 13);
    Rig r{"automem", 512, false, 0, false, /*catchup_commit_batch=*/kAutoBatchBlocks, /*mem_bytes=*/0,
          /*mem_auto=*/true};
    MemSample s{};
    s.total = 40ull << 30;  // a cgroup'd container: total/4 - rss - reserve
    s.rss = 4ull << 30;
    s.psi_some10 = 0;
    r.pipe->batch_mem_sample_for_test(s);
    const auto o0 = r.engine->execute_locked(silkworm::Block{chain[0]}, true);
    INFO("auto " << chain[0].header.number << " -> " << static_cast<int>(o0.status));
    REQUIRE(o0.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(r.pipe->batch_mem_bound() == (40ull << 30) / 4 - (4ull << 30) - kAutoMemReserve);
    // Tighter: below the floor, the bound is the floor.
    s.total = 16ull << 30;
    s.rss = 14ull << 30;
    r.pipe->batch_mem_sample_for_test(s);
    const auto o1 = r.engine->execute_locked(silkworm::Block{chain[1]}, true);
    REQUIRE(o1.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(r.pipe->batch_mem_bound() == kAutoMemMin);
    // The kernel reports stalls: the floor even on a fat machine.
    s.total = 188ull << 30;
    s.rss = 30ull << 30;
    s.psi_some10 = kAutoMemPressure;
    r.pipe->batch_mem_sample_for_test(s);
    const auto o2 = r.engine->execute_locked(silkworm::Block{chain[2]}, true);
    REQUIRE(o2.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(r.pipe->batch_mem_bound() == kAutoMemMin);
    for (size_t i = 3; i < chain.size(); ++i) {
        const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("auto " << chain[i].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);
    Rig ref{"automem-ref", 512};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
}


TEST_CASE("cl-catchup-commit batch: a flush that fails drops the batch and the catch-up re-executes it",
          "[node][catchup][batch][flushfail]") {
    // The injected failure takes the real path: the flush sets err_ and goes
    // to sleep, flush_batch() reports the error and abandons (nothing landed,
    // the head back to the database's, the staged witnesses erased), and the
    // catch-up re-executes the range and lands it whole.
    const auto chain = withdrawal_chain(10, 11);

    Rig r{"flushfail", 512, false, 0, false, /*catchup_commit_batch=*/4};
    r.pipe->batch_fail_flush_for_test(Error::kDbIo);
    // Four blocks join the batch; the fourth triggers the flush, which fails.
    for (size_t i = 0; i < 4; ++i) {
        const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("batched " << chain[i].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    // The error surfaces to whoever asks for the database at its head.
    REQUIRE(!r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == 1);            // nothing landed
    REQUIRE(r.head().number == 1);        // the head is the database's again
    REQUIRE(r.pipe->batch_pending_blocks() == 0);  // the batch is gone
    // And the catch-up re-executes it, landing whole once the injection is
    // disarmed.
    r.pipe->batch_disarm_fail_for_test();
    for (const auto& b : chain) {
        const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
        INFO("recovered " << b.header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);

    Rig ref{"flushfail-ref", 512};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
}

TEST_CASE("cl-catchup-commit batch: the clean-stop drain gives up at its deadline and abandons the rest",
          "[node][catchup][batch][stopdrain]") {
    // The slow landing: the flush is held, so the drain cannot finish. The
    // stop path returns at the deadline with the dropped count and the store
    // untouched -- what the next start replays from the database head.
    const auto chain = withdrawal_chain(9, 13);
    Rig r{"stopdrain", 512, false, 0, false, /*catchup_commit_batch=*/4};
    r.pipe->pause_batch_flush_for_test(true);
    for (const auto& b : chain) {
        const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
        INFO("batched " << b.header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->batch_unlanded_blocks() == chain.size());
    const auto t0 = std::chrono::steady_clock::now();
    const auto d = r.pipe->flush_batch_until(t0 + std::chrono::milliseconds{100});
    const auto ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(ms < 5000);  // the deadline, not the drain
    CHECK_FALSE(d.err.has_value());
    CHECK(d.dropped == chain.size());
    CHECK(d.landed == 0);
    REQUIRE(r.db_head() == 1);  // nothing landed
    r.pipe->pause_batch_flush_for_test(false);
}

TEST_CASE("cl-catchup-commit batch: the clean-stop drain lands a full backlog, the reopened store has the head",
          "[node][catchup][batch][stopdrain]") {
    // The fast landing: the whole chain staged unlanded (a stop with a deep
    // batch finds it), the drain lands all of it, and a restart opens the
    // store at the last appended block.
    const auto chain = withdrawal_chain(9, 13);
    Rig r{"stopdrain-full", 512, false, 0, false, /*catchup_commit_batch=*/4};
    r.pipe->pause_batch_flush_for_test(true);
    for (const auto& b : chain) {
        const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
        INFO("batched " << b.header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->batch_unlanded_blocks() == chain.size());
    REQUIRE(r.db_head() == 1);
    r.pipe->pause_batch_flush_for_test(false);
    const auto d = r.pipe->flush_batch_until(std::chrono::steady_clock::now() + std::chrono::seconds{30});
    CHECK_FALSE(d.err.has_value());
    CHECK(d.dropped == 0);
    CHECK(d.landed == chain.size());
    CHECK(d.chunk_ms == 0);  // a clean drain: nothing was in flight past the flush
    REQUIRE(r.db_head() == chain.back().header.number);
    // What a restart opens: the head is the last appended block.
    r.engine.reset();
    r.pipe.reset();
    r.db.reset();
    Reopened again{r.tmp.path, 512, 4};
    REQUIRE(again.db_head() == chain.back().header.number);
}

TEST_CASE("cl-catchup-commit batch: a refused flush on the stop drain lands nothing and reports it",
          "[node][catchup][batch][stopdrain]") {
    // The failure branch (what a store refusal rides: the sync-fail refusal
    // makes every write commit fail): the stop drain reports the error, lands
    // nothing, drops everything, and the head stays the database's.
    const auto chain = withdrawal_chain(6, 21);
    Rig r{"stopdrain-refuse", 512, false, 0, false, /*catchup_commit_batch=*/4};
    r.pipe->batch_fail_flush_for_test(Error::kDbIo);
    for (size_t i = 0; i < 4; ++i) {  // the 4th arms the flush, which fails
        const auto o = r.engine->execute_locked(silkworm::Block{chain[i]}, true);
        INFO("batched " << chain[i].header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    const auto d = r.pipe->flush_batch_until(std::chrono::steady_clock::now() + std::chrono::seconds{10});
    REQUIRE(d.err.has_value());
    CHECK(d.landed == 0);
    CHECK(d.dropped == 4);
    REQUIRE(r.db_head() == 1);  // nothing landed
    r.pipe->batch_disarm_fail_for_test();
}

TEST_CASE("cl-catchup-commit batch: the stop drain's deadline stops the flush after the in-flight chunk",
          "[node][catchup][batch][stopdrain]") {
    // The deadline expires beside a chunk in flight: the drain must honor the
    // halt -- that chunk commits, the rest drops, and the reopened store's
    // head is the in-flight chunk's last block. Fails on a drain that keeps
    // popping past the deadline (it lands the budget's remaining chunks).
    const auto chain = withdrawal_chain(11, 31);  // 12 blocks: 3 chunks of 4
    std::shared_ptr<HostDb> db_sp;     // declared before r: a detached drain outlives the rig with both alive
    std::shared_ptr<BlockPipeline> pipe_sp;  // destroyed before db_sp: the pipeline's teardown order
    Rig r{"stopdrain-inflight", 512, false, 0, false, /*catchup_commit_batch=*/4};
    db_sp.reset(r.db.release());
    pipe_sp.reset(r.pipe.release());
    const auto db_head = [&] {
        auto rt = db_sp->begin_read();
        REQUIRE(rt.has_value());
        return db_sp->get_meta(*rt).head;
    };
    pipe_sp->batch_chunk_blocks_for_test(4);
    pipe_sp->pause_batch_flush_for_test(true);
    for (const auto& b : chain) {
        const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
        INFO("batched " << b.header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(pipe_sp->batch_unlanded_blocks() == chain.size());
    pipe_sp->batch_step_flush_for_test(3);        // the budget would land the chunks AFTER the in-flight one
    pipe_sp->batch_hold_inflight_for_test(true);  // before the unpause: chunk 1 freezes in flight
    pipe_sp->pause_batch_flush_for_test(false);
    for (int i = 0; i < 5000 && pipe_sp->batch_pending_blocks() != 8; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{2});  // chunk 1 popped, frozen before its commit
    }
    REQUIRE(pipe_sp->batch_pending_blocks() == 8);
    REQUIRE(pipe_sp->batch_unlanded_blocks() == chain.size());  // the 4 in flight + the 8 pending
    // The drain runs on its own thread; the release (300 ms in, past the 100 ms
    // deadline taken HERE, before the spawn) reaches the abandon while it waits
    // out the in-flight chunk. The 30 s timeout makes a hang fail, not stall.
    const auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds{100};
    auto prom = std::make_shared<std::promise<BlockPipeline::StopDrain>>();
    auto fut = prom->get_future();
    std::thread drain{[pipe_sp, db_sp, prom, dl] { prom->set_value(pipe_sp->flush_batch_until(dl)); }};
    std::this_thread::sleep_for(std::chrono::milliseconds{300});
    pipe_sp->batch_hold_inflight_for_test(false);
    if (fut.wait_for(std::chrono::seconds{30}) != std::future_status::ready) {
        drain.detach();  // the never-expected hang: the detached drain ends when the in-flight chunk lands; report, do not stall
        FAIL("the stop drain did not return within 30 s");
    }
    drain.join();
    const auto d = fut.get();
    CHECK_FALSE(d.err.has_value());
    CHECK(d.landed == 4);   // the in-flight chunk committed
    CHECK(d.dropped == 8);  // the rest is dropped, not it
    REQUIRE(db_head() == chain[3].header.number);  // the in-flight chunk's last block
    r.engine.reset();
    pipe_sp.reset();  // the batch's threads stop, then the store closes: the reopen needs the env gone
    db_sp.reset();
    Reopened again{r.tmp.path, 512, 4};
    REQUIRE(again.db_head() == chain[3].header.number);
}

TEST_CASE("a failed commit or append puts the head back on the database's", "[node][catchup][nocommit][failblock]") {
    const auto chain = withdrawal_chain(5, 7);
    const uint64_t first = chain.front().header.number;
    for (const uint32_t batch : {1u, 0u}) {  // per-block, no-commit
        for (const bool async : {false, true}) {
            INFO("batch=" << batch << " async=" << async);
            const std::string tag = "failblock-" + std::to_string(batch) + (async ? "a" : "s");
            Rig r{tag.c_str(), 512, async, /*keep_witness=*/16, false, batch, 0, false, false, false, /*witness_defer=*/true};
            const auto run = [&](size_t i) { return r.engine->execute_locked(silkworm::Block{chain[i]}, true); };
            REQUIRE(run(0).status == BlockPipeline::Outcome::Status::kValid);
            REQUIRE(run(1).status == BlockPipeline::Outcome::Status::kValid);
            r.settle();  // block 1's commit has landed: the fault hits block 2's
            r.pipe->commit_fault_for_test.store(true);
            if (async) {  // the commit thread fails after VALID; the next block surfaces it
                REQUIRE(run(2).status == BlockPipeline::Outcome::Status::kValid);
                REQUIRE(run(3).status == BlockPipeline::Outcome::Status::kInternalError);
            } else {
                REQUIRE(run(2).status == BlockPipeline::Outcome::Status::kInternalError);
            }
            // The next block answers on the database's head: per-block keeps the landed blocks, no-commit has none.
            const uint64_t db_head = r.db_head();
            REQUIRE(db_head == (batch == 0 ? 1 : chain[1].header.number));
            REQUIRE(r.head().number == db_head);
            for (size_t i = db_head + 1 - first; i < chain.size(); ++i) {
                INFO("block " << chain[i].header.number);
                REQUIRE(run(i).status == BlockPipeline::Outcome::Status::kValid);
            }
            REQUIRE(r.head().number == chain.back().header.number);
        }
    }
}

TEST_CASE("cl-catchup-commit batch 64 with the late-path flags on lands the same store as per-block commits",
          "[node][catchup][batch][plan][batchlate]") {
    // A batch block on the late path (deferred witness, root-writes-only) would append without queueing: the blocks never land.
    const auto chain = withdrawal_chain(70, 3);
    Rig ref{"batchlate-ref", 512, false, /*keep_witness=*/16};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
    }
    for (const bool async : {false, true}) {
        INFO("async=" << async);
        const std::string tag = async ? "batchlate-a" : "batchlate-s";
        Rig r{tag.c_str(), 512, async, /*keep_witness=*/16, false, /*catchup_commit_batch=*/64, 0, false, false, false,
              /*witness_defer=*/true, /*root_writes_only=*/true};
        REQUIRE(r.pipe->batch_active());
        for (const auto& b : chain) {
            const auto o = r.engine->execute_locked(silkworm::Block{b}, /*catchup=*/true);
            INFO("block " << b.header.number << " -> " << static_cast<int>(o.status));
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
            REQUIRE(o.us.wit_defer == 0);  // the batch never takes the late path
            REQUIRE(o.us.rwo == 0);
        }
        REQUIRE(r.pipe->flush_batch().has_value());
        REQUIRE(r.db_head() == chain.back().header.number);
        REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
        REQUIRE(r.witness(chain.back().header.number) == ref.witness(chain.back().header.number));
    }
}

TEST_CASE("cl-catchup-commit batch: a failed append mid-batch drops the batch and the catch-up re-executes it",
          "[node][catchup][batch][failblock]") {
    const auto chain = withdrawal_chain(70, 6);
    Rig ref{"appendfail-ref", 512, false, /*keep_witness=*/16};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
    }
    Rig r{"appendfail", 512, false, /*keep_witness=*/16, false, /*catchup_commit_batch=*/64};
    const auto run = [&](size_t i) { return r.engine->execute_locked(silkworm::Block{chain[i]}, /*catchup=*/true); };
    for (size_t i = 0; i < 32; ++i) REQUIRE(run(i).status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(r.pipe->batch_pending_blocks() == 32);  // half a batch, nothing landed
    r.pipe->commit_fault_for_test.store(true);
    REQUIRE(run(32).status == BlockPipeline::Outcome::Status::kInternalError);
    REQUIRE_FALSE(r.pipe->commit_fault_for_test.load());
    // The batch is gone and the head is the database's: the catch-up re-executes from there.
    REQUIRE(r.pipe->batch_pending_blocks() == 0);
    REQUIRE(r.db_head() == 1);
    REQUIRE(r.head().number == 1);
    for (size_t i = 0; i < chain.size(); ++i) {
        INFO("re-executed " << chain[i].header.number);
        REQUIRE(run(i).status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);
    REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
    REQUIRE(r.witness(chain.back().header.number) == ref.witness(chain.back().header.number));
}

//! A chain that exercises every table a batch's flush writes: a contract
//! creation whose init code returns runtime (the code table, the account row,
//! the trie), a call that writes a storage slot (storage rows), then a plain
//! transfer (flat rows and undo journals move). The blocks are built with
//! per-transaction gas, as warm_queue_test builds its contract blocks -- a
//! block whose fake receipts would not survive the gas check.
//!
//! A contract that reads the storage slot named by the first word of its call
//! data and sets it to 1 (warm_queue_test's):
//!   PUSH0 CALLDATALOAD DUP1 SLOAD POP PUSH1 1 SWAP1 SSTORE STOP
const Bytes kContractRuntime{0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
//! Its creation code: copies the runtime (the last ten bytes) to memory and returns it.
Bytes contract_init_code() {
    Bytes c{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    c += kContractRuntime;
    return c;
}
//! What they cost, Cancun rules (the same numbers warm_queue_test uses on
//! Shanghai; nothing here changed price): creation 53,000 + 308 for the 20
//! bytes of data + 2 for the init-code word + 22 for the constructor + 2,000
//! for the code deposit; a call 21,000 + 140 for the data + the code (cold
//! SLOAD, then the store).
constexpr uint64_t kCreateGas = 55'332;
constexpr uint64_t kCallGas = 43'256;

silkworm::Transaction create_contract(const Signer& from, uint64_t nonce) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 100'000;
    tx.set_data(contract_init_code());  // zilkworm #178: `data` is a view (Transaction::set_data)
    from.sign(tx);
    return tx;
}

silkworm::Transaction call_contract(const Signer& from, uint64_t nonce, const evmc::address& contract, uint8_t slot) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 60'000;
    tx.to = contract;
    Bytes d(32, 0);
    d[31] = slot;
    tx.set_data(std::move(d));
    from.sign(tx);
    return tx;
}

//! fork_test_util's make_block, with a gas figure per transaction: the fake
//! receipts must match what execution spends, or the header check fails
//! (kWrongBlockGas) before the root check build_branch's probe waits for.
silkworm::Block make_gas_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                               std::vector<silkworm::Transaction> txs, const evmc::bytes32& state_root,
                               const std::vector<uint64_t>& gas) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    b.transactions = std::move(txs);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = addr(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        cumulative += gas.empty() ? 21000 : gas[i];
        silkworm::Receipt r;
        r.type = b.transactions[i].type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    h.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    h.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    h.number = parent.number + 1;
    h.gas_limit = parent.gas_limit;
    h.timestamp = parent.timestamp + 12;
    h.prev_randao = word(h.number);
    h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
    h.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    h.blob_gas_used = 0;
    h.excess_blob_gas = 0;
    h.parent_beacon_block_root = beacon_root(parent);
    return b;
}

std::vector<Block> contract_chain(uint64_t seed) {
    Signer s{seed};
    const auto funded = build_branch({}, {BlockSpec{{{0, 1000, s.address, 1'000'000'000'000}}, {}}});
    // The rest, on an oracle rig of its own: probe with a zero root, rebuild
    // with the computed one -- with the gas the transactions actually spend.
    Rig oracle{"contract-oracle", 512};
    REQUIRE(oracle.pipe->execute(silkworm::Block{funded.back()}).status ==
            BlockPipeline::Outcome::Status::kValid);
    silkworm::BlockHeader parent = funded.back().header;
    const evmc::address contract = silkworm::create_address(s.address, 0);
    std::vector<Block> out{funded.begin(), funded.end()};
    struct Step {
        std::vector<silkworm::Withdrawal> ws;
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> gas;
    };
    const std::vector<Step> steps{
        {{{1, 1001, addr(51), 2'000'000'000}}, {create_contract(s, 0)}, {kCreateGas}},
        {{{2, 1002, addr(52), 3'000'000'000}}, {call_contract(s, 1, contract, 7)}, {kCallGas}},
        {{{3, 1003, addr(53), 4'000'000'000}}, {transfer(s, 2, addr(92), 6'000)}, {}},
    };
    for (const auto& st : steps) {
        const auto probe = oracle.pipe->execute(make_gas_block(parent, st.ws, st.txs, evmc::bytes32{}, st.gas));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        auto b = make_gas_block(parent, st.ws, st.txs, probe.state_root, st.gas);
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        out.push_back(b);
        parent = b.header;
    }
    return out;
}

TEST_CASE("cl-catchup-commit batch: a split store (extent region) lands the same rows as per-block commits",
          "[node][catchup][batch][extent]") {
    // The region holds the trie rows at depth >= k, outside mdbx: the digest
    // does not see it (node_cursor walks nodes_p), so the check reads the
    // region's own rows -- every account leaf is at keccak(addr), 40 nibbles
    // deep, and both stores must answer identically through the read path.
    const auto chain = contract_chain(12);
    TempDir extent_a, extent_b;

    // Per-block, on a split store.
    std::vector<evmc::bytes32> leaf_hashes;
    uint64_t reference = 0;
    {
        TempDb tmp{"ext-ref"};
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 512;
        o.extent_dir = extent_a.path;
        o.extent_k = 2;  // most leaves in the region, not in nodes_p
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        HostDb& db = **d;
        {
            BlockWriteSet ws{};
            ws.number = 1;
            ws.header = base_header();
            ws.block_hash = ws.header.hash();
            ws.state_root = ws.header.state_root;
            auto w = db.begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db.commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }
        silkworm::ChainConfig chain_cfg = test_chain();
        {
            // The pipeline lives in its own scope: it is DESTROYED before the
            // digest below walks the store. The dtor joins the flush, witness,
            // pool and commit threads and unhooks the overlay, so the digest
            // reads a store nothing can write to any more -- no scheduling can
            // slip a write in behind its snapshot (a load-sensitive digest
            // flake was reported on this comparison; with the pipeline gone it
            // cannot be timing any more).
            BlockPipeline::Config pc{};
            pc.chain = &chain_cfg;
            pc.network = "Mainnet";
            pc.emit_witness = true;
            pc.prefetch_threads = 4;
            pc.prewarm_threads = 2;
            BlockPipeline pipe{db, pc};
            pipe.refresh_head();
            EngineApi engine{pipe, db, chain_cfg};
            engine.set_log_interval(std::chrono::milliseconds{0});
            for (const auto& b : chain) {
                REQUIRE(engine.execute_locked(silkworm::Block{b}).status ==
                        BlockPipeline::Outcome::Status::kValid);
            }
            REQUIRE(pipe.sync().has_value());
        }
        {
            // One transaction per thread (host_db.hpp): the snapshot is closed
            // before the digest opens its own.
            auto rt = db.begin_read();
            REQUIRE(rt.has_value());
            db.for_each_account(*rt, [&](const evmc::address& a, const AccountRow&) {
                leaf_hashes.push_back(std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{a.bytes, 20})));
                return true;
            });
            rt->abort();
        }
        REQUIRE_FALSE(leaf_hashes.empty());
        // The reference side's own trie walks: every account proves itself
        // through the read path the node runs (which crosses the region).
        {
            auto rt = db.begin_read();
            REQUIRE(rt.has_value());
            const Meta m = db.get_meta(*rt);
            for (const auto& ph : leaf_hashes) {
                const auto r = lookup_trie(db, *rt, evmc::bytes32{}, m.state_root, ph);
                REQUIRE(r.status == TrieLookup::Status::kFound);
            }
            rt->abort();
            REQUIRE(db.extent_region()->stats().records > 0);
        }
        reference = store_digest(db, /*with_stats=*/false);
    }

    // Batched, on a split store of its own: same rows, same region answers.
    {
        TempDb tmp{"ext-batch"};
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 512;
        o.extent_dir = extent_b.path;
        o.extent_k = 2;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        HostDb& db = **d;
        {
            BlockWriteSet ws{};
            ws.number = 1;
            ws.header = base_header();
            ws.block_hash = ws.header.hash();
            ws.state_root = ws.header.state_root;
            auto w = db.begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db.commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }
        silkworm::ChainConfig chain_cfg = test_chain();
        {
            // Same barrier as the reference leg: the pipeline (its flush and
            // witness threads included) is destroyed before anything below
            // reads the store.
            BlockPipeline::Config pc{};
            pc.chain = &chain_cfg;
            pc.network = "Mainnet";
            pc.emit_witness = true;
            pc.prefetch_threads = 4;
            pc.prewarm_threads = 2;
            pc.catchup_commit_batch = 3;
            BlockPipeline pipe{db, pc};
            pipe.refresh_head();
            EngineApi engine{pipe, db, chain_cfg};
            engine.set_log_interval(std::chrono::milliseconds{0});
            for (const auto& b : chain) {
                const auto out = engine.execute_locked(silkworm::Block{b}, true);
                INFO("extent batched " << b.header.number << " -> " << static_cast<int>(out.status));
                REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
            }
            REQUIRE(pipe.flush_batch().has_value());
        }
        // Rows only, no page counts: the region's batches and mdbx's chunk
        // boundaries allocate differently from the per-block commits'.
        REQUIRE(store_digest(db, /*with_stats=*/false) == reference);
        // The region actually took rows: the trie's positions at depth >= k
        // live there, outside mdbx.
        REQUIRE(db.extent_region() != nullptr);
        REQUIRE(db.extent_region()->stats().records > 0);
        {
            auto rt = db.begin_read();
            REQUIRE(rt.has_value());
            // Every account proves itself through the read path the node runs
            // -- the descent that crosses into the region for the positions
            // the batch's flush put there.
            const Meta m = db.get_meta(*rt);
            for (const auto& ph : leaf_hashes) {
                const auto r = lookup_trie(db, *rt, evmc::bytes32{}, m.state_root, ph);
                if (r.status != TrieLookup::Status::kFound) {
                    std::fprintf(stderr, "EXTLOOKUP status=%d depth=%u\n", static_cast<int>(r.status),
                                 static_cast<unsigned>(r.row_depth));
                }
                REQUIRE(r.status == TrieLookup::Status::kFound);
            }
            rt->abort();
        }
    }
}

TEST_CASE("cl-catchup-commit batch: storage and contracts in batched blocks land whole",
          "[node][catchup][batch][contracts]") {
    const auto chain = contract_chain(13);

    Rig r{"contract-batch", 512, false, 0, false, /*catchup_commit_batch=*/3};
    for (const auto& b : chain) {
        const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
        INFO("batched " << b.header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->flush_batch().has_value());
    {
        Rig ref{"contract-ref", 512};
        for (const auto& b : chain) {
            REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status ==
                    BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(store_digest(*r.db) == store_digest(*ref.db));
    }
}

namespace {

//! Executes `chain` on `r` with the flush held a step behind: one chunk of `chunk` blocks lands whenever `window` blocks are
//! unlanded, so the database always trails the catch-up. Returns the most blocks the overlay's maps held rows for, after any block.
struct LagStats {
    size_t peak_unlanded{0};
    size_t peak_overlay{0};
    size_t end_overlay{0};
};
LagStats run_lagging(Rig& r, const std::vector<Block>& chain, uint32_t chunk, size_t window,
                     const evmc::address* reader_of = nullptr) {
    r.pipe->batch_chunk_blocks_for_test(chunk);
    r.pipe->batch_step_flush_for_test(0);  // held: nothing lands until a step
    LagStats st;
    // A reader beside the engine (the pool's shape): fresh overlay snapshots all along, so the rotations and drops run under reads.
    std::atomic<bool> stop{false};
    std::thread reader;
    if (reader_of != nullptr) {
        reader = std::thread{[&, a = *reader_of] {
            while (!stop.load(std::memory_order_relaxed)) {
                auto rt = r.db->begin_read_overlay();
                if (rt) (void)r.db->get_account(*rt, a);
            }
        }};
    }
    struct Join {
        std::atomic<bool>& stop;
        std::thread& t;
        ~Join() {
            stop.store(true);
            if (t.joinable()) t.join();
        }
    } join{stop, reader};
    for (const auto& b : chain) {
        const auto o = r.engine->execute_locked(silkworm::Block{b}, true);
        INFO("lagging " << b.header.number << " -> " << static_cast<int>(o.status));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        st.peak_unlanded = std::max(st.peak_unlanded, r.pipe->batch_unlanded_blocks());
        st.peak_overlay = std::max(st.peak_overlay, r.pipe->batch_overlay_blocks_for_test());
        if (r.pipe->batch_unlanded_blocks() >= window) {
            r.pipe->batch_step_flush_for_test(1);
            for (int i = 0; i < 5000 && r.pipe->batch_unlanded_blocks() >= window; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            REQUIRE(r.pipe->batch_unlanded_blocks() < window);
        }
    }
    st.end_overlay = r.pipe->batch_overlay_blocks_for_test();
    return st;
}

}  // namespace

TEST_CASE("cl-catchup-commit batch: the overlay's maps follow the unlanded blocks while the flush lags",
          "[node][catchup][batch][reclaim]") {
    // A catch-up whose flush never fully drains between blocks (pending is never empty at a block start) must not keep every
    // landed block's rows: the maps hold what the database does not yet, plus the rows of the last landed stretch.
    const auto chain = withdrawal_chain(100, 21);
    Rig r{"reclaim-lag", 512, false, 0, false, /*catchup_commit_batch=*/4};
    const Signer sender{21};
    const LagStats st = run_lagging(r, chain, /*chunk=*/4, /*window=*/12, &sender.address);
    INFO("blocks " << chain.size() << " peak unlanded " << st.peak_unlanded << " peak overlay " << st.peak_overlay
                   << " end overlay " << st.end_overlay);
    CHECK(st.peak_unlanded >= 12);
    CHECK(st.peak_overlay <= 2 * st.peak_unlanded + 4);  // cur + old, in blocks; 4 = the chunk
    CHECK(st.end_overlay <= 2 * st.peak_unlanded + 4);
    r.pipe->batch_step_flush_for_test(-1);
    REQUIRE(r.pipe->flush_batch().has_value());
    REQUIRE(r.db_head() == chain.back().header.number);
    Rig ref{"reclaim-lag-ref", 512};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(store_digest(*r.db, /*with_stats=*/false) == store_digest(*ref.db, /*with_stats=*/false));
}

TEST_CASE("cl-catchup-commit batch: storage and contracts read right while the flush lags and the maps are reclaimed",
          "[node][catchup][batch][reclaim][contracts]") {
    const auto chain = contract_chain(13);
    Rig r{"reclaim-contract", 512, false, 0, false, /*catchup_commit_batch=*/2};
    const LagStats st = run_lagging(r, chain, /*chunk=*/2, /*window=*/4);
    INFO("blocks " << chain.size() << " peak unlanded " << st.peak_unlanded << " peak overlay " << st.peak_overlay);
    CHECK(st.peak_overlay <= 2 * st.peak_unlanded + 2);  // cur + old, in blocks; 2 = the chunk
    r.pipe->batch_step_flush_for_test(-1);
    REQUIRE(r.pipe->flush_batch().has_value());
    Rig ref{"reclaim-contract-ref", 512};
    for (const auto& b : chain) {
        REQUIRE(ref.engine->execute_locked(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(store_digest(*r.db) == store_digest(*ref.db));
}

TEST_CASE("cl-catchup-commit batch: a read falls through the generations, and a delete's wipe reaches past them",
          "[node][catchup][batch][reclaim][layers]") {
    // The flush is held and there is no database: reclaim() with blocks pending only freezes the current generation as the old one.
    CatchupBatch b;
    b.pause_flush_for_test(true);
    CatchupBatch::Limits lim{};
    lim.max_blocks = 64;
    b.start(CatchupBatch::Deps{}, lim);
    const auto A = addr(1001), B = addr(1002);
    const auto s1 = word(1), s2 = word(2), s3 = word(3);
    auto row = [](uint64_t nonce) {
        AccountRow r{};
        r.nonce = nonce;
        return r;
    };
    auto block = [&](uint64_t n, auto&& fill) {
        BlockWriteSet ws{};
        ws.number = n;
        ws.header.number = n;
        ws.block_hash = word(100 + n);
        fill(ws);
        b.append(std::move(ws), false);
    };
    block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, row(1)});
        ws.accounts.push_back({B, row(1)});
        ws.storage.push_back({A, s1, word(5)});
        ws.storage.push_back({B, s2, word(6)});
    });
    CHECK_FALSE(b.reclaim());  // pending: nothing is dropped, the rows freeze as the old generation
    AccountRow out{};
    evmc::bytes32 v{};
    // The old generation answers what the current one does not cover.
    CHECK(b.account(A, out) == HostDb::Overlay::Hit::kPresent);
    CHECK(out.nonce == 1);
    CHECK(b.storage(A, s1, v) == HostDb::Overlay::Hit::kPresent);
    CHECK(v == word(5));
    // A slot-only entry in the current generation does not hide the old generation's row or slots.
    block(3, [&](BlockWriteSet& ws) { ws.storage.push_back({A, s3, word(7)}); });
    CHECK(b.account(A, out) == HostDb::Overlay::Hit::kPresent);
    CHECK(out.nonce == 1);
    CHECK(b.storage(A, s1, v) == HostDb::Overlay::Hit::kPresent);
    CHECK(v == word(5));
    CHECK(b.storage(A, s3, v) == HostDb::Overlay::Hit::kPresent);
    CHECK(v == word(7));
    // The current generation wins over the old one.
    block(4, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, row(2)});
        ws.storage.push_back({A, s1, evmc::bytes32{}});
    });
    CHECK(b.account(A, out) == HostDb::Overlay::Hit::kPresent);
    CHECK(out.nonce == 2);
    CHECK(b.storage(A, s1, v) == HostDb::Overlay::Hit::kAbsent);
    // A delete in the current generation hides the old generation's row and slots; a re-create keeps the wipe.
    block(5, [&](BlockWriteSet& ws) { ws.accounts.push_back({B, std::nullopt}); });
    CHECK(b.account(B, out) == HostDb::Overlay::Hit::kAbsent);
    CHECK(b.storage(B, s2, v) == HostDb::Overlay::Hit::kAbsent);
    block(6, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({B, row(9)});
        ws.storage.push_back({B, s3, word(8)});
    });
    CHECK(b.account(B, out) == HostDb::Overlay::Hit::kPresent);
    CHECK(out.nonce == 9);
    CHECK(b.storage(B, s3, v) == HostDb::Overlay::Hit::kPresent);
    CHECK(b.storage(B, s2, v) == HostDb::Overlay::Hit::kAbsent);  // the old slot the delete wiped
    CHECK(b.storage(B, s1, v) == HostDb::Overlay::Hit::kAbsent);
}

namespace {

//! A batch over a real database (block 1 committed), one block per chunk, the flush held until land(): the database trails by hand.
struct HandBatch {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    CatchupBatch b;
    explicit HandBatch(const char* tag) : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 512;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        BlockWriteSet ws{};
        ws.number = 1;
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        CatchupBatch::Deps deps{};
        deps.db = db.get();
        CatchupBatch::Limits lim{};
        lim.max_blocks = 64;
        b.start(std::move(deps), lim);
        b.set_chunk_blocks_for_test(1);
        b.step_flush_for_test(0);
        db->set_overlay(&b);
    }
    ~HandBatch() {
        db->set_overlay(nullptr);
        b.step_flush_for_test(-1);
        b.stop();
    }
    void block(uint64_t n, const std::function<void(BlockWriteSet&)>& fill) {
        BlockWriteSet ws{};
        ws.number = n;
        ws.header.number = n;
        ws.block_hash = word(100 + n);
        fill(ws);
        b.append(std::move(ws), false);
    }
    //! Lands chunks, one at a time, until at most `unlanded` blocks remain.
    void land(size_t unlanded) {
        while (b.unlanded_blocks() > unlanded) {
            const size_t before = b.unlanded_blocks();
            b.step_flush_for_test(1);
            for (int i = 0; i < 5000 && b.unlanded_blocks() >= before; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            REQUIRE(b.unlanded_blocks() < before);
        }
    }
    //! Lands everything and waits for the flush to go idle.
    void land_all() {
        b.step_flush_for_test(-1);
        REQUIRE(b.flush_pending().has_value());
        b.step_flush_for_test(0);
    }
};

AccountRow nonce_row(uint64_t nonce) {
    AccountRow r{};
    r.nonce = nonce;
    return r;
}

}  // namespace

TEST_CASE("cl-catchup-commit batch: reclaim moves the flat cache's epoch before any row leaves the maps",
          "[node][catchup][batch][reclaim][epoch]") {
    // A pool round that noted the epoch earlier and fills after a drop would cache a database row the drop made visible too early.
    const auto A = addr(1001);
    for (const bool lagging : {false, true}) {
        CAPTURE(lagging);
        HandBatch h{lagging ? "epoch-lag" : "epoch-clear"};
        FlatCache fc{1u << 20};
        fc.bind(1, evmc::bytes32{});
        h.block(2, [&](BlockWriteSet& ws) { ws.accounts.push_back({A, nonce_row(1)}); });
        h.block(3, [&](BlockWriteSet& ws) { ws.accounts.push_back({A, nonce_row(2)}); });
        if (lagging) {
            REQUIRE_FALSE(h.b.reclaim());  // nothing landed: the maps freeze as the old generation
            h.block(4, [&](BlockWriteSet& ws) { ws.accounts.push_back({A, nonce_row(3)}); });
            h.land(1);  // blocks 2 and 3 landed, block 4 pending: the old generation may go
        } else {
            h.land_all();
        }
        const size_t held = h.b.overlay_blocks_for_test();
        REQUIRE(held == (lagging ? 3u : 2u));
        const FlatCache::Reader stale = fc.reader();  // the pool's round: noted before the drop
        const uint64_t epoch_before = fc.epoch();
        size_t held_at_bump = 0;
        uint64_t epoch_at_bump = 0;
        const bool dropped = h.b.reclaim([&] {
            fc.bump_epoch();
            held_at_bump = h.b.overlay_blocks_for_test();
            epoch_at_bump = fc.epoch();
        });
        CHECK(dropped);
        CHECK(held_at_bump == held);  // the rows were still there when the epoch moved
        CHECK(epoch_at_bump != epoch_before);
        CHECK(h.b.overlay_blocks_for_test() == (lagging ? 1u : 0u));
        stale.fill_account(A, nonce_row(1));
        AccountRow out{};
        const FlatCache::Reader fresh = fc.reader();
        CHECK(fresh.account(A, out) == FlatCache::Hit::kMiss);  // the stale fill was refused
        fresh.fill_account(A, nonce_row(1));
        CHECK(fresh.account(A, out) == FlatCache::Hit::kPresent);
    }
}

TEST_CASE("cl-catchup-commit batch: a delete's wipe holds while the database trails and the generations turn",
          "[node][catchup][batch][reclaim][wipe]") {
    // The database holds A's slots s1, s2 (landed); a delete and a re-create of A sit in the maps, unlanded and across a rotation.
    // Reads through the overlay must never show a slot the delete cleared, whichever layer holds the delete.
    const auto A = addr(1001);
    const auto s1 = word(1), s2 = word(2), s3 = word(3);
    HandBatch h{"wipe-lag"};
    h.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, nonce_row(1)});
        ws.storage.push_back({A, s1, word(5)});
        ws.storage.push_back({A, s2, word(6)});
    });
    h.land_all();
    CHECK(h.b.reclaim());  // landed: the maps are empty, the database holds s1, s2
    const auto read = [&](const char* when, uint64_t nonce, bool has_s3) {
        INFO(when);
        auto rt = h.db->begin_read_overlay();
        REQUIRE(rt.has_value());
        const auto row = h.db->get_account(*rt, A);
        REQUIRE(row.has_value());
        CHECK(row->nonce == nonce);
        const auto v = [&](const evmc::bytes32& k) { return h.db->get_storage(*rt, A, k).value_or(evmc::bytes32{}); };
        CHECK(v(s1) == evmc::bytes32{});
        CHECK(v(s2) == evmc::bytes32{});
        CHECK(v(s3) == (has_s3 ? word(8) : evmc::bytes32{}));
    };
    h.block(3, [&](BlockWriteSet& ws) { ws.accounts.push_back({A, std::nullopt}); });
    REQUIRE_FALSE(h.b.reclaim());  // the delete freezes as the old generation
    h.block(4, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, nonce_row(9)});
        ws.storage.push_back({A, s3, word(8)});
    });
    read("delete in old, re-create in cur", 9, true);
    h.block(5, [&](BlockWriteSet& ws) { ws.accounts.push_back({A, nonce_row(10)}); });
    read("slot-only/row-only block over both", 10, true);
    h.land(2);  // the delete landed; 4 and 5 pending
    read("delete landed", 10, true);
    CHECK(h.b.reclaim());  // old (blocks 2..3) is landed and goes
    read("old retired", 10, true);
    h.land_all();
    CHECK(h.b.reclaim());
    read("all landed", 10, true);
}

// ---- --parallel-folds under a batched catch-up --------------------------------------

namespace {

//! The node's --parallel-folds for the length of a test (flat_cache_test.cpp's FoldThreads).
struct FoldSetting {
    explicit FoldSetting(unsigned n) : old{parallel_folds_setting().exchange(n)} {}
    ~FoldSetting() { parallel_folds_setting().store(old); }
    FoldSetting(const FoldSetting&) = delete;
    FoldSetting& operator=(const FoldSetting&) = delete;
    unsigned old;
};

//! A rig built by hand (Rig's two warmers hard-coded): the pipeline with the
//! speculative pass and the trie-path prefetch both off, --parallel-folds on.
//! With no warmer the per-block node cache is empty, so every node read the
//! fold makes reaches the reader's own transaction -- the workers' read mdbx,
//! the engine's reads the block's overlay (plan.on_overlay() snapshot). That is the
//! shape --parallel-folds 8 hits on a node configured without its warmers; the
//! default rig warms every position the fold reads into the cache, which is
//! why the workers' stale transaction never shows on warmed runs.
struct FoldsRig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> engine;

    explicit FoldsRig(const char* tag, uint32_t catchup_commit_batch) : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 512;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        {
            BlockWriteSet ws{};
            ws.number = 1;
            ws.header = base_header();
            ws.block_hash = ws.header.hash();
            ws.state_root = ws.header.state_root;
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = true;
        pc.prefetch_threads = 1;  // 0 or 1 = off: no trie-path prefetch (block_pipeline.cpp)
        pc.prewarm_threads = 1;   // and no speculative pass (spec_possible asks > 1)
        pc.parallel_account_fold = true;
        // The per-block leg's store is compared to the batched one's only
        // after every row of both is in: async_commit's commit thread would
        // leave the last block's commit in flight past execute_locked (the
        // digest then walks a store still without it -- what Rig's
        // async_commit=false default is for, and why the batched leg needs
        // nothing: flush_batch() waits for the flush).
        pc.async_commit = false;
        pc.catchup_commit_batch = catchup_commit_batch;
        pc.catchup_commit_mem_bytes = 0;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        engine = std::make_unique<EngineApi>(*pipe, *db, chain);
        engine->set_log_interval(std::chrono::milliseconds{0});
    }
    BlockPipeline::HeadInfo head() const { return pipe->head(); }
    uint64_t db_head() const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return db->get_meta(*rt).head;
    }
};

//! Two storage-writing contracts and blocks of 64 calls to each: a block's
//! folds have two tasks of 64+ slot updates each, past the split's minimums
//! (kParallelFoldMinUpdates 128, tasks >= 2). Slots are named by the last
//! calldata byte, so the three call blocks write disjoint ranges 0..63,
//! 64..127, 128..191 -- each block's trie nodes are its own, and the block
//! after an unlanded one folds a trie the database does not hold yet.
//!
//! The gas is measured, not assumed: every transaction is run through the
//! same ExecutionProcessor the block's execution runs, over the state the
//! block would execute on (the oracle's landed head), and the block is built
//! with what it spent. 96 withdrawals per call block credit 96 recurring
//! addresses, which is what turns the account trie's fold past its minimum
//! too; their indices run on from the blocks before them.
std::vector<Block> two_contract_chain(uint64_t seed, const char* oracle_tag) {
    Signer s{seed};
    const auto funded = build_branch({}, {BlockSpec{{{0, 1000, s.address, 1'000'000'000'000}}, {}}});
    Rig oracle{oracle_tag, 512};
    REQUIRE(oracle.pipe->execute(silkworm::Block{funded.back()}).status ==
            BlockPipeline::Outcome::Status::kValid);
    silkworm::BlockHeader parent = funded.back().header;
    const evmc::address contract_a = silkworm::create_address(s.address, 0);
    const evmc::address contract_b = silkworm::create_address(s.address, 1);
    std::vector<Block> out{funded.begin(), funded.end()};
    uint64_t nonce = 0, windex = 1;
    auto measure = [&](std::vector<silkworm::Transaction>& txs) {
        auto rt = oracle.db->begin_read();
        REQUIRE(rt.has_value());
        std::vector<uint8_t> blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(st.sanitize());
        DbHostBackend be{*oracle.db, *rt};
        WitnessRecorder rec;
        st.attach_host(be, rec);
        silkworm::Block mb;
        auto& h = mb.header;
        h.parent_hash = parent.hash();
        h.number = parent.number + 1;
        h.gas_limit = parent.gas_limit;
        h.timestamp = parent.timestamp + 12;
        h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
        h.prev_randao = word(h.number);
        h.beneficiary = addr(7);
        h.parent_beacon_block_root = beacon_root(parent);
        mb.withdrawals = std::vector<silkworm::Withdrawal>{};
        mb.transactions = txs;
        auto rs = silkworm::protocol::rule_set_factory(oracle.chain);
        REQUIRE(rs != nullptr);
        // zilkworm #179: execution reads each transaction's non-zero calldata byte count, which
        // pre_validate_transaction sets; this runs them without it (unset, every byte costs 4 gas).
        for (const auto& t : mb.transactions) t.set_data_non_zero_bytes(::zilkworm::count_nonzero_bytes(t.data));
        silkworm::ExecutionProcessor proc{mb, *rs, st, oracle.chain};
        std::vector<uint64_t> gas;
        uint64_t prev = 0;
        for (const auto& tx : mb.transactions) {
            silkworm::Receipt r;
            proc.execute_transaction(tx, r);
            gas.push_back(r.cumulative_gas_used - prev);
            prev = r.cumulative_gas_used;
        }
        rt->abort();
        return gas;
    };
    auto push = [&](std::vector<silkworm::Withdrawal> ws, std::vector<silkworm::Transaction> txs) {
        // The gas the transactions really spend (the receipts and the header's
        // gas_used must both be the execution's), then the block: probe with a
        // zero root (the first failure must be the state root), rebuild with
        // the root execution computed, and land it on the oracle.
        const auto gas = measure(txs);
        const auto probe = oracle.pipe->execute(make_gas_block(parent, ws, txs, evmc::bytes32{}, gas));
        INFO("probe " << parent.number + 1 << ": " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        auto b = make_gas_block(parent, std::move(ws), std::move(txs), probe.state_root, std::move(gas));
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status ==
                BlockPipeline::Outcome::Status::kValid);
        out.push_back(std::move(b));
        parent = out.back().header;
    };
    // 96 recurring recipients a call block credits: the account trie's fold
    // sees 96+ account updates, past its own minimum.
    auto withdrawals = [&](uint64_t base_amount) {
        std::vector<silkworm::Withdrawal> ws;
        ws.reserve(96);
        for (unsigned i = 0; i < 96; ++i) {
            ws.push_back(silkworm::Withdrawal{windex++, 2000 + windex, addr(1000 + i),
                                              static_cast<uint64_t>(base_amount) + i});
        }
        return ws;
    };
    // The two contracts, one block each.
    push(withdrawals(1'000'000'000), {create_contract(s, nonce++)});
    push(withdrawals(2'000'000'000), {create_contract(s, nonce++)});
    // Three blocks of 128 calls each: 64 to A, 64 to B, disjoint slot bytes.
    for (uint64_t base = 0; base <= 128; base += 64) {
        std::vector<silkworm::Transaction> txs;
        txs.reserve(128);
        for (unsigned i = 0; i < 64; ++i) txs.push_back(call_contract(s, nonce++, contract_a, static_cast<uint8_t>(base + i)));
        for (unsigned i = 0; i < 64; ++i) txs.push_back(call_contract(s, nonce++, contract_b, static_cast<uint8_t>(base + i)));
        push(withdrawals(3'000'000'000 + base), std::move(txs));
    }
    return out;
}

}  // namespace

TEST_CASE("cl-catchup-commit batch: a block's parallel folds read the same state as its snapshot",
          "[node][catchup][batch][folds]") {
    // A batched block's fold workers must read through the block's overlay snapshot, not plain begin_read (pool_fold.hpp), which goes to mdbx
    // at the database's head, behind everything the batch has executed but not landed. On the warmed node the per-block node cache answers
    // first, so the stale window only shows without the warmers; this rig runs exactly that shape. The block's workers must see the same rows its
    // snapshot sees: every fold a worker runs is then clean and used, none is thrown away and folded again on the engine thread.
    const auto chain = two_contract_chain(21, "folds-oracle");
    REQUIRE(chain.size() == 6);

    const FoldSetting folds{4};
    FoldsRig batched{"folds-batch", /*catchup_commit_batch=*/2};
    // The flush is held for the whole catch-up: nothing lands until the end,
    // so every block after the first executes on a parent state the database
    // does not hold -- the stale window is open for every one of them, not
    // only where a chunk happens to be behind. The workers' snapshots (post
    // fix) and the engine's reads (always) then cover the same rows.
    batched.pipe->pause_batch_flush_for_test(true);
    for (const auto& b : chain) {
        const auto o = batched.engine->execute_locked(silkworm::Block{b}, true);
        sys_println(std::string{"batched block "} + std::to_string(b.header.number) + " -> " +
                    std::to_string(static_cast<int>(o.status)) +
                    (o.status == BlockPipeline::Outcome::Status::kInternalError
                         ? to_string(o.internal)
                         : o.validation_error) +
                    " folds_parallel=" + std::to_string(o.us.folds_parallel) +
                    " folds_redo=" + std::to_string(o.us.folds_redo) +
                    " acct_fold_mode=" + std::to_string(o.us.acct_fold_mode) +
                    " why=" + std::to_string(o.us.acct_fold_why));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE_FALSE(o.reuse_fallback);    // no rerun-without-reuse for any of them
        REQUIRE(o.us.folds_redo == 0);      // the workers' results were used, not discarded
        if (b.header.number >= 5) {
            // The call blocks: two storage tasks, two workers, both results used.
            REQUIRE(o.us.folds_parallel == 2);
        }
        // The account fold splits (mode 1, its workers read the same rows the
        // block's snapshot sees) only when the parent account trie's root is a
        // branch of two children and more -- a shape the early blocks here need
        // not have (the credited addresses spread over first nibbles only as
        // the withdrawals accumulate), so the fold may decline to the engine
        // thread (mode 2) instead. What must hold always: no wrong split
        // (mode 3, "a wrong split, never on a valid block").
        REQUIRE(o.us.acct_fold_mode != 3);
    }
    // The batch lands; the store is the per-block run's.
    batched.pipe->pause_batch_flush_for_test(false);
    REQUIRE(batched.pipe->flush_batch().has_value());
    REQUIRE(batched.db_head() == chain.back().header.number);
    {
        FoldsRig per_block{"folds-perblock", /*catchup_commit_batch=*/1};
        for (const auto& b : chain) {
            const auto o = per_block.engine->execute_locked(silkworm::Block{b});
            sys_println(std::string{"per-block "} + std::to_string(b.header.number) + " -> " +
                        std::to_string(static_cast<int>(o.status)) +
                        (o.status == BlockPipeline::Outcome::Status::kInternalError ? to_string(o.internal)
                                                                                    : o.validation_error));
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        }
        REQUIRE(batched.head().number == chain.back().header.number);
        REQUIRE(store_digest(*batched.db) == store_digest(*per_block.db));
    }
}

TEST_CASE("cl-catchup-commit batch: a payload on the batch's tip lands the batch",
          "[node][catchup][batch][flush]") {
    // The other door where a batch meets the live chain, and the one that was always open: a payload
    // that EXTENDS the head is executed, and execute() lands the pending batch before its per-block
    // commit (block_pipeline.cpp, the !plan.on_overlay() branch's sync()). The request handlers stopped
    // flushing for a request below the head (7155ed49), so this is where a batched catch-up hands
    // over to the live chain -- and it has to stay true after the idle paths gained their own
    // landing. Honest scope: this holds on the pre-fix tree as well. It is a guard on the fix, not a
    // repro of the stall; the repros are the two [clcatchup][batch] cases (an idle loop that leaves
    // a forkchoice or a side payload parked on a block the batch holds).
    const auto chain = withdrawal_chain(11, 14);
    REQUIRE(chain.size() == 12);  // blocks 2..13
    Rig r{"tip-land", 512, false, 0, false, /*catchup_commit_batch=*/4};
    for (size_t i = 0; i < 8; ++i) {  // blocks 2..9: per-block commits, the database follows
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.db_head() == 9);
    for (size_t i = 8; i < 10; ++i) {  // blocks 10, 11: the catch-up's, into the batch
        REQUIRE(r.engine->execute_locked(silkworm::Block{chain[i]}, true).status ==
                BlockPipeline::Outcome::Status::kValid);
    }
    REQUIRE(r.pipe->batch_pending_blocks() == 2);  // under the cap of 4: nothing armed
    REQUIRE(r.head().number == 11);
    REQUIRE(r.db_head() == 9);
    // Block 12 on the batch's tip: our head, so it is executed -- and the execution lands the batch.
    const auto p = r.np(chain[10]);
    INFO("np at the batch tip -> " << p.dump());
    REQUIRE(p["status"] == "VALID");
    CHECK(r.pipe->batch_pending_blocks() == 0);
    CHECK(r.db_head() == 12);  // 10 and 11 landed first, then 12 per block
    CHECK(r.head().number == 12);
}

TEST_CASE("--fixed-off-path on and random land the same store, witnesses and BAL rows as off",
          "[node][pipeline][witness][fixedoff]") {
    const auto chain = withdrawal_chain(24, 11);
    struct Shape { bool async, defer, rwo; };
    for (const Shape sh : {Shape{true, false, false}, Shape{true, true, false}, Shape{true, true, true},
                           Shape{false, true, true}, Shape{false, false, false}}) {
        uint64_t cost[3]{};  // sum of commit_wait + reset, us, per arm
        uint64_t digest[3]{};
        std::vector<Bytes> wits[3];
        for (const size_t arm : {size_t{0}, size_t{1}, size_t{2}}) {
            INFO("async=" << sh.async << " defer=" << sh.defer << " rwo=" << sh.rwo << " arm=" << arm);
            const std::string tag = "fixedoff-" + std::to_string(arm) + (sh.async ? "a" : "s") + (sh.defer ? "d" : "") +
                                    (sh.rwo ? "r" : "");
            Rig r{tag.c_str(), 512, sh.async, /*keep_witness=*/32, false, 1, 0, false, false, false, sh.defer, sh.rwo,
                  BlockPipeline::Config::Bal::kOn, static_cast<int>(arm)};
            int drawn[2]{};
            for (const auto& b : chain) {
                const auto o = r.engine->execute_locked(silkworm::Block{b});
                REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
                REQUIRE(o.fixed_off_arm.has_value() == (arm == 2));
                if (o.fixed_off_arm) ++drawn[*o.fixed_off_arm ? 1 : 0];
                cost[arm] += o.us.commit_wait + o.us.reset;
            }
            if (arm == 2) CHECK((drawn[0] > 0 && drawn[1] > 0));
            r.settle();
            for (const auto& b : chain) wits[arm].push_back(r.witness(b.header.number));
            size_t bals = 0;
            {
                auto rt = r.db->begin_read();
                REQUIRE(rt.has_value());
                for (const auto& b : chain) bals += r.db->get_bal(*rt, b.header.number).has_value() ? 1u : 0u;
            }
            CHECK(bals == chain.size());  // the digest below covers the rows
            digest[arm] = store_digest(*r.db, /*with_stats=*/false);
        }
        CHECK(digest[1] == digest[0]);
        CHECK(digest[2] == digest[0]);
        for (size_t i = 0; i < chain.size(); ++i) {
            INFO("block " << chain[i].header.number);
            CHECK_FALSE(wits[0][i].empty());
            CHECK(wits[1][i] == wits[0][i]);
            CHECK(wits[2][i] == wits[0][i]);
        }
        std::printf("fixedoff async=%d defer=%d rwo=%d blocks=%zu commit_wait+reset us/block: off %.1f on %.1f random %.1f\n",
                    sh.async, sh.defer, sh.rwo, chain.size(), double(cost[0]) / chain.size(),
                    double(cost[1]) / chain.size(), double(cost[2]) / chain.size());
    }
}
