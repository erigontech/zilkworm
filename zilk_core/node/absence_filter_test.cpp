// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The absence filter (absence_filter.hpp): the invariant (every key in the
// store is in the filter), the build scan, the persist + replay, the rebuild
// on a height gap, and --absent-filter verify's fall-through.

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <functional>
#include <memory>
#include <thread>

#include <zilk_core/node/absence_filter.hpp>
#include <zilk_core/node/catchup_batch.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/print.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

auto acc_row(uint64_t nonce) {
    AccountRow r{};
    r.nonce = nonce;
    return r;
}
//! A store at block 1 and a filter ready over it (an empty scan: the base
//! block writes nothing).
struct Fx {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    std::shared_ptr<AbsenceFilter> f;
    explicit Fx(const char* tag, AbsenceFilter::Mode mode = AbsenceFilter::Mode::kOn,
                uint32_t retention = 512)
        : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = retention;
        db = std::move(HostDb::open(tmp.path, o).value());
        BlockWriteSet ws{};
        ws.number = 1;
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        f = std::make_shared<AbsenceFilter>(mode);
        db->set_absent_filter(f);
        REQUIRE(f->begin_build(*db));
        while (!f->scan_done()) (void)f->build_step(*db);
        f->finish_build();
        CHECK(f->state() == AbsenceFilter::State::kReady);
    }
    //! One block at `n` through commit_block (the filter inserts fire).
    void block(uint64_t n, const std::function<void(BlockWriteSet&)>& fill) {
        BlockWriteSet ws{};
        ws.number = n;
        ws.header = base_header();
        ws.header.number = n;
        ws.block_hash = word(100 + n);
        fill(ws);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
    }
    uint64_t head() {
        auto t = db->begin_read();
        REQUIRE(t.has_value());
        return db->get_meta(*t).head;
    }
    //! The canonical hash at `n`, what a persist at `n` must have saved.
    evmc::bytes32 hash_at(uint64_t n) {
        auto t = db->begin_read();
        REQUIRE(t.has_value());
        const auto h = db->get_canonical(*t, n);
        REQUIRE(h.has_value());
        return *h;
    }
};

}  // namespace

TEST_CASE("absent filter: a committed row is in the filter before the row is visible", "[absent]") {
    Fx fx{"absent-insert"};
    const auto A = addr(101), B = addr(102);
    const auto s1 = word(11);
    CHECK_FALSE(fx.f->probe_account(A));   // not in the store: absent
    CHECK_FALSE(fx.f->probe_slot(A, s1));
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
        ws.storage.push_back({A, s1, word(5)});
    });
    CHECK(fx.f->probe_account(A));         // the insert fired in commit_block
    CHECK(fx.f->probe_slot(A, s1));
    CHECK_FALSE(fx.f->probe_account(B));   // still absent
    auto t = fx.db->begin_read();
    REQUIRE(t.has_value());
    // A read of A through the probe path: the filter says "maybe", mdbx answers.
    CHECK(fx.f->probe_account(A));
    const auto row = fx.db->get_account(*t, A);
    REQUIRE(row.has_value());
    CHECK(row->nonce == 1);
    // A read of B: "absent", no mdbx read, an empty answer.
    CHECK_FALSE(fx.f->probe_account(B));
    CHECK_FALSE(fx.db->get_account(*t, B).has_value());
    CHECK_FALSE(fx.db->get_storage(*t, B, s1).has_value());
    const auto c = fx.f->counters();
    CHECK(c.probes > 0);
    CHECK(c.absent > 0);
    CHECK(c.bad == 0);
}

TEST_CASE("absent filter: an unwind re-creating a row puts the row's key in", "[absent]") {
    Fx fx{"absent-unwind"};
    const auto K = addr(201);
    // The direct write path (as the import writes): no insert hook, so the
    // filter does not know K.
    {
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(fx.db->put_account(*w, K, acc_row(7)).has_value());
        REQUIRE(w->commit().has_value());
    }
    CHECK_FALSE(fx.f->probe_account(K));
    // Block 2 deletes K; the undo record carries K's pre-row.
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({K, std::nullopt});
        ws.undo.accounts.push_back({K, acc_row(7)});
    });
    CHECK_FALSE(fx.f->probe_account(K));   // deleted: absent is the right answer
    {
        auto t = fx.db->begin_read();
        REQUIRE(t.has_value());
        CHECK_FALSE(fx.db->get_account(*t, K).has_value());
    }
    // Unwind to 1: K's row is restored. The insert fires before the row is
    // written, so a probe never answers absent for a row that is there.
    {
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        const auto old = fx.db->unwind_to(*w, 1);
        REQUIRE(old.has_value());
        REQUIRE(w->commit().has_value());
    }
    CHECK(fx.f->probe_account(K));
    auto t = fx.db->begin_read();
    REQUIRE(t.has_value());
    const auto row = fx.db->get_account(*t, K);
    REQUIRE(row.has_value());
    CHECK(row->nonce == 7);
}

TEST_CASE("absent filter: a catch-up batch flush's rows are in the filter", "[absent]") {
    Fx fx{"absent-batch"};
    CatchupBatch b;
    CatchupBatch::Deps deps{};
    deps.db = fx.db.get();
    CatchupBatch::Limits lim{};
    lim.max_blocks = 64;
    b.start(std::move(deps), lim);
    b.set_chunk_blocks_for_test(1);
    b.step_flush_for_test(0);
    fx.db->set_overlay(&b);
    const auto A = addr(301), B = addr(302);
    const auto s1 = word(21);
    {
        BlockWriteSet ws{};
        ws.number = 2;
        ws.header.number = 2;
        ws.header.gas_limit = 30'000'000;
        ws.block_hash = word(102);
        ws.accounts.push_back({A, acc_row(1)});
        ws.storage.push_back({A, s1, word(5)});
        ws.accounts.push_back({B, acc_row(2)});
        b.append(std::move(ws), false);
    }
    // Land the chunk through the flush's commit_block: the insert hook fires.
    b.step_flush_for_test(-1);
    REQUIRE(b.flush_pending().has_value());
    b.step_flush_for_test(0);
    fx.db->set_overlay(nullptr);
    b.stop();
    CHECK(fx.f->probe_account(A));
    CHECK(fx.f->probe_slot(A, s1));
    CHECK(fx.f->probe_account(B));
    CHECK(fx.f->probe_account(addr(303)) == false);
}

TEST_CASE("absent filter: a saved file loads and replays the commits past its height", "[absent]") {
    Fx fx{"absent-persist"};
    const auto A = addr(401), B = addr(402), C = addr(403);
    const auto s1 = word(31), s2 = word(32);
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
        ws.storage.push_back({A, s1, word(5)});
    });
    const uint64_t h1 = fx.head();
    TempDir dir;
    const auto file = dir.path / "store.absent";
    REQUIRE(fx.f->save(file, h1, fx.hash_at(h1)));
    // Two commits past the file: the replay must learn them from the journal.
    // The undo records are the pipeline's project_undo shape: every key the
    // block wrote, with the pre-block value (absent here: the block created it).
    fx.block(3, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({B, acc_row(2)});
        ws.storage.push_back({B, s2, word(6)});
        ws.undo.accounts.push_back({B, std::nullopt});
        ws.undo.storage.push_back({B, s2, evmc::bytes32{}});
    });
    fx.block(4, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({C, acc_row(3)});
        ws.undo.accounts.push_back({C, std::nullopt});
    });
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    REQUIRE(f2.load_and_replay(*fx.db, file));
    CHECK(f2.state() == AbsenceFilter::State::kReady);
    CHECK(f2.saved_height() == 4);  // the head: the replay ran to it
    CHECK(f2.probe_account(A));    // from the file's bits
    CHECK(f2.probe_slot(A, s1));
    CHECK(f2.probe_account(B));    // from the replay
    CHECK(f2.probe_slot(B, s2));
    CHECK(f2.probe_account(C));
    CHECK_FALSE(f2.probe_account(addr(409)));  // in neither
    CHECK(f2.counters().probes > 0);
}

TEST_CASE("absent filter: a height gap the journal cannot cover rebuilds", "[absent]") {
    Fx fx{"absent-gap", AbsenceFilter::Mode::kOn, /*retention=*/2};
    const auto A = addr(501), B = addr(502);
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
    });
    const uint64_t h1 = fx.head();
    TempDir dir;
    const auto file = dir.path / "store.absent";
    REQUIRE(fx.f->save(file, h1, fx.hash_at(h1)));
    // More blocks than the retention: block 2's undo record is dropped, so the
    // replay from h1 cannot run and the load refuses.
    for (uint64_t n = 3; n <= 6; ++n) {
        fx.block(n, [&](BlockWriteSet& ws) {
            ws.accounts.push_back({B, acc_row(n)});
        });
    }
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    CHECK_FALSE(f2.load_and_replay(*fx.db, file));
    CHECK(f2.state() == AbsenceFilter::State::kOff);
    // The caller rebuilds: the scan covers the store as it is now.
    REQUIRE(f2.begin_build(*fx.db));
    while (!f2.scan_done()) (void)f2.build_step(*fx.db);
    f2.finish_build();
    CHECK(f2.probe_account(A));
    CHECK(f2.probe_account(B));
    CHECK_FALSE(f2.probe_account(addr(509)));
}

TEST_CASE("absent filter: a persist ahead of the head (an unwind) rebuilds", "[absent]") {
    Fx fx{"absent-ahead"};
    const auto A = addr(451);
    const auto s1 = word(35);
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
        ws.storage.push_back({A, s1, word(5)});
        ws.undo.accounts.push_back({A, std::nullopt});
        ws.undo.storage.push_back({A, s1, evmc::bytes32{}});
    });
    fx.block(3, [&](BlockWriteSet& ws) {
        ws.storage.push_back({A, s1, evmc::bytes32{}});  // zero is the erase
        ws.undo.storage.push_back({A, s1, word(5)});
    });
    const uint64_t h3 = fx.head();
    // A filter built over the state at h3: the slot is erased there, so the
    // file cannot answer for it.
    AbsenceFilter g{AbsenceFilter::Mode::kOn};
    REQUIRE(g.begin_build(*fx.db));
    while (!g.scan_done()) (void)g.build_step(*fx.db);
    g.finish_build();
    CHECK_FALSE(g.probe_slot(A, s1));
    TempDir dir;
    const auto file = dir.path / "store.absent";
    REQUIRE(g.save(file, h3, fx.hash_at(h3)));
    // Unwind to 2: the slot is back in the store and the file's height is
    // ahead. The unwind dropped the journal's record for block 3, so the file
    // cannot be repaired — the load refuses and the caller rebuilds.
    {
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(fx.db->unwind_to(*w, 2).has_value());
        REQUIRE(w->commit().has_value());
    }
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    CHECK_FALSE(f2.load_and_replay(*fx.db, file));
    CHECK(f2.state() == AbsenceFilter::State::kOff);
    REQUIRE(f2.begin_build(*fx.db));
    while (!f2.scan_done()) (void)f2.build_step(*fx.db);
    f2.finish_build();
    CHECK(f2.probe_account(A));
    CHECK(f2.probe_slot(A, s1));
}

TEST_CASE("absent filter: verify mode falls through and counts a false negative", "[absent]") {
    Fx fx{"absent-verify", AbsenceFilter::Mode::kVerify};
    const auto A = addr(601);
    // A row the filter does not know (the direct path, as the import writes).
    {
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(fx.db->put_account(*w, A, acc_row(9)).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto t = fx.db->begin_read();
    REQUIRE(t.has_value());
    // The probe answers absent; verify reads mdbx anyway and finds the row.
    CHECK_FALSE(fx.f->probe_account(A));
    const auto row = fx.db->get_account(*t, A);
    REQUIRE(row.has_value());
    CHECK(row->nonce == 9);
    CHECK(fx.f->counters().bad == 1);
    // A key absent from both: the answer is empty and no false negative.
    const auto B = addr(602);
    CHECK_FALSE(fx.f->probe_account(B));
    CHECK_FALSE(fx.db->get_account(*t, B).has_value());
    CHECK(fx.f->counters().bad == 1);
    CHECK(fx.f->counters().absent >= 2);
}
TEST_CASE("absent filter: a CREATE in the persist's gap is in the loaded filter", "[absent]") {
    Fx fx{"absent-persist-code"};
    const auto A = addr(701), C = addr(702);
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
    });
    const uint64_t h2 = fx.head();
    TempDir dir;
    const auto file = dir.path / "store.absent";
    REQUIRE(fx.f->save(file, h2, fx.hash_at(h2)));
    // Block 3 creates a contract: the undo record names the account but carries
    // no code key, so only the code table can supply the hash.
    const evmc::bytes32 ch = word(0xC0DE);
    const Bytes body{0x60, 0x00, 0x60, 0x00, 0xfd};
    fx.block(3, [&](BlockWriteSet& ws) {
        AccountRow r = acc_row(1);
        r.code_hash = ch;
        ws.accounts.push_back({C, r});
        ws.code.push_back({ch, body});
        ws.undo.accounts.push_back({C, std::nullopt});
    });
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    REQUIRE(f2.load_and_replay(*fx.db, file));
    CHECK(f2.probe_account(C));
    CHECK(f2.probe_code(ch));
    auto t = fx.db->begin_read();
    REQUIRE(t.has_value());
    const auto code = fx.db->get_code(*t, ch);
    REQUIRE(code.has_value());
    CHECK(ByteView{*code} == ByteView{body.data(), body.size()});
}

TEST_CASE("absent filter: a head on another branch at the file's height rebuilds", "[absent]") {
    Fx fx{"absent-reorg"};
    const auto A = addr(801), B = addr(802);
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
    });
    const uint64_t h2 = fx.head();
    TempDir dir;
    const auto file = dir.path / "store.absent";
    REQUIRE(fx.f->save(file, h2, fx.hash_at(h2)));
    // Reorg at the same height: block 2 of another branch, another hash. Its
    // rows are not in the file and the journal's record for the old block 2 is
    // gone, so the load must refuse (the file's keys describe another state).
    {
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(fx.db->unwind_to(*w, 1).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        BlockWriteSet ws{};
        ws.number = 2;
        ws.header = base_header();
        ws.header.number = 2;
        ws.block_hash = word(999);
        ws.accounts.push_back({B, acc_row(2)});
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(fx.db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
    }
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    CHECK_FALSE(f2.load_and_replay(*fx.db, file));
    CHECK(f2.state() == AbsenceFilter::State::kOff);
}

TEST_CASE("absent filter: on mode's sampled check turns a false negative into off", "[absent]") {
    Fx fx{"absent-chk-bad"};
    const auto A = addr(901);
    {  // a row the filter does not know
        auto w = fx.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(fx.db->put_account(*w, A, acc_row(3)).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto t = fx.db->begin_read();
        REQUIRE(t.has_value());
        CHECK_FALSE(fx.db->get_account(*t, A).has_value());  // the lie, sampled (the 1st answer)
    }
    CHECK(fx.f->run_checks(*fx.db) == 1);
    CHECK(fx.f->counters().chk == 1);
    CHECK(fx.f->counters().bad == 1);
    CHECK(fx.f->state() == AbsenceFilter::State::kOff);
    auto t = fx.db->begin_read();
    REQUIRE(t.has_value());
    const auto row = fx.db->get_account(*t, A);  // off: mdbx answers
    REQUIRE(row.has_value());
    CHECK(row->nonce == 3);
}

TEST_CASE("absent filter: a row committed after a sampled answer is no alarm; 1 in kCheckEvery", "[absent]") {
    Fx fx{"absent-chk-late"};
    const auto A = addr(911), B = addr(912);
    const auto s1 = word(21);
    {
        auto t = fx.db->begin_read();
        REQUIRE(t.has_value());
        CHECK_FALSE(fx.db->get_storage(*t, A, s1).has_value());  // sampled
    }
    fx.block(2, [&](BlockWriteSet& ws) {
        ws.accounts.push_back({A, acc_row(1)});
        ws.storage.push_back({A, s1, word(5)});
    });
    CHECK(fx.f->run_checks(*fx.db) == 1);  // the row is there and its bits were set first
    CHECK(fx.f->counters().bad == 0);
    CHECK(fx.f->state() == AbsenceFilter::State::kReady);
    {
        auto t = fx.db->begin_read();
        REQUIRE(t.has_value());
        for (uint64_t i = 0; i < AbsenceFilter::kCheckEvery; ++i) CHECK_FALSE(fx.db->get_account(*t, B).has_value());
    }
    CHECK(fx.f->run_checks(*fx.db) == 1);  // answers 2..1025: only the 1025th is sampled
    CHECK(fx.f->counters().chk == 2);
    CHECK(fx.f->counters().bad == 0);
    CHECK(fx.f->run_checks(*fx.db) == 0);
}
