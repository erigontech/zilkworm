// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The absence filter (absence_filter.hpp): the invariant (every key in the
// store is in the filter), the build scan, the persist + replay, the rebuild
// on a height gap, and --absent-filter verify's fall-through.

#include <catch2/catch_test_macros.hpp>

#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>
#include <thread>

#include <zilk_core/node/absence_filter.hpp>
#include <zilk_core/node/catchup_batch.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/store_unwind.hpp>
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

namespace {
//! Every row of the three flat tables probes "maybe" (the filter must be ready). Returns the rows checked.
size_t every_row_maybe(const HostDb& db, const AbsenceFilter& f) {
    REQUIRE(f.state() == AbsenceFilter::State::kReady);
    auto t = db.begin_read();
    REQUIRE(t.has_value());
    size_t rows = 0, bad = 0;
    for (const MDBX_dbi dbi : {db.account_dbi(), db.code_dbi(), db.storage_dbi()}) {
        MDBX_cursor* c = nullptr;
        REQUIRE(mdbx_cursor_open(t->raw(), dbi, &c) == MDBX_SUCCESS);
        MDBX_val k{}, v{};
        for (int rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
            bool maybe = true;
            if (dbi == db.account_dbi() && k.iov_len == 20) {
                evmc::address a;
                std::memcpy(a.bytes, k.iov_base, 20);
                maybe = f.probe_account(a);
            } else if (dbi == db.code_dbi() && k.iov_len == 32) {
                evmc::bytes32 h;
                std::memcpy(h.bytes, k.iov_base, 32);
                maybe = f.probe_code(h);
            } else if (dbi == db.storage_dbi() && k.iov_len == 20 && v.iov_len >= 32) {
                evmc::address a;
                evmc::bytes32 s;
                std::memcpy(a.bytes, k.iov_base, 20);
                std::memcpy(s.bytes, v.iov_base, 32);
                maybe = f.probe_slot(a, s);
            } else {
                continue;
            }
            ++rows;
            if (!maybe) ++bad;
        }
        mdbx_cursor_close(c);
    }
    CHECK(bad == 0);
    return rows;
}

//! Rows written past the filter (the import's direct path): a scan is the only way they get in.
void seed_rows(HostDb& db, uint64_t base, unsigned n) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    for (unsigned i = 0; i < n; ++i) {
        const auto a = addr(base + i);
        REQUIRE(db.put_account(*w, a, acc_row(i + 1)).has_value());
        for (unsigned j = 0; j < 3; ++j) REQUIRE(db.put_storage(*w, a, word(base + 50 + j), word(j + 1)).has_value());
        const Bytes body{0x60, static_cast<uint8_t>(i), 0x00};
        REQUIRE(db.put_code(*w, word(base + 900 + i), ByteView{body}).has_value());
    }
    REQUIRE(w->commit().has_value());
}

void unwind(Fx& fx, uint64_t to) {
    auto w = fx.db->begin_write();
    REQUIRE(w.has_value());
    REQUIRE(fx.db->unwind_to(*w, to).has_value());
    REQUIRE(w->commit().has_value());
}
}  // namespace

TEST_CASE("absent filter: z6m_import's unwind retags the file; keys deleted in U..H are back in", "[absent][unwind]") {
    for (const bool partial : {false, true}) {
        INFO("partial " << partial);
        Fx fx{partial ? "absent-unw-part" : "absent-unw-full"};
        const auto A = addr(801), K = addr(802);
        const auto s1 = word(41), s2 = word(42);
        seed_rows(*fx.db, 1000, 4);
        fx.block(2, [&](BlockWriteSet& ws) {
            ws.accounts.push_back({A, acc_row(1)});
            ws.accounts.push_back({K, acc_row(2)});
            ws.storage.push_back({A, s1, word(5)});
            ws.undo.accounts.push_back({A, std::nullopt});
            ws.undo.accounts.push_back({K, std::nullopt});
            ws.undo.storage.push_back({A, s1, evmc::bytes32{}});
        });
        // Block 3 deletes K and the slot, and makes s2: at H = 3 they are gone, at U = 2 they are back.
        fx.block(3, [&](BlockWriteSet& ws) {
            ws.accounts.push_back({K, std::nullopt});
            ws.storage.push_back({A, s1, evmc::bytes32{}});
            ws.storage.push_back({A, s2, word(6)});
            ws.undo.accounts.push_back({K, acc_row(2)});
            ws.undo.storage.push_back({A, s1, word(5)});
            ws.undo.storage.push_back({A, s2, evmc::bytes32{}});
        });
        // A fresh scan at H (the full one, or a partial 3 rows in), saved at H.
        AbsenceFilter g{AbsenceFilter::Mode::kOn};
        REQUIRE(g.begin_build(*fx.db));
        if (partial) {
            (void)g.build_step(*fx.db, 3);
            CHECK_FALSE(g.scan_done());
        } else {
            while (!g.scan_done()) (void)g.build_step(*fx.db);
            g.finish_build();
            CHECK_FALSE(g.probe_account(K));  // the control: the scan at H never saw K or s1
            CHECK_FALSE(g.probe_slot(A, s1));
        }
        TempDir dir;
        const auto file = dir.path / "store.absent";
        REQUIRE(g.save(file, 3, fx.hash_at(3)));
        // z6m_import --unwind-to 2.
        const auto u = AbsenceFilter::open_for_unwind(*fx.db, file, 2);
        REQUIRE(u != nullptr);
        CHECK(u->state() == AbsenceFilter::State::kBuilding);  // probes "maybe" during the unwind
        fx.db->set_absent_filter(u);
        unwind(fx, 2);
        fx.db->set_absent_filter(nullptr);
        REQUIRE(u->save(file, 2, fx.hash_at(2)));
        // The node's start: loads at the head, no rebuild.
        AbsenceFilter f2{AbsenceFilter::Mode::kOn};
        REQUIRE(f2.load_and_replay(*fx.db, file));
        if (partial) {
            REQUIRE(f2.state() == AbsenceFilter::State::kBuilding);
            while (!f2.scan_done()) REQUIRE(f2.build_step(*fx.db, 2) != AbsenceFilter::kStepError);
            f2.finish_build();
        }
        CHECK(f2.state() == AbsenceFilter::State::kReady);
        CHECK(f2.probe_account(K));
        CHECK(f2.probe_slot(A, s1));
        CHECK(every_row_maybe(*fx.db, f2) >= 4 * 5 + 3);
    }
}

TEST_CASE("absent filter: open_for_unwind keeps a file at or below the target, drops one off the chain", "[absent][unwind]") {
    Fx fx{"absent-unw-keep"};
    for (uint64_t n = 2; n <= 4; ++n) {
        fx.block(n, [&](BlockWriteSet& ws) {
            ws.accounts.push_back({addr(850 + n), acc_row(n)});
            ws.undo.accounts.push_back({addr(850 + n), std::nullopt});
        });
    }
    TempDir dir;
    const auto file = dir.path / "store.absent";
    // At the target or below: valid as it is (the load replays the journal), untouched.
    REQUIRE(fx.f->save(file, 2, fx.hash_at(2)));
    CHECK(AbsenceFilter::open_for_unwind(*fx.db, file, 3) == nullptr);
    CHECK(std::filesystem::exists(file));
    CHECK(AbsenceFilter::open_for_unwind(*fx.db, file, 2) == nullptr);
    CHECK(std::filesystem::exists(file));
    // A tag not canonical here (another branch, another store): removed.
    REQUIRE(fx.f->save(file, 3, word(0xBAD)));
    CHECK(AbsenceFilter::open_for_unwind(*fx.db, file, 2) == nullptr);
    CHECK_FALSE(std::filesystem::exists(file));
    // Ahead of the head (an unwind that did not retag it): removed.
    REQUIRE(fx.f->save(file, 9, fx.hash_at(4)));
    CHECK(AbsenceFilter::open_for_unwind(*fx.db, file, 2) == nullptr);
    CHECK_FALSE(std::filesystem::exists(file));
    // A partial file for another head: the node's load refuses it too.
    AbsenceFilter g{AbsenceFilter::Mode::kOn};
    REQUIRE(g.begin_build(*fx.db));
    (void)g.build_step(*fx.db, 1);
    REQUIRE(g.save(file, 3, word(0xBAD)));
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    CHECK_FALSE(f2.load_and_replay(*fx.db, file));
    CHECK(f2.state() == AbsenceFilter::State::kOff);
}

TEST_CASE("absent filter: a build killed at any cursor resumes from its partial file", "[absent]") {
    Fx fx{"absent-resume"};
    seed_rows(*fx.db, 2000, 5);  // 5 accounts, 5 codes, 15 slots
    TempDir dir;
    const auto file = dir.path / "store.absent";
    bool finished = false;
    for (unsigned k = 1; !finished && k < 60; ++k) {
        INFO("steps " << k);
        AbsenceFilter g{AbsenceFilter::Mode::kOn};
        fx.db->set_absent_filter(nullptr);
        REQUIRE(g.begin_build(*fx.db));
        // 5 rows a step: each block adds 3 rows, so step k's cursor moves on; 3-slot accounts put it mid-account too
        for (unsigned i = 0; i < k && !g.scan_done(); ++i) REQUIRE(g.build_step(*fx.db, 5) != AbsenceFilter::kStepError);
        finished = g.scan_done();
        const uint64_t h = fx.head();
        REQUIRE(g.save(file, h, fx.hash_at(h)));
        // The kill: g is gone. The next block deletes a seeded slot, re-creates nothing, makes a new account,
        // slot and code -- keys before and after the cursor.
        const uint64_t n = h + 1;
        const auto B = addr(3000 + n);
        const evmc::bytes32 ch = word(4000 + n);
        fx.block(n, [&](BlockWriteSet& ws) {
            AccountRow r = acc_row(1);
            r.code_hash = ch;
            ws.accounts.push_back({B, r});
            ws.code.push_back({ch, Bytes{0x60, 0x01}});
            ws.storage.push_back({addr(2000), word(2000 + 50 + (k % 3)), evmc::bytes32{}});
            ws.storage.push_back({addr(2004), word(5000 + n), word(9)});
            ws.undo.accounts.push_back({B, std::nullopt});
            ws.undo.storage.push_back({addr(2000), word(2000 + 50 + (k % 3)), word((k % 3) + 1)});
            ws.undo.storage.push_back({addr(2004), word(5000 + n), evmc::bytes32{}});
        });
        AbsenceFilter f2{AbsenceFilter::Mode::kOn};
        fx.db->set_absent_filter(nullptr);
        REQUIRE(f2.load_and_replay(*fx.db, file));
        CHECK(f2.state() == (finished ? AbsenceFilter::State::kReady : AbsenceFilter::State::kBuilding));
        while (!f2.scan_done()) REQUIRE(f2.build_step(*fx.db, 2) != AbsenceFilter::kStepError);
        f2.finish_build();
        CHECK(f2.probe_account(B));
        CHECK(f2.probe_code(ch));
        CHECK(f2.probe_slot(addr(2004), word(5000 + n)));
        CHECK(every_row_maybe(*fx.db, f2) >= 5 + 5 + 12);
    }
    CHECK(finished);  // the loop reached a complete scan: every cursor position was a kill point
}

namespace {
//! The all-zero key in every table (mainnet has account 0x0), written past the filter, plus neighbours.
void seed_zero_keys(HostDb& db) {
    const evmc::address z{};
    const evmc::bytes32 zw{};
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    REQUIRE(db.put_account(*w, z, acc_row(1)).has_value());
    REQUIRE(db.put_account(*w, addr(6001), acc_row(2)).has_value());
    REQUIRE(db.put_storage(*w, z, zw, word(1)).has_value());
    REQUIRE(db.put_storage(*w, z, word(6002), word(2)).has_value());
    REQUIRE(db.put_storage(*w, addr(6001), zw, word(3)).has_value());
    REQUIRE(db.put_code(*w, zw, ByteView{Bytes{0x60, 0x00}}).has_value());
    REQUIRE(db.put_code(*w, word(6003), ByteView{Bytes{0x60, 0x01}}).has_value());
    REQUIRE(w->commit().has_value());
}
void check_zero_keys(const AbsenceFilter& f) {
    CHECK(f.probe_account(evmc::address{}));
    CHECK(f.probe_slot(evmc::address{}, evmc::bytes32{}));
    CHECK(f.probe_slot(addr(6001), evmc::bytes32{}));
    CHECK(f.probe_code(evmc::bytes32{}));
}
}  // namespace

TEST_CASE("absent filter: a fresh scan inserts the all-zero key of every table", "[absent]") {
    Fx fx{"absent-zero"};
    seed_zero_keys(*fx.db);
    for (const size_t chunk : {size_t{1}, size_t{2}, AbsenceFilter::kScanChunk}) {
        INFO("chunk " << chunk);
        AbsenceFilter g{AbsenceFilter::Mode::kOn};
        REQUIRE(g.begin_build(*fx.db));
        while (!g.scan_done()) REQUIRE(g.build_step(*fx.db, chunk) != AbsenceFilter::kStepError);
        g.finish_build();
        check_zero_keys(g);
        CHECK(every_row_maybe(*fx.db, g) == 2 + 3 + 2);
    }
}

TEST_CASE("absent filter: a scan resumed at any cursor (phase starts included) keeps the zero keys", "[absent]") {
    Fx fx{"absent-zero-resume"};
    seed_zero_keys(*fx.db);
    TempDir dir;
    const auto file = dir.path / "store.absent";
    const uint64_t h = fx.head();
    bool done = false;
    for (unsigned k = 0; !done && k < 20; ++k) {
        INFO("steps " << k);
        AbsenceFilter g{AbsenceFilter::Mode::kOn};
        REQUIRE(g.begin_build(*fx.db));
        for (unsigned i = 0; i < k && !g.scan_done(); ++i) REQUIRE(g.build_step(*fx.db, 1) != AbsenceFilter::kStepError);
        done = g.scan_done();
        REQUIRE(g.save(file, h, fx.hash_at(h)));
        AbsenceFilter f2{AbsenceFilter::Mode::kOn};
        REQUIRE(f2.load_and_replay(*fx.db, file));
        while (!f2.scan_done()) REQUIRE(f2.build_step(*fx.db, 1) != AbsenceFilter::kStepError);
        f2.finish_build();
        check_zero_keys(f2);
        CHECK(every_row_maybe(*fx.db, f2) == 2 + 3 + 2);
    }
    CHECK(done);
}

TEST_CASE("absent pacer: reclaim pressure pauses the scan, a long pause goes on slow", "[absent]") {
    using Act = AbsentPacer::Act;
    AbsentPacer p;  // 2500 pages/s
    uint64_t ms = 1'000'000, steal = 0, refault = 0;
    auto tick = [&](uint64_t steal_per_s, uint64_t refault_per_s, uint64_t dt_ms = 1000) {
        ms += dt_ms;
        steal += steal_per_s * dt_ms / 1000;
        refault += refault_per_s * dt_ms / 1000;
        return p.update(true, steal, refault, ms);
    };
    CHECK(p.update(true, steal, refault, ms) == Act::kRun);  // the baseline
    CHECK(tick(700, 0) == Act::kRun);                        // benign steal at the cap (8k/blk)
    CHECK(tick(0, 2000) == Act::kRun);
    CHECK(tick(15000, 0) == Act::kPause);                    // thrash (180k/blk)
    CHECK(tick(0, 0, 400) == Act::kPause);                   // under kSampleMs: no new reading
    CHECK(tick(0, 0) == Act::kRun);                          // pressure gone
    CHECK(tick(0, 16000) == Act::kPause);                    // refaults count too
    for (int i = 0; i < 299; ++i) REQUIRE(tick(9000, 0) == Act::kPause);  // 299 s after the pause began
    CHECK(tick(9000, 0) == Act::kSlow);                      // kMaxPauseMs: one chunk/s from here
    CHECK(tick(9000, 0) == Act::kSlow);
    CHECK(tick(500, 0) == Act::kRun);
    CHECK(tick(9000, 0) == Act::kPause);                     // a new pause starts its own clock
    // no cgroup v2, a counter reset, or the gate off: never stuck
    CHECK(p.update(false, 0, 0, ms + 1000) == Act::kRun);
    AbsentPacer q;
    CHECK(q.update(true, 5'000'000, 0, 10'000) == Act::kRun);
    CHECK(q.update(true, 10, 0, 11'000) == Act::kRun);
    AbsentPacer off{0};
    CHECK(off.update(true, 0, 0, 1000) == Act::kRun);
    CHECK(off.update(true, 1'000'000'000, 0, 2000) == Act::kRun);
}

namespace {
//! Blocks 2..5: block n creates addr(7000+n) with a slot; block n+1 deletes block n's account and slot.
void chain_with_deletes(Fx& fx) {
    for (uint64_t n = 2; n <= 5; ++n) {
        fx.block(n, [&](BlockWriteSet& ws) {
            const auto a = addr(7000 + n);
            ws.accounts.push_back({a, acc_row(n)});
            ws.storage.push_back({a, word(70), word(n)});
            ws.undo.accounts.push_back({a, std::nullopt});
            ws.undo.storage.push_back({a, word(70), evmc::bytes32{}});
            if (n > 2) {
                const auto p = addr(7000 + n - 1);
                ws.accounts.push_back({p, std::nullopt});
                ws.storage.push_back({p, word(70), evmc::bytes32{}});
                ws.undo.accounts.push_back({p, acc_row(n - 1)});
                ws.undo.storage.push_back({p, word(70), word(n - 1)});
            }
        });
    }
}
void save_fresh_scan(Fx& fx, const std::filesystem::path& file, uint64_t h, const evmc::bytes32& hash) {
    AbsenceFilter g{AbsenceFilter::Mode::kOn};
    REQUIRE(g.begin_build(*fx.db));
    while (!g.scan_done()) (void)g.build_step(*fx.db);
    g.finish_build();
    if (h > 2) CHECK_FALSE(g.probe_account(addr(7002)));  // deleted at 3: a scan above 2 never saw it
    REQUIRE(g.save(file, h, hash));
}
}  // namespace

TEST_CASE("absent filter: z6m_import's unwind_store (1-block slices) retags the file at the target", "[absent][unwind]") {
    Fx fx{"absent-import-unw"};
    chain_with_deletes(fx);
    const auto file = fx.db->absent_filter_path();
    save_fresh_scan(fx, file, 5, fx.hash_at(5));
    REQUIRE(unwind_store(*fx.db, 2, 1) == 0);
    CHECK(fx.head() == 2);
    AbsenceFilter f2{AbsenceFilter::Mode::kOn};
    REQUIRE(f2.load_and_replay(*fx.db, file));  // a tag left at 5 would be ahead: refused
    REQUIRE(f2.state() == AbsenceFilter::State::kReady);
    CHECK(f2.saved_height() == 2);
    CHECK(f2.probe_account(addr(7002)));
    CHECK(f2.probe_slot(addr(7002), word(70)));
    CHECK(every_row_maybe(*fx.db, f2) >= 2);
    std::filesystem::remove(file);
}

TEST_CASE("absent filter: unwind_store removes a file it cannot retag (off the chain, or the save fails)", "[absent][unwind]") {
    Fx fx{"absent-import-rm"};
    chain_with_deletes(fx);
    const auto file = fx.db->absent_filter_path();
    save_fresh_scan(fx, file, 5, word(0xBAD));
    REQUIRE(unwind_store(*fx.db, 4, 1) == 0);
    CHECK_FALSE(std::filesystem::exists(file));
    // The save fails: a directory where its tmp file goes.
    save_fresh_scan(fx, file, 4, fx.hash_at(4));
    const std::filesystem::path tmp = file.string() + ".tmp";
    std::filesystem::create_directory(tmp);
    REQUIRE(unwind_store(*fx.db, 2, 1) == 0);
    CHECK(fx.head() == 2);
    CHECK_FALSE(std::filesystem::exists(file));
    std::filesystem::remove(tmp);
    // A file at the target is kept as it is.
    save_fresh_scan(fx, file, 2, fx.hash_at(2));
    REQUIRE(unwind_store(*fx.db, 2, 1) == 0);
    CHECK(std::filesystem::exists(file));
    std::filesystem::remove(file);
}

TEST_CASE("absent filter: z6m_import --absent-build (build_absent) inserts the zero keys, fresh and resumed", "[absent]") {
    Fx fx{"absent-import-build"};
    seed_zero_keys(*fx.db);
    const auto file = fx.db->absent_filter_path();
    const uint64_t h = fx.head();
    for (const bool resume : {false, true}) {
        INFO("resume " << resume);
        std::filesystem::remove(file);
        if (resume) {  // a partial file at a phase start (cursor zero, not started)
            AbsenceFilter g{AbsenceFilter::Mode::kOn};
            REQUIRE(g.begin_build(*fx.db));
            while (g.scan_pct() == 0) REQUIRE(g.build_step(*fx.db, 2) != AbsenceFilter::kStepError);
            REQUIRE(g.build_step(*fx.db, 2) != AbsenceFilter::kStepError);
            REQUIRE(g.save(file, h, fx.hash_at(h)));
        }
        REQUIRE(build_absent(*fx.db) == 0);
        AbsenceFilter f2{AbsenceFilter::Mode::kOn};
        REQUIRE(f2.load_and_replay(*fx.db, file));
        REQUIRE(f2.state() == AbsenceFilter::State::kReady);
        check_zero_keys(f2);
        CHECK(every_row_maybe(*fx.db, f2) == 2 + 3 + 2);
    }
    std::filesystem::remove(file);
}

TEST_CASE("absent filter: 01/02 files (scans that skipped 0x0) are refused by the load and removed by the unwind", "[absent][unwind]") {
    for (const char ver : {'1', '2'}) {
        INFO("version 0" << ver);
        Fx fx{"absent-old-ver"};
        chain_with_deletes(fx);
        const auto file = fx.db->absent_filter_path();
        auto old_version = [&](uint64_t h) {
            save_fresh_scan(fx, file, h, fx.hash_at(h));
            std::FILE* fp = std::fopen(file.c_str(), "r+b");
            REQUIRE(fp != nullptr);
            REQUIRE(std::fseek(fp, 7, SEEK_SET) == 0);  // "Z6MABF0?"
            REQUIRE(std::fputc(ver, fp) == ver);
            REQUIRE(std::fclose(fp) == 0);
        };
        old_version(5);
        AbsenceFilter f2{AbsenceFilter::Mode::kOn};
        CHECK_FALSE(f2.load_and_replay(*fx.db, file));  // the node rebuilds
        CHECK(f2.state() == AbsenceFilter::State::kOff);
        REQUIRE(unwind_store(*fx.db, 3, 1) == 0);         // tagged above: removed, never retagged as 03
        CHECK_FALSE(std::filesystem::exists(file));
        old_version(3);
        REQUIRE(unwind_store(*fx.db, 3, 1) == 0);         // at the target: removed too
        CHECK_FALSE(std::filesystem::exists(file));
    }
}
