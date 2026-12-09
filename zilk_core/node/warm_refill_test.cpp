// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <filesystem>
#include <memory>
#include <optional>
#include <vector>

#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/warm_recorder.hpp>
#include <zilk_core/node/warm_refill.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;

namespace {

std::unique_ptr<HostDb> open_db(const TempDb& t) {
    HostDb::Options o{};
    o.map_size = 256ull << 20;
    o.retention = 8;
    auto db = HostDb::open(t.path, o);
    REQUIRE(db.has_value());
    return std::move(*db);
}

WarmRecorder::Config rec_cfg(const std::filesystem::path& dir) {
    return WarmRecorder::Config{.dir = dir, .budget_bytes = 1ull << 30, .threads = 1,
                                .halflife_blocks = 1e6, .snapshot_s = 0};
}

//! Headroom always open: no test depends on the host's cgroup.
CgroupSample open_cgroup() {
    CgroupSample s;
    s.ok = true;
    s.max_b = 64ull << 30;
    s.cur_b = 1ull << 30;
    return s;
}

WarmRefill::Config refill_cfg(const std::filesystem::path& record_dir, const std::filesystem::path& dump_dir) {
    WarmRefill::Config c{};
    c.record_dir = record_dir;
    c.dump_dir = dump_dir;
    c.threads = 1;
    c.cgroup = open_cgroup;
    return c;
}

void fill_accounts_slots(HostDb& db, int accounts, int slots) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    for (int i = 1; i <= accounts; ++i) {
        AccountRow r{};
        r.nonce = static_cast<uint64_t>(i);
        REQUIRE(db.put_account(*w, addr(static_cast<uint64_t>(i)), r));
    }
    for (int i = 1; i <= slots; ++i) REQUIRE(db.put_storage(*w, addr(1), word(static_cast<uint64_t>(i)), word(7)));
    REQUIRE(w->commit().has_value());
}

void put_code(HostDb& db, const evmc::bytes32& h, uint8_t b) {
    const std::array<uint8_t, 8> body{b, b, b, b, b, b, b, b};
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    REQUIRE(db.put_code(*w, h, ByteView{body.data(), body.size()}));
    REQUIRE(w->commit().has_value());
}

//! Backend reads, as execution makes them (the recorder's hook sees them).
void read_account(HostDb& db, const evmc::address& a, int n) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{db, *rt};
    zilkworm::Account out;
    for (int i = 0; i < n; ++i) (void)be.get_account(a, out);
    WarmRecorder::flush_this_thread();
}

void read_slot(HostDb& db, const evmc::address& a, const evmc::bytes32& slot, int n) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{db, *rt};
    evmc::bytes32 out;
    for (int i = 0; i < n; ++i) (void)be.get_storage(a, slot, out);
    WarmRecorder::flush_this_thread();
}

//! One block through commit_block: one account row and one storage write.
BlockWriteSet make_block(uint64_t n, const evmc::address& a, const AccountRow& row,
                         const evmc::bytes32& slot, const evmc::bytes32& value,
                         const evmc::bytes32& parent) {
    BlockWriteSet s{};
    s.number = n;
    s.block_hash = word(1000 + n);
    s.state_root = word(2000 + n);
    s.header.number = n;
    s.header.parent_hash = parent;
    s.header.state_root = s.state_root;
    s.accounts.emplace_back(a, row);
    s.storage.emplace_back(a, slot, value);
    return s;
}

void commit_block(HostDb& db, const BlockWriteSet& s) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    REQUIRE(db.commit_block(*w, s).has_value());
    REQUIRE(w->commit().has_value());
}

}  // namespace

TEST_CASE("warmrefill queue: codes first, then score 16, then score 2; a held key is skipped", "[node][warm][cache]") {
    TempDb tmp{"refill_queue"};
    TempDir dir;
    auto db = open_db(tmp);
    fill_accounts_slots(*db, 5, 5);
    put_code(*db, word(8), 0x11);
    put_code(*db, word(9), 0x22);
    {
        // Scores: account 1 = 40, code 8 = 30, slot (1,2) = 20, account 2 = 10, code 9 = 3,
        // account 3 = 1. The store head is 0, so the dump's decay is nil.
        WarmRecorder r{*db, rec_cfg(dir.path)};
        r.start(false);
        read_account(*db, addr(1), 40);
        read_slot(*db, addr(1), word(2), 20);
        read_account(*db, addr(2), 10);
        read_account(*db, addr(3), 1);
        for (int i = 0; i < 30; ++i) warm_note_code(word(8), 8);
        for (int i = 0; i < 3; ++i) warm_note_code(word(9), 8);
        WarmRecorder::flush_this_thread();
        r.drain();
        CHECK(r.score_of(WarmKey::account(addr(1))) == 40.0);
        CHECK(r.score_of(WarmKey::account(addr(3))) == 1.0);
        REQUIRE(r.stop().ok);
    }

    FlatCache fc{size_t{16} << 20};
    fc.bind(0, evmc::bytes32{});
    {
        const auto rd = fc.reader();
        AccountRow row{};
        row.nonce = 1;
        rd.fill_account(addr(1), row);  // held before the refill: it must cost no read
    }

    WarmRefill refill{*db, fc, refill_cfg(dir.path, {})};
    refill.start(false);
    const auto& q = refill.queue_for_test();
    CHECK(q.size() == 6);
    CHECK(q[0].key == WarmKey::code(word(8)));   // codes, by score
    CHECK(q[1].key == WarmKey::code(word(9)));
    CHECK(q[2].key == WarmKey::account(addr(1)));  // score >= 16, by score
    CHECK(q[3].key == WarmKey::slot(addr(1), word(2)));
    CHECK(q[4].key == WarmKey::account(addr(2)));  // 2 <= score < 16
    CHECK(q[5].key == WarmKey::account(addr(3)));  // the single-read tail (score 1)
    const auto bounds = refill.bounds_for_test();
    CHECK(bounds[1] == 2);  // codes
    CHECK(bounds[2] == 4);  // score >= 16
    CHECK(bounds[3] == 5);  // score >= 2
    CHECK(bounds[4] == 5);  // no stale dump
    CHECK(bounds[5] == 6);  // tail

    CHECK(refill.refill_some(SIZE_MAX) == 6);
    CHECK(refill.reads() == 5);   // account 1 held; the other five read
    CHECK(refill.held() == 1);
    CHECK(fc.holds_account(addr(2)));
    CHECK(fc.holds_slot(addr(1), word(2)));
    CHECK(fc.holds_code(word(8)));
    CHECK(fc.holds_code(word(9)));
    refill.stop();
    const auto tiers = refill.tiers();
    CHECK(tiers[0].keys == 2);
    CHECK(tiers[0].reads == 2);
    CHECK(tiers[1].keys == 2);
    CHECK(tiers[1].reads == 1);
    CHECK(tiers[1].held == 1);
    CHECK(tiers[2].keys == 1);
    CHECK(tiers[3].keys == 0);
    CHECK(tiers[3].stop == "empty");
    CHECK(tiers[4].keys == 1);  // the tail
    CHECK(tiers[4].reads == 1);
}

TEST_CASE("warmrefill a record at H and a dump at H never put a stale value in the cache at H+1",
          "[node][warm][cache]") {
    TempDb tmp{"refill_stale"};
    TempDir record_dir;
    TempDir dump_dir;
    auto db = open_db(tmp);
    const auto slot_a = word(2), slot_b = word(3);
    const auto v0 = word(100), v1 = word(200);

    AccountRow row{};
    row.nonce = 1;
    const auto b1 = make_block(1, addr(1), row, slot_a, v0, evmc::bytes32{});
    commit_block(*db, b1);
    // The table's other slot, which only the flat dump will name.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_storage(*w, addr(1), slot_b, v0));
        REQUIRE(w->commit().has_value());
    }

    // The record at head 1: slot A, read often enough to stay in the score-2 tier.
    {
        WarmRecorder r{*db, rec_cfg(record_dir.path)};
        r.start(false);
        read_slot(*db, addr(1), slot_a, 4);
        REQUIRE(r.stop().ok);
    }

    // A flat dump at head 1 with the old values, for both slots.
    {
        FlatCache dumper{size_t{8} << 20};
        dumper.bind(1, b1.block_hash);
        const auto rd = dumper.reader();
        rd.fill_storage(addr(1), slot_a, v0);
        rd.fill_storage(addr(1), slot_b, v0);
        const auto d = cache_persist::dump_flat(dumper, dump_dir.path, 1, b1.block_hash, b1.state_root);
        REQUIRE(d.ok);
    }

    // The store moves to head 2 and changes both slots.
    const auto b2 = make_block(2, addr(1), row, slot_a, v1, b1.block_hash);
    commit_block(*db, b2);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_storage(*w, addr(1), slot_b, v1));
        REQUIRE(w->commit().has_value());
    }

    FlatCache fc{size_t{16} << 20};
    fc.bind(2, b2.block_hash);
    WarmRefill refill{*db, fc, refill_cfg(record_dir.path, dump_dir.path)};
    refill.start(false);
    // The record's slot A, then the stale dump's two keys: A repeats (held after tier 1) and B
    // is new.
    CHECK(refill.queue_for_test().size() == 3);
    CHECK(refill.refill_some(SIZE_MAX) == 3);
    CHECK(refill.reads() == 2);  // A from the record, B from the dump; the dump's A is held
    refill.stop();

    // Both hold the store's value at head 2, never the record's or the dump's head-1 value.
    const auto rd = fc.reader();
    evmc::bytes32 got{};
    CHECK(rd.storage(addr(1), slot_a, got) == FlatCache::Hit::kPresent);
    CHECK(got == v1);
    got = evmc::bytes32{};
    CHECK(rd.storage(addr(1), slot_b, got) == FlatCache::Hit::kPresent);
    CHECK(got == v1);
}

TEST_CASE("warmrefill the tier stop rule reads the cold-load share a tier absorbs, not its size",
          "[node][warm][cache]") {
    // The dump tier's scale: a window of 3M cold reads. 10% absorbed is not low, 0.5% is.
    CHECK_FALSE(WarmRefill::window_low(300'000, 3'000'000, 2.0));
    CHECK(WarmRefill::window_low(15'000, 3'000'000, 2.0));

    TempDb tmp{"refill_absorb"};
    TempDir dir;
    auto db = open_db(tmp);
    fill_accounts_slots(*db, 2, 0);
    {
        WarmRecorder r{*db, rec_cfg(dir.path)};
        r.start(false);
        read_account(*db, addr(1), 20);  // score 20: the score-16 tier
        REQUIRE(r.stop().ok);
    }
    // A landed prefix above the ~120k base the old landed-share rule stopped at: the verdict
    // must not depend on how many keys the tier has filled.
    constexpr uint64_t kLanded = 120'000;
    const auto run = [&](uint64_t hits_per_window) -> bool {
        FlatCache fc{size_t{256} << 20};
        fc.bind(0, evmc::bytes32{});
        {
            const auto rd = [&] {
                auto r = fc.reader(FlatCache::Src::kRefill);
                r.set_refill_tier(2);  // the score-16 tier
                return r;
            }();
            for (uint64_t i = 0; i < kLanded; ++i) rd.fill_account(addr(1'000'000 + i), AccountRow{});
        }
        auto cfg = refill_cfg(dir.path, {});
        cfg.tier_min_keys = 100'000;
        cfg.stop_window_blocks = 10;
        cfg.stop_low_pct = 2.0;
        cfg.stop_low_windows = 2;
        WarmRefill refill{*db, fc, cfg};
        refill.start(false);
        const size_t tier = 1;
        refill.judge_for_test(tier);  // the sample that opens the first window, at height 0
        uint64_t next_hit = 0;
        const auto window = [&](uint64_t h) {
            {
                const auto br = fc.reader();  // one block's cold reads
                AccountRow out;
                for (uint64_t i = 0; i < 200; ++i) (void)br.account(addr(9'000'000 + i), out);
            }
            {
                const auto br = fc.reader();  // its reads that a refilled entry answered
                AccountRow out;
                for (uint64_t i = 0; i < hits_per_window; ++i) {
                    (void)br.account(addr(1'000'000 + next_hit++), out);
                }
            }
            refill.set_height(h);
            refill.judge_for_test(tier);
        };
        window(10);
        CHECK_FALSE(refill.tier_stopped_for_test(tier));
        window(20);
        return refill.tier_stopped_for_test(tier);
    };
    CHECK_FALSE(run(20));  // 20 hits of 200 cold reads = 10% absorbed: never low
    CHECK(run(1));         // 1 of 200 = 0.5%: low, and the second window in a row stops the tier
}

TEST_CASE("warmrefill record v2 carries the w bit; a v1 record still loads, w = 0", "[node][warm][cache]") {
    TempDb tmp{"refill_wbit"};
    TempDir v1_dir, v2_dir;
    auto db = open_db(tmp);
    fill_accounts_slots(*db, 3, 2);
    AccountRow row{};
    row.nonce = 9;
    BlockWriteSet ws = make_block(1, addr(1), row, word(1), word(5), evmc::bytes32{});
    const auto reads = [&] {
        read_account(*db, addr(1), 4);
        read_account(*db, addr(2), 4);
        read_slot(*db, addr(1), word(1), 4);
    };
    {  // flag off: version 1, as today
        WarmRecorder r{*db, rec_cfg(v1_dir.path)};
        r.start(false);
        reads();
        r.note_written(ws);  // ignored without track_writes
        r.drain();
        CHECK_FALSE(r.written_for_test(WarmKey::account(addr(1))));
        REQUIRE(r.stop().ok);
    }
    {
        auto cfg = rec_cfg(v2_dir.path);
        cfg.track_writes = true;
        WarmRecorder r{*db, cfg};
        r.start(false);
        reads();
        r.note_written(ws);
        r.drain();
        CHECK(r.written_for_test(WarmKey::account(addr(1))));
        CHECK(r.written_for_test(WarmKey::slot(addr(1), word(1))));
        CHECK_FALSE(r.written_for_test(WarmKey::account(addr(2))));
        CHECK(r.score_of(WarmKey::account(addr(1))) == 4.0);  // a write mark adds no read
        REQUIRE(r.stop().ok);
    }
    const auto v1 = read_warm_record(v1_dir.path / "keys.wrec", 10);
    const auto v2 = read_warm_record(v2_dir.path / "keys.wrec", 10);
    REQUIRE(v1.ok);
    REQUIRE(v2.ok);
    REQUIRE(v1.rows.size() == 3);
    REQUIRE(v2.rows.size() == 3);
    for (const auto& [n, score] : v1.rows) CHECK(n.w == 0);
    for (size_t i = 0; i < 3; ++i) {
        const WarmNote& n = v2.rows[i].first;
        CHECK(n.key == v1.rows[i].first.key);  // the flag is not part of the key
        CHECK(n.key.pad[0] == 0);
        CHECK(n.w == ((n.key == WarmKey::account(addr(2))) ? 0 : 1));
    }
    {  // a v1 record seeds a writes-tracking recorder with w = 0
        auto cfg = rec_cfg(v1_dir.path);
        cfg.track_writes = true;
        WarmRecorder r{*db, cfg};
        REQUIRE(r.start(false).ok);
        CHECK_FALSE(r.written_for_test(WarmKey::account(addr(1))));
        CHECK(r.score_of(WarmKey::account(addr(1))) == 4.0);
        const auto ranked = r.ranked();
        REQUIRE(ranked.size() == 3);
        for (const auto& [n, score] : ranked) CHECK(n.w == 0);
        (void)r.stop();
    }
}

#endif  // HOST_EXEC
