// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>
#include <vector>

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/warm_recorder.hpp>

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

void fill(HostDb& db, int accounts, int slots) {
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

WarmRecorder::Config cfg_at(const std::filesystem::path& dir, uint64_t budget = 1ull << 30) {
    return WarmRecorder::Config{.dir = dir, .budget_bytes = budget, .threads = 2, .halflife_blocks = 10,
                                .snapshot_s = 0};
}

//! Reads through the backend, as execution does; `n` times each.
void read_keys(HostDb& db, int accounts, int slots, int n, FlatCache* fc = nullptr) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{db, *rt};
    if (fc != nullptr) be.set_flat_cache(fc->reader());
    for (int k = 0; k < n; ++k) {
        zilkworm::Account a;
        evmc::bytes32 v;
        for (int i = 1; i <= accounts; ++i) (void)be.get_account(addr(static_cast<uint64_t>(i)), a);
        for (int i = 1; i <= slots; ++i) (void)be.get_storage(addr(1), word(static_cast<uint64_t>(i)), v);
    }
    WarmRecorder::flush_this_thread();
}

//! Rewrites the record's head field (and the header crc): a record taken at another head.
void set_file_head(const std::filesystem::path& f, uint64_t head) {
    std::fstream io{f, std::ios::in | std::ios::out | std::ios::binary};
    REQUIRE(io.good());
    uint8_t h[64];
    io.read(reinterpret_cast<char*>(h), 64);
    for (int i = 0; i < 8; ++i) h[24 + i] = static_cast<uint8_t>(head >> (8 * i));
    const uint32_t c = cache_persist::detail::crc32(h, 36);
    for (int i = 0; i < 4; ++i) h[36 + i] = static_cast<uint8_t>(c >> (8 * i));
    io.seekp(0);
    io.write(reinterpret_cast<const char*>(h), 64);
}

}  // namespace

TEST_CASE("warmrec --warm-snap-io: buffered and direct write the same bytes; random draws per snapshot", "[node][warmrec]") {
    TempDb tmp{"wr_snapio"};
    auto db = open_db(tmp);
    fill(*db, 4, 0);
    const auto file_bytes = [](const std::filesystem::path& f) {
        std::ifstream in{f, std::ios::binary};
        return std::vector<uint8_t>{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    };
    const auto dump_once = [&](const std::filesystem::path& dir, SnapIo io) {
        auto c = cfg_at(dir);
        c.snap_io = io;
        WarmRecorder r{*db, c};
        r.start(false);
        read_keys(*db, 3, 0, 1);
        const auto d = r.dump();
        REQUIRE(d.ok);
        const auto bytes = file_bytes(dir / "keys.wrec");
        r.stop();
        return std::pair{d, bytes};
    };
    SECTION("buffered and direct: the same bytes, the mode in the Dump") {
        TempDir b_dir, d_dir;
        const auto [b, bb] = dump_once(b_dir.path, SnapIo::kBuffered);
        const auto [d, bd] = dump_once(d_dir.path, SnapIo::kDirect);
        CHECK(b.io == SnapIo::kBuffered);
        CHECK(d.io == SnapIo::kDirect);
        CHECK(bb == bd);
        CHECK(bb.size() == b.bytes);
        CHECK(bb.size() == d.bytes);
        for (const auto* dir : {&b_dir.path, &d_dir.path}) {  // both load back
            WarmRecorder r{*db, cfg_at(*dir)};
            const auto l = r.start(false);
            CHECK(l.ok);
            CHECK(l.keys == 3);
            (void)r.stop();
        }
    }
    SECTION("random: one draw per snapshot, its own coin") {
        TempDir dir;
        auto c = cfg_at(dir.path);
        c.snap_io = SnapIo::kRandom;
        WarmRecorder r{*db, c};
        r.start(false);
        read_keys(*db, 1, 0, 1);
        bool seen_buffered = false, seen_direct = false;
        for (uint64_t i = 0; i < 8; ++i) {
            const auto d = r.dump();
            REQUIRE(d.ok);
            CHECK(d.seq == i);
            CHECK(d.io == (warm_snap_io_arm(i) ? SnapIo::kDirect : SnapIo::kBuffered));
            if (d.io == SnapIo::kDirect) seen_direct = true;
            else seen_buffered = true;
        }
        CHECK(seen_buffered);
        CHECK(seen_direct);
        (void)r.stop();
    }
    SECTION("names") {
        CHECK(snap_io_from_name("buffered") == SnapIo::kBuffered);
        CHECK(snap_io_from_name("direct") == SnapIo::kDirect);
        CHECK(snap_io_from_name("random") == SnapIo::kRandom);
        CHECK(!snap_io_from_name("Buffered"));
        CHECK(!snap_io_from_name(""));
        CHECK(std::string{snap_io_name(SnapIo::kDirect)} == "direct");
        CHECK(std::string{snap_io_name(SnapIo::kRandom)} == "random");
    }
}

TEST_CASE("warmrec a snapshot killed mid-write leaves the previous good record", "[node][warmrec]") {
    TempDb tmp{"wr_snapkill"};
    auto db = open_db(tmp);
    fill(*db, 3, 0);
    TempDir dir;
    auto c = cfg_at(dir.path);
    c.snap_io = SnapIo::kDirect;
    {
        WarmRecorder r{*db, c};
        r.start(false);
        read_keys(*db, 3, 0, 1);
        const auto d = r.dump();
        REQUIRE(d.ok);
        CHECK(d.io == SnapIo::kDirect);
    }  // the destructor's stop dumps again: the final name holds a whole record
    const auto f = dir.path / "keys.wrec";
    const auto good = [&] {
        std::ifstream in{f, std::ios::binary};
        return std::vector<uint8_t>{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    }();
    CHECK(good.size() == 64 + 3 * 64);
    {  // a kill mid-snapshot: a torn .tmp beside the untouched record
        std::ofstream t{dir.path / "keys.wrec.tmp", std::ios::binary | std::ios::trunc};
        const std::string torn(good.size() / 2, 'x');
        t.write(torn.data(), static_cast<std::streamsize>(torn.size()));
    }
    {
        WarmRecorder r{*db, c};
        const auto l = r.start(false);
        CHECK(l.ok);
        CHECK(l.keys == 3);
        (void)r.stop();
    }
}

TEST_CASE("warmrec wsn names the last snapshot's mode on the 10 blocks after it", "[node][warmrec]") {
    TempDb tmp{"wr_wsn"};
    auto db = open_db(tmp);
    fill(*db, 2, 0);
    TempDir dir;
    for (const auto io : {SnapIo::kBuffered, SnapIo::kDirect, SnapIo::kRandom}) {
        auto c = cfg_at(dir.path);
        c.snap_io = io;
        WarmRecorder r{*db, c};
        r.start(false);
        read_keys(*db, 2, 0, 1);
        r.set_height(100);
        CHECK(r.json().find("\"wsn\"") == std::string::npos);  // no snapshot yet
        const auto d = r.dump();
        REQUIRE(d.ok);
        for (uint64_t h = 101; h <= 100 + kWarmSnapIoSpan; ++h) {
            r.set_height(h);
            const std::string j = r.json();
            const bool want = io != SnapIo::kBuffered;
            CHECK((j.find("\"wsn\"") != std::string::npos) == want);
            if (want) CHECK(j.find(std::string{"\"wsn\":\""} + snap_io_name(d.io) + "\"") != std::string::npos);
        }
        r.set_height(100 + kWarmSnapIoSpan + 1);
        CHECK(r.json().find("\"wsn\"") == std::string::npos);
        // each later snapshot publishes its own mode and window together (random: direct at seq 2)
        for (const uint64_t at : {uint64_t{300}, uint64_t{400}}) {
            r.set_height(at);
            const auto dn = r.dump();
            REQUIRE(dn.ok);
            for (uint64_t h = at + 1; h <= at + kWarmSnapIoSpan; ++h) {
                r.set_height(h);
                const std::string j = r.json();
                const bool want = io != SnapIo::kBuffered;
                CHECK((j.find("\"wsn\"") != std::string::npos) == want);
                if (want) CHECK(j.find(std::string{"\"wsn\":\""} + snap_io_name(dn.io) + "\"") != std::string::npos);
            }
            r.set_height(at + kWarmSnapIoSpan + 1);
            CHECK(r.json().find("\"wsn\"") == std::string::npos);
        }
        (void)r.stop();
    }
}

TEST_CASE("warmrec a failed direct write retries that snapshot buffered", "[node][warmrec]") {
    TempDb tmp{"wr_snapiofail"};
    auto db = open_db(tmp);
    fill(*db, 100, 0);  // > 4096 B of records, so the aligned body writes and the forced failure lands on one
    TempDir dir;
    auto c = cfg_at(dir.path);
    c.snap_io = SnapIo::kDirect;
    c.snap_direct_fail_at = 0;  // the first chunk's write fails (ENOSPC)
    WarmRecorder r{*db, c};
    r.start(false);
    read_keys(*db, 100, 0, 1);
    r.set_height(200);
    const auto d = r.dump();
    REQUIRE(d.ok);  // the snapshot still lands, buffered
    CHECK(d.io == SnapIo::kBuffered);  // the mode actually used
    r.set_height(201);
    const std::string j = r.json();
    CHECK(j.find("\"wsn\":\"buffered\"") != std::string::npos);
    CHECK(j.find("\"wsfb\":1") != std::string::npos);
    c.snap_direct_fail_at = -1;
    WarmRecorder r2{*db, c};  // a whole record: every key loads back
    const auto l = r2.start(false);
    CHECK(l.ok);
    CHECK(l.keys == 100);
    (void)r2.stop();
}

TEST_CASE("warmrec records backend reads, cache hits too, and ranks by decayed score", "[node][warmrec]") {
    TempDb tmp{"wr_rank"};
    TempDir dir;
    auto db = open_db(tmp);
    fill(*db, 4, 4);
    WarmRecorder r{*db, cfg_at(dir.path)};
    REQUIRE(!r.start(false).ok);  // no record yet
    FlatCache fc{size_t{16} << 20};
    fc.bind(0, evmc::bytes32{});
    read_keys(*db, 2, 0, 3, &fc);  // the 2nd and 3rd reads are cache hits
    read_keys(*db, 0, 4, 1);
    r.drain();
    CHECK(r.size() == 6);
    const auto a1 = WarmKey::account(addr(1));
    const auto s1 = WarmKey::slot(addr(1), word(1));
    CHECK(r.score_of(a1) == 3.0);
    CHECK(r.score_of(s1) == 1.0);
    CHECK(r.score_of(WarmKey::account(addr(3))) == 0.0);
    r.set_height(10);  // one half-life
    CHECK(r.score_of(a1) == 1.5);
    read_keys(*db, 1, 0, 1);
    r.drain();
    CHECK(r.score_of(a1) == 2.5);
    const auto d = r.stop();
    REQUIRE(d.ok);
    CHECK(d.keys == 6);
    CHECK(g_warm_rec.load() == nullptr);
    read_keys(*db, 4, 0, 1);  // hook gone: nothing recorded, nothing crashes
    CHECK(r.size() == 6);
}

TEST_CASE("warmrec snapshot ahead of the head: used within --warm-record-ahead-max, refused beyond; the dump tags the store's head", "[node][warmrec]") {
    Rig rig{"wr_ahead"};
    TempDir dir;
    {
        WarmRecorder r{*rig.db, cfg_at(dir.path)};
        r.start(false);
        r.set_height(50);  // executed far ahead of what landed
        read_keys(*rig.db, 2, 0, 1);
        const auto d = r.stop();
        REQUIRE(d.ok);
        CHECK(d.head == rig.db_head());  // the store's meta head, not the executed height
    }
    {
        WarmRecorder r{*rig.db, cfg_at(dir.path)};
        const auto l = r.start(false);
        CHECK(l.ok);
        CHECK(l.planned == 2);
        r.stop();
    }
    const auto f = dir.path / "keys.wrec";
    const uint64_t h = rig.db_head();
    const auto saved = dir.path / "keys.saved";
    std::filesystem::copy_file(f, saved);
    const auto at_head = [&](uint64_t head) {  // the saved record (a stop rewrites the file), retagged
        std::filesystem::copy_file(saved, f, std::filesystem::copy_options::overwrite_existing);
        set_file_head(f, head);
    };
    const auto ahead_cfg = [&](uint64_t max) {
        auto c = cfg_at(dir.path);
        c.record_ahead_max = max;
        return c;
    };
    SECTION("within the bound: used, keys only") {
        for (const uint64_t ahead : {uint64_t{1}, kWarmRecordAheadMax}) {
            at_head(h + ahead);
            const auto rec = read_warm_record(f, h, SIZE_MAX, kWarmRecordAheadMax);
            REQUIRE(rec.ok);
            CHECK(rec.ahead == ahead);
            CHECK(rec.rows.size() == 2);
            WarmRecorder r{*rig.db, ahead_cfg(kWarmRecordAheadMax)};
            const auto l = r.start(false);
            CHECK(l.ok);
            CHECK(l.head == h + ahead);
            CHECK(l.planned == 2);
            CHECK(r.size() == 2);
        }
    }
    SECTION("beyond the bound, or bound 0: refused") {
        for (const auto& [ahead, max] : {std::pair<uint64_t, uint64_t>{kWarmRecordAheadMax + 1, kWarmRecordAheadMax},
                                         {1, 0}}) {
            at_head(h + ahead);
            const auto rec = read_warm_record(f, h, SIZE_MAX, max);
            CHECK(!rec.ok);
            CHECK(rec.rows.empty());
            WarmRecorder r{*rig.db, ahead_cfg(max)};
            const auto l = r.start(false);
            CHECK(!l.ok);
            CHECK(l.why.find("ahead of store head") != std::string::npos);
            CHECK(l.planned == 0);
            CHECK(r.rewarm_some(SIZE_MAX) == 0);
            CHECK(r.size() == 0);  // nothing seeded from it either
        }
    }
    SECTION("not ahead: ahead == 0") {
        at_head(h);
        const auto rec = read_warm_record(f, h + 5);
        REQUIRE(rec.ok);
        CHECK(rec.ahead == 0);
    }
}

TEST_CASE("warmrec a missing, truncated or corrupt record starts empty", "[node][warmrec]") {
    TempDb tmp{"wr_bad"};
    TempDir dir;
    auto db = open_db(tmp);
    fill(*db, 4, 0);
    const auto f = dir.path / "keys.wrec";
    const auto record = [&] {
        WarmRecorder r{*db, cfg_at(dir.path)};
        r.start(false);
        read_keys(*db, 4, 0, 1);
        REQUIRE(r.stop().ok);
        return std::filesystem::file_size(f);
    };
    const auto size = record();
    CHECK(size == 64 + 4 * 64);
    {
        std::fstream io{f, std::ios::in | std::ios::out | std::ios::binary};
        io.seekp(static_cast<std::streamoff>(size - 3));
        io.put('\x55');
    }
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        const auto l = r.start(false);
        CHECK(!l.ok);
        CHECK(l.why == "bad payload");
        CHECK(r.size() == 0);
    }
    record();
    std::filesystem::resize_file(f, size - 64);
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        CHECK(!r.start(false).ok);
        CHECK(r.size() == 0);
    }
    std::filesystem::remove(f);
    WarmRecorder r{*db, cfg_at(dir.path)};
    CHECK(r.start(false).why == "no record");
}

TEST_CASE("warmrec the rewarm plan respects the byte budget, hottest first; auto = cgroup limit / 4", "[node][warmrec]") {
    TempDb tmp{"wr_budget"};
    TempDir dir;
    auto db = open_db(tmp);
    fill(*db, 40, 0);
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        r.start(false);
        read_keys(*db, 40, 0, 1);
        read_keys(*db, 5, 0, 4);  // addr 1..5 are the hottest
        warm_note_code(word(99), 3 * 4096 + 1);  // 16 KiB of code, the hottest of all
        for (int i = 0; i < 9; ++i) warm_note_code(word(99), 3 * 4096 + 1);
        WarmRecorder::flush_this_thread();
        REQUIRE(r.stop().ok);
    }
    {
        WarmRecorder r{*db, cfg_at(dir.path, 10 * WarmRecorder::kKeyBytes)};
        const auto l = r.start(false);
        REQUIRE(l.ok);
        CHECK(l.keys == 41);
        CHECK(l.planned_bytes <= 10 * WarmRecorder::kKeyBytes);
        CHECK(l.planned == 7);  // the code (4 pages) + 6 accounts
        CHECK(r.rewarm_some(SIZE_MAX) == 7);
        const auto s = r.stats();
        CHECK(s.done == 7);
        CHECK(s.done_bytes == l.planned_bytes);
        // The hit share: the hottest accounts are planned (and read), a cold one is not.
        r.miss(WarmKey::account(addr(1)));
        r.miss(WarmKey::account(addr(40)));
        const std::string j = r.json();
        CHECK(j.find("\"rd\":2,\"rec\":1,\"warm\":1") != std::string::npos);
        CHECK(j.find("\"pct\":100.0") != std::string::npos);
        CHECK(r.json().find("\"rd\":0,") != std::string::npos);  // per line
    }
    // Auto: a 16 GiB and a 32 GiB cgroup on a 192 GiB machine.
    for (const uint64_t gib : {16ull, 32ull}) {
        TempDir root;
        std::filesystem::create_directories(root.path / "proc/self");
        std::filesystem::create_directories(root.path / "sys/fs/cgroup/t");
        std::ofstream{root.path / "proc/meminfo"} << "MemTotal:       201326592 kB\n";
        std::ofstream{root.path / "proc/self/cgroup"} << "0::/t\n";
        std::ofstream{root.path / "sys/fs/cgroup/t/memory.max"} << (gib << 30) << "\n";
        auto c = cfg_at(dir.path, 0);
        c.mem_root = root.path.string();
        WarmRecorder r{*db, c};
        CHECK(r.budget() == (gib << 30) / 4);
    }
}

TEST_CASE("warmrec rewarm yields while a payload or a pool round runs", "[node][warmrec]") {
    TempDb tmp{"wr_yield"};
    TempDir dir;
    auto db = open_db(tmp);
    fill(*db, 200, 0);
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        r.start(false);
        read_keys(*db, 200, 0, 1);
        REQUIRE(r.stop().ok);
    }
    std::atomic<bool> busy{true}, pool{false};
    WarmRecorder r{*db, cfg_at(dir.path), &busy, &pool};
    REQUIRE(r.start(true).planned == 200);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(r.stats().done == 0);
    CHECK(r.stats().yields >= 1);
    pool = true;  // payload answered, a pool round runs
    busy = false;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    CHECK(r.stats().done == 0);
    pool = false;
    const auto t0 = std::chrono::steady_clock::now();
    while (r.stats().done < 200 && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10))
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    CHECK(r.stats().done == 200);
    CHECK(r.stats().rewarm_ms > 0);
}

TEST_CASE("warmrec rewarm fills no in-process cache: values come from the store at its head", "[node][warmrec]") {
    TempDb tmp{"wr_nocache"};
    TempDir dir;
    auto db = open_db(tmp);
    fill(*db, 4, 8);
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        r.start(false);
        read_keys(*db, 4, 8, 1);
        REQUIRE(r.stop().ok);
    }
    {  // the store moves on after the snapshot: every recorded slot gets a new value
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (int i = 1; i <= 8; ++i) REQUIRE(db->put_storage(*w, addr(1), word(static_cast<uint64_t>(i)), word(9)));
        REQUIRE(w->commit().has_value());
    }
    FlatCache fc{size_t{16} << 20};
    fc.bind(0, evmc::bytes32{});
    WarmRecorder r{*db, cfg_at(dir.path)};
    REQUIRE(r.start(false).planned == 12);
    CHECK(r.rewarm_some(SIZE_MAX) == 12);
    auto rt = db->begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{*db, *rt};
    be.set_flat_cache(fc.reader());
    for (int i = 1; i <= 8; ++i) {
        evmc::bytes32 v;
        REQUIRE(be.get_storage(addr(1), word(static_cast<uint64_t>(i)), v));
        CHECK(v == word(9));
    }
    CHECK(be.read_stats().slots == 8);  // all misses: the rewarm put nothing in the cache
    CHECK(be.read_stats().slot_hits == 0);
}

TEST_CASE("warmrec a stale record rewarming during execution never changes a block's result", "[node][warmrec]") {
    const auto blocks = common_chain();
    Reference ref{blocks};
    Rig rig{"wr_stale"};
    TempDir dir;
    {
        WarmRecorder r{*rig.db, cfg_at(dir.path)};
        r.start(false);
        for (uint64_t i = 1; i <= 64; ++i) {  // live and absent keys, at a head the chain will move past
            warm_note_account(addr(i));
            warm_note_slot(addr(1), word(i));
            warm_note_code(word(1000 + i), 100);
        }
        WarmRecorder::flush_this_thread();
        REQUIRE(r.stop().ok);
    }
    WarmRecorder r{*rig.db, cfg_at(dir.path)};  // no busy flags: it reads right through the blocks
    REQUIRE(r.start(true).planned == 192);
    feed(rig, blocks);
    rig.settle();
    CHECK(rig.head().hash == ref.node.head().hash);
    CHECK(rig.head().state_root == ref.node.head().state_root);
    for (const auto& b : blocks) CHECK(rig.header(b.header.number).state_root == b.header.state_root);
    const auto d = r.stop();
    REQUIRE(d.ok);
    CHECK(d.head == rig.db_head());
}

TEST_CASE("warmrec flag: no recorder and no VALID object unless --warm-record", "[node][warmrec]") {
    TempDb tmp{"wr_flag"};
    TempDir dir;
    auto db = open_db(tmp);
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    {
        BlockPipeline off{*db, pc};
        CHECK(off.warm_rec_for_test() == nullptr);
        CHECK(off.warmrec_json().empty());
    }
    pc.warm_record = dir.path.string();
    {
        BlockPipeline on{*db, pc};
        REQUIRE(on.warm_rec_for_test() != nullptr);
        CHECK(g_warm_rec.load() == on.warm_rec_for_test());
        CHECK(on.warmrec_json().find(",\"warmrec\":{\"pct\":") == 0);
    }
    CHECK(g_warm_rec.load() == nullptr);
    CHECK(std::filesystem::exists(dir.path / "keys.wrec"));  // dumped at the clean stop
}

TEST_CASE("warmrec stop and destroy while other threads note and miss is safe", "[node][warmrec]") {
    TempDb tmp{"wr_race"};
    TempDir dir;
    auto db = open_db(tmp);
    std::atomic<bool> go{true};
    constexpr int kThreads = 8;
    std::vector<std::thread> note;
    for (int t = 0; t < kThreads; ++t) {
        note.emplace_back([&, t] {
            for (uint64_t i = 0; go.load(std::memory_order_relaxed); ++i) {
                const auto a = addr(static_cast<uint64_t>(t) * 4096 + (i & 4095) + 1);
                warm_note_account(a);
                warm_note_slot(addr(1), word(i));
                warm_note_code(word(i + 1), 64);
                warm_miss(WarmKey::account(a));
                if ((i & 255) == 0) WarmRecorder::flush_this_thread();
            }
            WarmRecorder::flush_this_thread();  // the thread-exit flush races the same way
        });
    }
    for (int round = 0; round < 50; ++round) {
        auto r = std::make_unique<WarmRecorder>(*db, cfg_at(dir.path));
        r->start(false);
        std::this_thread::yield();
        (void)r->stop();
        r.reset();  // destroy while the note threads still run
    }
    go.store(false, std::memory_order_relaxed);
    for (auto& th : note) th.join();
    CHECK(g_warm_rec.load() == nullptr);
}

TEST_CASE("warmrec misses reach the meters at the batched flush", "[node][warmrec]") {
    TempDb tmp{"wr_missflush"};
    TempDir dir;
    auto db = open_db(tmp);
    fill(*db, 40, 0);
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        r.start(false);
        read_keys(*db, 40, 0, 1);  // plan: addr 1..40 are hit_ members
        REQUIRE(r.stop().ok);
    }
    WarmRecorder r{*db, cfg_at(dir.path)};
    REQUIRE(r.start(false).ok);
    for (int i = 0; i < 5; ++i) warm_miss(WarmKey::account(addr(1)));   // planned
    warm_miss(WarmKey::account(addr(99)));                             // not planned
    CHECK(r.json().find("\"rd\":0,") != std::string::npos);  // batched: nothing counted yet
    WarmRecorder::flush_this_thread();
    CHECK(r.json().find("\"rd\":6,\"rec\":5,\"warm\":0") != std::string::npos);
    CHECK(r.json().find("\"rd\":0,") != std::string::npos);  // per line, reset by json()
    (void)r.stop();
}

TEST_CASE("absent filter: the pipeline stops while rewarm threads probe it", "[absent][pipeline]") {
    TempDb tmp{"wr_absent_stop"};
    TempDir dir;
    auto db = open_db(tmp);
    {  // head 1 with a canonical hash: the persist below loads ready
        BlockWriteSet ws{};
        ws.number = 1;
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
    }
    constexpr int kKeys = 20000;
    fill(*db, kKeys, kKeys);
    {
        WarmRecorder r{*db, cfg_at(dir.path)};
        r.start(false);
        read_keys(*db, kKeys, kKeys, 1);
        REQUIRE(r.stop().ok);
    }
    {
        AbsenceFilter f{AbsenceFilter::Mode::kOn};
        REQUIRE(f.begin_build(*db));
        while (!f.scan_done()) (void)f.build_step(*db);
        f.finish_build();
        auto t = db->begin_read();
        REQUIRE(t.has_value());
        const Meta m = db->get_meta(*t);
        t->abort();
        REQUIRE(f.save(db->absent_filter_path(), m.head, m.head_hash));
    }
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    pc.absent_filter = AbsenceFilter::Mode::kOn;
    pc.warm_record = dir.path.string();
    pc.warm_record_threads = 4;
    pc.warm_record_snapshot_s = 0;
    for (int round = 0; round < 3; ++round) {
        BlockPipeline p{*db, pc};  // the rewarm reads start here and run into the dtor
        REQUIRE(p.absent_for_test() != nullptr);
        CHECK(p.absent_for_test()->state() == AbsenceFilter::State::kReady);
    }
    CHECK(db->absent_filter() == nullptr);
    CHECK(std::filesystem::exists(db->absent_filter_path()));
}

#endif  // HOST_EXEC
