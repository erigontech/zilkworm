// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// hot_contracts.hpp: the scorer's cuts (rank rows x traffic, decay, top-frac,
// GiB budget, rewarm) on an injected clock, and the warmer walking exactly the
// picked contract's rows until a payload sets busy at a batch edge.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <map>
#include <set>
#include <sys/mman.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/hot_contracts.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/slot_track.hpp>

using namespace zilkworm::host;

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        // the pid too: ctest runs each case as its own process, in parallel
        path = std::filesystem::temp_directory_path() /
               ("z6m_hotwarm_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" +
                std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    std::unique_ptr<HostDb> open() const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 8;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

evmc::address addr_at(int i) {
    evmc::address a{};
    a.bytes[19] = static_cast<uint8_t>(i);
    return a;
}

//! `n` storage rows of one address: one write txn, n distinct slots.
void fill_rows(HostDb& db, const evmc::address& a, int n) {
    auto txn = db.begin_write();
    REQUIRE(txn.has_value());
    for (int i = 1; i <= n; ++i) {  // slot 0 with value 0 is a delete, not a row
        evmc::bytes32 slot{}, value{};
        slot.bytes[30] = static_cast<uint8_t>(i >> 8);
        slot.bytes[31] = static_cast<uint8_t>(i);
        value = slot;
        REQUIRE(db.put_storage(*txn, a, slot, value));
    }
    REQUIRE(txn->commit().has_value());
}

//! splitmix64: the keccak-uniform slots of a mapping, deterministic.
uint64_t mix(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

//! The i-th hashed slot (its first two bytes spread over the 65536 buckets).
evmc::bytes32 hashed_slot(uint64_t i) {
    evmc::bytes32 s{};
    for (int w = 0; w < 4; ++w) {
        const uint64_t x = mix(i * 4 + static_cast<uint64_t>(w));
        for (int b = 0; b < 8; ++b) s.bytes[w * 8 + b] = static_cast<uint8_t>(x >> (56 - 8 * b));
    }
    return s;
}

//! `n` rows of one address at hashed slots 0..n-1, value 1.
void fill_hashed(HostDb& db, const evmc::address& a, int n) {
    auto txn = db.begin_write();
    REQUIRE(txn.has_value());
    evmc::bytes32 one{};
    one.bytes[31] = 1;
    for (int i = 0; i < n; ++i) REQUIRE(db.put_storage(*txn, a, hashed_slot(static_cast<uint64_t>(i)), one));
    REQUIRE(txn->commit().has_value());
}

//! Scorer over an injectable clock: the test moves `t` itself.
HotContracts::Config cfg(double top_frac, uint64_t budget, uint64_t rewarm_s = 1800) {
    return HotContracts::Config{.halflife_s = 600, .top_frac = top_frac, .budget_bytes = budget,
                                .rewarm_s = rewarm_s};
}

}  // namespace

TEST_CASE("hotwarm scorer ranks rows x traffic, decays, and cuts by top-frac, budget and rewarm",
          "[node][hotwarm]") {
    TempDb tmp{"scorer"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0), b = addr_at(1), c = addr_at(2), d = addr_at(3),
                        e = addr_at(4);
    constexpr int kRowsA = 5000, kRowsB = 1000, kRowsSmall = 100;
    fill_rows(*db, a, kRowsA);
    fill_rows(*db, b, kRowsB);
    for (const evmc::address x : {c, d, e}) fill_rows(*db, x, kRowsSmall);

    double t = 1000.0;
    const HotContracts::Clock clock = [&t] { return t; };
    const double kBudget = static_cast<double>(kRowsA) * HotContracts::kRowBytes;

    SECTION("rank: rows x traffic puts 5000x1 before 1000x2") {
        HotContracts s{*db, cfg(1.0, 1ull << 40), clock};
        s.note_tx(a);
        s.note_tx(b);
        s.note_tx(b);
        const auto picks = s.pick();
        REQUIRE(picks.size() == 2);
        CHECK(picks[0].addr == a);
        CHECK(picks[0].rows == kRowsA);
        CHECK(picks[1].addr == b);
        CHECK(picks[1].rows == kRowsB);

        // decay: one halflife later the traffic of a is halved
        t += 600.0;
        const double half = s.traffic_of(a);
        CHECK((half > 0.499 && half < 0.501));

        // prune: ~8 half-lives later both are below kPruneTraffic and forgotten
        t += 600.0 * 8.0;
        CHECK(s.traffic_of(a) < HotContracts::kPruneTraffic);
        CHECK(s.pick().empty());
    }

    SECTION("top-frac: only the busiest share is considered, however small its rows") {
        HotContracts s{*db, cfg(0.2, 1ull << 40), clock};
        s.note_tx(a);
        s.note_tx(b);
        s.note_tx(c);
        s.note_tx(d);
        for (int i = 0; i < 5; ++i) s.note_tx(e);  // busiest, but the smallest rows
        const auto picks = s.pick();
        REQUIRE(picks.size() == 1);
        CHECK(picks[0].addr == e);
        CHECK(picks[0].rows == kRowsSmall);
    }

    SECTION("budget: 1.01 x the winner's estimate fits it and refuses the second") {
        HotContracts s{*db, cfg(1.0, static_cast<uint64_t>(kBudget * 1.01)), clock};
        s.note_tx(a);
        s.note_tx(a);
        s.note_tx(b);
        const auto picks = s.pick();
        REQUIRE(picks.size() == 1);
        CHECK(picks[0].addr == a);
    }

    SECTION("rewarm: a walk just finished is skipped until rewarm_s passes") {
        HotContracts s{*db, cfg(1.0, 1ull << 40), clock};
        s.note_tx(a);
        REQUIRE(s.pick().size() == 1);
        s.mark_warmed(a, kRowsA);
        CHECK(s.pick().empty());
        t += 1800.0;
        const auto again = s.pick();
        REQUIRE(again.size() == 1);
        CHECK(again[0].addr == a);
    }

    SECTION("busy: pick returns nothing, and counts no rows") {
        HotContracts s{*db, cfg(1.0, 1ull << 40), clock};
        s.note_tx(a);
        std::atomic<bool> busy{false};
        REQUIRE(s.pick(&busy).size() == 1);
        busy = true;
        CHECK(s.pick(&busy).empty());
        CHECK(s.pick().size() == 1);  // no busy flag: the same map still picks
        CHECK(s.traffic_of(a) > 0.0);  // nothing was pruned by the refused pick
    }
}

TEST_CASE("hotwarm warmer walks the picked contract only, and stops at a batch edge on busy",
          "[node][hotwarm]") {
    TempDb tmp{"warm"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0), b = addr_at(1);
    constexpr int kRows = 5000;
    fill_rows(*db, a, kRows);
    fill_rows(*db, b, 700);

    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40), HotContracts::Clock{[&t] { return t; }});
    for (int i = 0; i < 10; ++i) scorer->note_tx(a);  // a outranks b, so a is walked first
    scorer->note_tx(b);

    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, /*start_thread=*/false};

    SECTION("busy at the entry: nothing is picked or walked") {
        busy = true;
        CHECK(w.warm_one() == 0);
        CHECK(w.stats().rows == 0);
        CHECK(w.stats().picked == 0);
    }

    SECTION("busy at a batch edge aborts the walk; clearing it finishes the same contract") {
        // batch_rows = 4096, so the first edge is at 4096 of the 5000 rows
        w.on_progress_for_test = [&busy](uint64_t rows) {
            if (rows >= 4096) busy = true;
        };
        CHECK(w.warm_one() == 0);
        auto s = w.stats();
        CHECK(s.rows == 4096);
        CHECK(s.done == 0);
        CHECK(s.picked == 2);  // both were candidates; only the front one is walked

        busy = false;
        w.on_progress_for_test = {};
        CHECK(w.warm_one() == kRows);  // only a's rows: 5000, not a's + b's 5700
        s = w.stats();
        CHECK(s.rows == kRows);  // the resume walks only what is left: 4096 + 904
        CHECK(s.done == 1);
        CHECK(s.warming == "-");
    }

    SECTION("one finished walk counts exactly the picked contract's rows") {
        CHECK(w.warm_one() == kRows);
        const auto s = w.stats();
        CHECK(s.rows == kRows);
        CHECK(s.done == 1);
        CHECK(w.json().find("\"hotwarm\":{\"picked\":2,\"warming\":\"-\"") != std::string::npos);
    }
}

TEST_CASE("hotwarm resumes a stopped walk: 10000 rows over 3 segments, each row once",
          "[node][hotwarm]") {
    TempDb tmp{"resume"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 10000;
    fill_rows(*db, a, kRows);

    double t = 1000.0;
    // rewarm_s 0: mark_warmed must not hide the contract from the next pick
    auto scorer = std::make_shared<HotContracts>(
        *db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, /*start_thread=*/false};

    // Two stops at batch edges: 4096, then 4096 more; the third walk finishes it.
    int stops = 0;
    w.on_progress_for_test = [&](uint64_t rows) {
        if (rows >= 4096 && stops < 2) {
            ++stops;
            busy = true;
        }
    };
    CHECK(w.warm_one() == 0);
    CHECK(w.stats().rows == 4096);
    CHECK(scorer->walk_of(a).have);
    busy = false;
    CHECK(w.warm_one() == 0);
    CHECK(w.stats().rows == 8192);
    busy = false;
    w.on_progress_for_test = {};
    CHECK(w.warm_one() == kRows);  // 4096 + 4096 + 1808, no row of them twice
    auto s = w.stats();
    CHECK(s.rows == kRows);
    CHECK(s.done == 1);
    CHECK(!scorer->walk_of(a).have);  // mark_warmed cleared the resume point

    CHECK(scorer->pick().size() == 1);  // mark_warmed done: the next pick starts
    CHECK(w.warm_one() == kRows);
    s = w.stats();
    CHECK(s.rows == 2 * kRows);  // a fresh walk from the first row, not a resume at the last
    CHECK(s.done == 2);
}

TEST_CASE("hotwarm drops a resume point older than rewarm_s", "[node][hotwarm]") {
    TempDb tmp{"stalepos"};
    auto db = tmp.open();
    double t = 1000.0;
    HotContracts s{*db, cfg(1.0, 1ull << 40, 600), HotContracts::Clock{[&t] { return t; }}};
    const evmc::address a = addr_at(0);
    WarmPos pos;
    pos.have = true;
    pos.rows = 4096;
    s.walk_stop(a, pos);
    t += 599.0;
    CHECK(s.walk_of(a).have);  // fresh: resumes
    s.walk_stop(a, pos);       // a later stop keeps the first stop's date
    t += 2.0;
    CHECK_FALSE(s.walk_of(a).have);  // stale: the walk starts over
}

TEST_CASE("hotwarm scorer never keeps more than kMaxEntries contracts", "[node][hotwarm]") {
    TempDb tmp{"cap"};
    auto db = tmp.open();
    double t = 1000.0;
    HotContracts s{*db, cfg(1.0, 1ull << 40), HotContracts::Clock{[&t] { return t; }}};
    const auto addr_of = [](uint64_t i) {
        evmc::address a{};
        for (int b = 0; b < 8; ++b) a.bytes[12 + b] = static_cast<uint8_t>(i >> (8 * b));
        return a;
    };
    for (uint64_t i = 0; i < HotContracts::kMaxEntries + 5; ++i) s.note_tx(addr_of(i));
    // The insert that hit the cap dropped the coldest half; five more came after it.
    CHECK(s.size_for_test() == HotContracts::kMaxEntries / 2 + 5);
    CHECK(s.size_for_test() <= HotContracts::kMaxEntries);
}

TEST_CASE("hotwarm builds no scorer and no thread unless the flag is on", "[node][hotwarm]") {
    TempDb tmp{"flag"};
    auto db = tmp.open();
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;

    {
        BlockPipeline off{*db, pc};
        CHECK(off.hotwarm_for_test() == nullptr);
        CHECK(off.hotwarm_json().empty());
    }

    pc.hot_warm = true;
    BlockPipeline on{*db, pc};
    auto* w = on.hotwarm_for_test();
    REQUIRE(w != nullptr);
    CHECK(w->live());
    CHECK(on.hotwarm_json().find("\"hotwarm\":") != std::string::npos);
}
TEST_CASE("hotwarm re-warms a walked contract from its page list, and walks again every 4th time", "[node][hotwarm]") {
    TempDb tmp{"rewarm"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 9000;
    fill_rows(*db, a, kRows);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false}, pool_round{false};
    HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{}, &pool_round};
    REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));  // the walk
    const uint64_t walked = w.stats().rows;
    for (int i = 1; i <= 3; ++i) CHECK(w.warm_one() == static_cast<uint64_t>(kRows));  // page-list re-warms
    CHECK(w.stats().rows == walked);  // no rows walked by them
    CHECK(w.warm_one() == static_cast<uint64_t>(kRows));  // the 4th re-warm walks again
    CHECK(w.stats().rows == 2 * walked);
    pool_round = true;  // a pool round runs: the warmer steps aside
    CHECK(w.warm_one() == 0);
}

TEST_CASE("hotwarm persist: the first pass after a load re-advises the page list, no rows read", "[node][hotwarm]") {
    TempDb tmp{"persist"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0), b = addr_at(1);
    constexpr int kRows = 9000;
    fill_rows(*db, a, kRows);
    fill_rows(*db, b, 700);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    scorer->note_tx(b);
    std::atomic<bool> busy{false}, pool_round{false};
    const std::string path = (std::filesystem::temp_directory_path() /
                              ("z6m_hotwarm_persist_" + std::to_string(::getpid()) + ".bin"))
                                 .string();
    {
        HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));  // a: the full walk
    }  // the destructor dumps: the file exists, b (never walked) is not in it
    REQUIRE(std::filesystem::exists(path));

    {
        HotWarm w2{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        for (int i = 1; i <= 3; ++i) {  // page-list re-warms from the loaded state
            CHECK(w2.warm_one() == static_cast<uint64_t>(kRows));
            CHECK(w2.stats().rows == 0);  // no row read by them
        }
        CHECK(w2.warm_one() == static_cast<uint64_t>(kRows));  // the 4th re-warm walks again
        CHECK(w2.stats().rows == kRows);
    }  // w2's destructor dumps the walked state again
    std::filesystem::remove(path);
}

TEST_CASE("hotwarm persist: a dump_s far in the future (a pre-reboot dump) starts cold", "[node][hotwarm]") {
    TempDb tmp{"persistepoch"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 5000;
    fill_rows(*db, a, kRows);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false}, pool_round{false};
    const std::string path = (std::filesystem::temp_directory_path() /
                              ("z6m_hotwarm_persistepoch_" + std::to_string(::getpid()) + ".bin"))
                                 .string();
    {
        HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));
    }
    // The steady clock restarts at a reboot: push the dump's dump_s far past now.
    {
        std::fstream f{path, std::ios::binary | std::ios::in | std::ios::out};
        f.seekg(40);  // the header's dump_s
        const double future = 1e12;  // ~31,700 years of uptime
        uint8_t b[8];
        std::memcpy(b, &future, 8);
        f.write(reinterpret_cast<const char*>(b), 8);
    }
    HotWarm w2{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
    CHECK(w2.warm_one() == static_cast<uint64_t>(kRows));  // the full walk: nothing was seeded
    CHECK(w2.stats().rows == kRows);
    std::filesystem::remove(path);
}

TEST_CASE("hotwarm persist: a head ahead starts cold; an old dump seeds the scorer without the page lists",
          "[node][hotwarm]") {
    TempDb tmp{"persistvalid"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 5000;
    fill_rows(*db, a, kRows);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);
    double t = 1000.0;  // the walk runs at 1000; the load phase advances it below
    // rewarm_s 1800: the seeded warmed_s (shifted by the scorer's own clock) blocks the pick
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 1800), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false}, pool_round{false};
    const std::string path = (std::filesystem::temp_directory_path() /
                              ("z6m_hotwarm_persistvalid_" + std::to_string(::getpid()) + ".bin"))
                                 .string();
    {
        HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path, .head = [] { return 100; }},
                  &pool_round};
        REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));  // the walk runs at t = 1000
    }
    t = 2801.0;  // past rewarm_s: only a SEEDED warmed_s (shifted to 2801) can block the pick now

    SECTION("a head ahead of the store's: cold, nothing seeded") {
        HotWarm w2{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path, .head = [] { return 50; }},
                   &pool_round};
        CHECK(scorer->warmed_of(a) == 1000.0);  // the load left the scorer alone
        CHECK(w2.warm_one() == static_cast<uint64_t>(kRows));  // the full walk, on the walk's old warmed_s
        CHECK(w2.stats().rows == kRows);
    }

    SECTION("a dump older than an hour: the scorer is seeded, the page lists are dropped") {
        {
            std::fstream f{path, std::ios::binary | std::ios::in | std::ios::out};
            f.seekg(64);  // the header's wall_s
            const double old = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count() -
                               7200.0;
            uint8_t b[8];
            std::memcpy(b, &old, 8);
            f.write(reinterpret_cast<const char*>(b), 8);
        }
        HotWarm w2{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        CHECK(scorer->warmed_of(a) == 2801.0);  // seeded, shifted by the scorer's clock
        CHECK(w2.warm_one() == 0);  // the seeded warmed_s blocks the pick: no walk, no advice
        CHECK(w2.stats().rows == 0);
    }
    std::filesystem::remove(path);
}

TEST_CASE("hotwarm persist: a missing, truncated or corrupt file starts from scratch", "[node][hotwarm]") {
    TempDb tmp{"persistbad"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 5000;
    fill_rows(*db, a, kRows);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false}, pool_round{false};
    const std::string path = (std::filesystem::temp_directory_path() /
                              ("z6m_hotwarm_persistbad_" + std::to_string(::getpid()) + ".bin"))
                                 .string();

    SECTION("missing file") {
        HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        CHECK(w.warm_one() == static_cast<uint64_t>(kRows));  // the full walk, as with no path
        CHECK(w.stats().rows == kRows);
    }
    SECTION("corrupt file") {
        {
            std::ofstream f{path, std::ios::binary};
            f << "not a hotwarm dump at all, just noise";
        }
        HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        CHECK(w.warm_one() == static_cast<uint64_t>(kRows));
        CHECK(w.stats().rows == kRows);
    }
    SECTION("truncated file") {
        {
            HotWarm w{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
            REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));
        }
        const auto size = std::filesystem::file_size(path);
        std::filesystem::resize_file(path, size / 2);  // the payload cut in half: the crc cannot match
        HotWarm w2{*db, scorer, &busy, -1, false, track.get(), HotPageOpts{.persist = path}, &pool_round};
        CHECK(w2.warm_one() == static_cast<uint64_t>(kRows));
        CHECK(w2.stats().rows == kRows);
    }
    std::filesystem::remove(path);
}

TEST_CASE("hotwarm slot buckets are set by get_storage hits and writes of a tracked contract only", "[node][hotwarm]") {
    TempDb tmp{"buckets"};
    auto db = tmp.open();
    const evmc::address a = addr_at(1), other = addr_at(2);
    fill_hashed(*db, a, 500);
    fill_hashed(*db, other, 500);

    SlotTrack st;
    SlotTrack::Entry* e = st.add(a);
    REQUIRE(e != nullptr);
    CHECK(st.add(a) == e);  // idempotent
    CHECK(SlotTrack::count(*e) == 0);

    CHECK(g_slot_track.load() == nullptr);  // no tracker installed: reads set nothing
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        REQUIRE(db->get_storage(*rt, a, hashed_slot(3)).has_value());
    }
    CHECK(SlotTrack::count(*e) == 0);

    g_slot_track.store(&st);
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        REQUIRE(db->get_storage(*rt, a, hashed_slot(3)).has_value());
        REQUIRE(db->get_storage(*rt, a, hashed_slot(9)).has_value());
        REQUIRE(db->get_storage(*rt, other, hashed_slot(4)).has_value());  // not tracked
    }
    const uint32_t b3 = SlotTrack::bucket_of(hashed_slot(3).bytes), b9 = SlotTrack::bucket_of(hashed_slot(9).bytes);
    CHECK(SlotTrack::test(*e, b3));
    CHECK(SlotTrack::test(*e, b9));
    CHECK(SlotTrack::count(*e) == (b3 == b9 ? 1u : 2u));  // before the miss below
    CHECK(st.find(other) == nullptr);

    {  // a miss: the seek's bucket and the bucket of the row it landed on
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const evmc::bytes32 probe = hashed_slot(100000);
        CHECK_FALSE(db->get_storage(*rt, a, probe).has_value());
        CHECK(SlotTrack::test(*e, SlotTrack::bucket_of(probe.bytes)));
        CHECK(SlotTrack::count(*e) >= 3);  // plus the landed row's bucket unless it is past the last row
    }

    {  // the writer's read-modify-write path
        auto wt = db->begin_write();
        REQUIRE(wt.has_value());
        evmc::bytes32 v{};
        v.bytes[31] = 2;
        REQUIRE(db->put_storage(*wt, a, hashed_slot(77), v));
        REQUIRE(wt->commit().has_value());
    }
    CHECK(SlotTrack::test(*e, SlotTrack::bucket_of(hashed_slot(77).bytes)));
    g_slot_track.store(nullptr);

    const auto runs = SlotTrack::runs(*e);
    uint64_t n = 0;
    for (const auto& r : runs) n += r.second - r.first + 1;
    CHECK(n == SlotTrack::count(*e));
}

TEST_CASE("hotwarm slot table finds a thousand contracts and refuses past its cap", "[node][hotwarm]") {
    SlotTrack st;
    const auto addr_of = [](uint64_t i) {
        evmc::address a{};
        const uint64_t x = mix(i);
        for (int b = 0; b < 8; ++b) a.bytes[12 + b] = static_cast<uint8_t>(x >> (8 * b));
        return a;
    };
    for (uint64_t i = 0; i < 1000; ++i) REQUIRE(st.add(addr_of(i)) != nullptr);
    for (uint64_t i = 0; i < 1000; ++i) {
        auto* e = st.find(addr_of(i));
        REQUIRE(e != nullptr);
        CHECK(e->addr == addr_of(i));
    }
    CHECK(st.find(addr_of(5000)) == nullptr);
    for (uint64_t i = 1000; i < SlotTrack::kMaxContracts; ++i) REQUIRE(st.add(addr_of(i)) != nullptr);
    CHECK(st.add(addr_of(999999)) == nullptr);
    CHECK(st.find(addr_of(SlotTrack::kMaxContracts - 1)) != nullptr);
}

namespace {

//! What a prune should decide, from an independent walk: leaf pages by whether any row on one is in a touched bucket.
struct Expect {
    std::set<uintptr_t> kept, dropped;
    uint64_t touched_rows{0}, rows{0};
};
Expect expect_of(HostDb& db, const evmc::address& a, const SlotTrack::Entry& e) {
    std::map<uintptr_t, bool> pg;
    Expect x;
    WarmOpts o;
    o.only_key.assign(a.bytes, a.bytes + 20);
    o.on_row = [&](const MDBX_val&, const MDBX_val& v) {
        const bool t = SlotTrack::test(e, SlotTrack::bucket_of(static_cast<const uint8_t*>(v.iov_base)));
        pg[reinterpret_cast<uintptr_t>(v.iov_base) & ~uintptr_t{4095}] |= t;
        ++x.rows;
        x.touched_rows += t;
    };
    REQUIRE(warm_table(db, "storage", o).has_value());
    for (const auto& [p, t] : pg) (t ? x.kept : x.dropped).insert(p);
    return x;
}

size_t resident_of(const std::set<uintptr_t>& pages) {
    size_t n = 0;
    for (const uintptr_t p : pages) {
        unsigned char v = 0;
        if (::mincore(reinterpret_cast<void*>(p), 4096, &v) == 0 && (v & 1)) ++n;
    }
    return n;
}

//! Reads `n` hashed slots through HostDb with the tracker installed: their buckets become touched.
void touch_slots(HostDb& db, SlotTrack& st, const evmc::address& a, const std::vector<uint64_t>& ids) {
    g_slot_track.store(&st);
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    bool all = true;
    for (const uint64_t i : ids) all = all && db.get_storage(*rt, a, hashed_slot(i)).has_value();
    g_slot_track.store(nullptr);  // before any failure can unwind past the tracker
    REQUIRE(all);
}

}  // namespace

namespace {

//! A warmer over `rows` hashed rows of addr_at(0) with pruning on, a test clock `tn` and the scorer re-picking at once.
struct PruneRig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    evmc::address a = addr_at(0);
    SlotTrack st;
    double t = 1000.0, tn = 100.0;
    std::shared_ptr<HotContracts> scorer;
    std::atomic<bool> busy{false};
    std::unique_ptr<PageTrack> track;
    std::unique_ptr<HotWarm> w;
    PruneRig(const char* tag, int rows, bool with_track, bool pageout = true) : tmp{tag} {
        db = tmp.open();
        fill_hashed(*db, a, rows);
        if (with_track) track = PageTrack::for_map(tmp.path.filename().string().c_str());
        scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[this] { return t; }});
        scorer->note_tx(a);
        w = std::make_unique<HotWarm>(*db, scorer, &busy, -1, false, track.get(),
                                      HotPageOpts{.report_s = 1, .prune_s = 10, .prune_pageout = pageout}, nullptr, &st);
        w->now_for_test = [this] { return tn; };
    }
    //! The first (whole) walk, then the clock moves past prune_s: the next walk judges.
    void first_walk(uint64_t rows) {
        REQUIRE(w->warm_one() == rows);
        tn += 20;
    }
};

}  // namespace

TEST_CASE("hotwarm prune keeps pages with touched rows and drops the rest", "[node][hotwarm]") {
    constexpr int kRows = 20000;
    PruneRig r{"prune", kRows, true};
    r.first_walk(kRows);
    SlotTrack::Entry* e = r.st.find(r.a);
    REQUIRE(e != nullptr);  // registered at the first warm
    touch_slots(*r.db, r.st, r.a, {3, 17, 250, 999, 12345});
    const Expect x = expect_of(*r.db, r.a, *e);
    REQUIRE(x.dropped.size() > 100);  // 20000 rows span ~400 leaf pages, 5 touched buckets
    REQUIRE(x.kept.size() >= 1);
    REQUIRE(x.kept.size() <= 5);
    ::sync();  // dirty pages cannot be paged out
    const size_t resident_before = resident_of(x.dropped);

    std::set<uintptr_t> advised;
    r.w->on_drop_for_test = [&](const std::vector<uintptr_t>& v) { advised.insert(v.begin(), v.end()); };
    r.tn = 105;  // not prune_s past the first warm: a page-list re-warm, no judging
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));
    CHECK_FALSE(r.w->pruned_for_test(r.a));
    CHECK(advised.empty());
    r.tn = 200;
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));  // the full walk that judges
    CHECK(r.w->pruned_for_test(r.a));
    // a page a txn ended on is kept whatever its rows: advised is within the dropped set, short by at most one page per txn
    for (const uintptr_t p : advised) CHECK(x.dropped.count(p) == 1);
    for (const uintptr_t p : x.kept) CHECK(advised.count(p) == 0);
    CHECK(advised.size() + 6 >= x.dropped.size());

    const size_t resident_after = resident_of(x.dropped);
    if (resident_before > 0 && resident_after < resident_before) CHECK(resident_of(x.kept) == x.kept.size());
    else WARN("MADV_PAGEOUT did not evict here (tmpfs or no swap): decided page sets checked only");

    REQUIRE(r.w->report(r.tn));
    const auto s = r.w->stats();
    CHECK(s.pruned == advised.size());  // counted when advised
    CHECK(s.pages + s.pruned == x.kept.size() + x.dropped.size());
    CHECK(s.touched == s.pages);        // exact once pruned
    CHECK(s.buckets == SlotTrack::count(*e));
    CHECK(r.w->json().find("\"buckets\":") != std::string::npos);
    CHECK_FALSE(HotPageOpts{}.prune_pageout);  // cold is the default
}

TEST_CASE("hotwarm prune does not run below kMinPruneRows or without a tracker", "[node][hotwarm]") {
    PruneRig r{"prune_small", static_cast<int>(HotWarm::kMinPruneRows) - 1, false};
    r.first_walk(HotWarm::kMinPruneRows - 1);
    CHECK(r.w->warm_one() > 0);
    CHECK_FALSE(r.w->pruned_for_test(r.a));

    PruneRig q{"prune_off", 5000, false};
    HotWarm off{*q.db, q.scorer, &q.busy, -1, false, nullptr, HotPageOpts{.prune_s = 1}};  // no SlotTrack
    off.now_for_test = [&] { return q.tn; };
    REQUIRE(off.warm_one() == 5000u);
    q.tn += 100;
    CHECK(off.warm_one() == 5000u);
    CHECK_FALSE(off.pruned_for_test(q.a));
}

TEST_CASE("hotwarm prune stops on busy at a batch edge and resumes", "[node][hotwarm]") {
    constexpr int kRows = 20000;
    PruneRig r{"prune_busy", kRows, false};
    r.first_walk(kRows);
    touch_slots(*r.db, r.st, r.a, {5, 6, 7});
    const Expect x = expect_of(*r.db, r.a, *r.st.find(r.a));
    std::set<uintptr_t> advised;
    r.w->on_drop_for_test = [&](const std::vector<uintptr_t>& v) { advised.insert(v.begin(), v.end()); };
    int edges = 0;
    r.w->on_progress_for_test = [&](uint64_t) { if (++edges == 2) r.busy = true; };
    CHECK(r.w->warm_one() == 0);  // a payload stopped it
    CHECK_FALSE(r.w->pruned_for_test(r.a));
    const size_t first_part = advised.size();
    CHECK(first_part > 0);
    r.busy = false;
    r.w->on_progress_for_test = nullptr;
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));  // resumes the same walk
    CHECK(r.w->pruned_for_test(r.a));
    for (const uintptr_t p : x.kept) CHECK(advised.count(p) == 0);  // a stop never drops a touched page
    for (const uintptr_t p : advised) CHECK(x.dropped.count(p) == 1);
    CHECK(advised.size() > first_part);
    CHECK(advised.size() + 8 >= x.dropped.size());  // pages at the txn edges (5) and the stop are left alone
}

TEST_CASE("hotwarm prune decides on live pages while a writer commits between batches", "[node][hotwarm]") {
    constexpr int kRows = 20000;
    PruneRig r{"prune_writer", kRows, false};
    r.first_walk(kRows);
    touch_slots(*r.db, r.st, r.a, {3, 17, 250, 999, 12345});
    std::set<uintptr_t> after_commit;
    bool committed = false;
    r.w->on_drop_for_test = [&](const std::vector<uintptr_t>& v) {
        if (committed) after_commit.insert(v.begin(), v.end());
    };
    r.w->on_progress_for_test = [&](uint64_t rows) {  // the walk's txn is closed here
        if (committed || rows < 4096) return;
        auto wt = r.db->begin_write();
        REQUIRE(wt.has_value());
        evmc::bytes32 v{};
        v.bytes[31] = 9;
        for (uint64_t i = 0; i < kRows; i += 3) REQUIRE(r.db->put_storage(*wt, r.a, hashed_slot(i), v));  // every leaf moves
        REQUIRE(wt->commit().has_value());
        committed = true;
    };
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));
    REQUIRE(committed);
    CHECK(r.w->pruned_for_test(r.a));
    // pages advised after the commit were judged in its snapshot: none holds a touched row now
    const Expect fin = expect_of(*r.db, r.a, *r.st.find(r.a));
    REQUIRE_FALSE(after_commit.empty());
    for (const uintptr_t p : after_commit) CHECK(fin.kept.count(p) == 0);
}

TEST_CASE("hotwarm a miss keeps the leaf the seek landed on", "[node][hotwarm]") {
    constexpr int kRows = 20000;
    PruneRig r{"prune_miss", kRows, false};
    r.first_walk(kRows);
    const evmc::bytes32 probe = hashed_slot(1000000);  // not a row
    // the row a GET_BOTH_RANGE lands on: the first slot >= probe, and its leaf
    uintptr_t landing_page = 0;
    evmc::bytes32 landing{};
    {
        WarmOpts o;
        o.only_key.assign(r.a.bytes, r.a.bytes + 20);
        o.on_row = [&](const MDBX_val&, const MDBX_val& v) {
            if (landing_page == 0 && std::memcmp(v.iov_base, probe.bytes, 32) >= 0) {
                landing_page = reinterpret_cast<uintptr_t>(v.iov_base) & ~uintptr_t{4095};
                std::memcpy(landing.bytes, v.iov_base, 32);
            }
        };
        REQUIRE(warm_table(*r.db, "storage", o).has_value());
    }
    REQUIRE(landing_page != 0);
    g_slot_track.store(&r.st);
    {
        auto rt = r.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK_FALSE(r.db->get_storage(*rt, r.a, probe).has_value());
    }
    g_slot_track.store(nullptr);
    const SlotTrack::Entry* e = r.st.find(r.a);
    CHECK(SlotTrack::test(*e, SlotTrack::bucket_of(probe.bytes)));    // the seek's own bucket
    CHECK(SlotTrack::test(*e, SlotTrack::bucket_of(landing.bytes)));  // and the landed row's

    std::set<uintptr_t> advised;
    r.w->on_drop_for_test = [&](const std::vector<uintptr_t>& v) { advised.insert(v.begin(), v.end()); };
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));
    CHECK(r.w->pruned_for_test(r.a));
    CHECK(advised.size() > 100);
    CHECK(advised.count(landing_page) == 0);
}

TEST_CASE("hotwarm a FlatCache hit counts as touched", "[node][hotwarm][flatcache]") {
    TempDb tmp{"flathit"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    fill_hashed(*db, a, 500);
    SlotTrack st;
    SlotTrack::Entry* e = st.add(a);
    REQUIRE(e != nullptr);
    FlatCache c{size_t{64} << 20};
    c.bind(1, evmc::bytes32{});
    const auto read = [&](uint64_t id, bool expect_present) {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(c.reader());
        evmc::bytes32 out{};
        CHECK(be.get_storage(a, hashed_slot(id), out) == expect_present);
    };
    read(5, true);   // a cold read: fills the cache, no tracker yet
    read(100000, false);
    CHECK(SlotTrack::count(*e) == 0);
    g_slot_track.store(&st);
    read(5, true);   // served by the cache: HostDb never sees it
    g_slot_track.store(nullptr);
    CHECK(SlotTrack::test(*e, SlotTrack::bucket_of(hashed_slot(5).bytes)));
    g_slot_track.store(&st);
    read(100000, false);  // a cached absence counts too
    g_slot_track.store(nullptr);
    CHECK(SlotTrack::test(*e, SlotTrack::bucket_of(hashed_slot(100000).bytes)));
}

TEST_CASE("hotwarm re-warm after a prune walks only the touched buckets", "[node][hotwarm]") {
    constexpr int kRows = 20000;
    PruneRig r{"rewarm_ranges", kRows, false};
    HotWarm& w = *r.w;
    SlotTrack& st = r.st;
    HostDb* db = r.db.get();
    const evmc::address a = r.a;
    r.first_walk(kRows);
    touch_slots(*db, st, a, {3, 17, 250, 999, 12345});
    const Expect x = expect_of(*db, a, *st.find(a));
    REQUIRE(x.touched_rows >= 5);
    REQUIRE(x.touched_rows < 100);
    REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));  // the judging walk
    REQUIRE(w.pruned_for_test(a));
    REQUIRE(w.stats().done == 2);

    const uint64_t before = w.stats().rows;
    CHECK(w.warm_one() == static_cast<uint64_t>(kRows));  // reported as the whole contract, rewarm done
    CHECK(w.stats().rows - before == x.touched_rows);     // but only the touched buckets were read
    CHECK(w.stats().done == 2);                           // no full walk again
    // a bucket touched later joins the next re-warm
    touch_slots(*db, st, a, {15000});
    const Expect y = expect_of(*db, a, *st.find(a));
    const uint64_t b2 = w.stats().rows;
    CHECK(w.warm_one() == static_cast<uint64_t>(kRows));
    CHECK(w.stats().rows - b2 == y.touched_rows);

    // many touched buckets: a payload at the first batch edge (4096 rows) stops it; the same runs continue
    std::vector<uint64_t> many;
    for (uint64_t i = 1000; i < 6000; ++i) many.push_back(i);
    touch_slots(*db, st, a, many);
    const Expect z = expect_of(*db, a, *st.find(a));
    REQUIRE(z.touched_rows > 4096);
    const uint64_t b3 = w.stats().rows;
    w.on_progress_for_test = [&](uint64_t) { r.busy = true; };
    CHECK(w.warm_one() == 0);
    CHECK(w.stats().rows - b3 == 4096);
    r.busy = false;
    w.on_progress_for_test = nullptr;
    CHECK(w.warm_one() == static_cast<uint64_t>(kRows));
    CHECK(w.stats().rows - b3 == z.touched_rows);  // each row once across the two segments
}

TEST_CASE("warm_ranges walks the runs of buckets and resumes at a batch edge", "[node][hotwarm]") {
    TempDb tmp{"ranges"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    const evmc::address other = addr_at(1);
    fill_hashed(*db, a, 5000);
    fill_hashed(*db, other, 5000);
    const std::vector<uint8_t> key(a.bytes, a.bytes + 20);
    std::vector<BucketRun> runs{{0, 1000}, {20000, 20000}, {30000, 65535}};
    uint64_t expect = 0;
    for (uint64_t i = 0; i < 5000; ++i) {
        const uint32_t b = SlotTrack::bucket_of(hashed_slot(i).bytes);
        for (const auto& r : runs) expect += (b >= r.lo && b <= r.hi);
    }
    REQUIRE(expect > 1000);

    WarmOpts o;
    RangePos pos;
    auto r = warm_ranges(*db, "storage", key, runs, pos, o);
    REQUIRE(r.has_value());
    CHECK(r->rows == expect);
    CHECK(pos.run == runs.size());

    // batches of 100 rows, stopping at every edge: the pieces add up to the same rows, none twice
    o.batch_rows = 100;
    RangePos p2;
    uint64_t total = 0;
    int stops = 0;
    while (p2.run < runs.size()) {
        const auto part = warm_ranges(*db, "storage", key, runs, p2, o, [&](const char*, uint64_t, uint64_t, double) {
            ++stops;
            return false;
        });
        REQUIRE(part.has_value());
        total += part->rows;
    }
    CHECK(total == expect);
    CHECK(stops >= static_cast<int>(expect / 100));

    pos = RangePos{};
    CHECK(warm_ranges(*db, "storage", key, {}, pos, o)->rows == 0);  // no runs, no rows
    const evmc::address none = addr_at(9);
    RangePos p3;
    CHECK(warm_ranges(*db, "storage", std::vector<uint8_t>(none.bytes, none.bytes + 20), runs, p3, WarmOpts{})->rows == 0);
}

TEST_CASE("hotwarm slot hook is off without the flag and installed and removed with it", "[node][hotwarm]") {
    TempDb tmp{"hook"};
    auto db = tmp.open();
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    CHECK(g_slot_track.load() == nullptr);
    {
        BlockPipeline off{*db, pc};
        CHECK(g_slot_track.load() == nullptr);  // flag off: the hook stays one null load
    }
    pc.hot_warm = true;
    {
        BlockPipeline warm_only{*db, pc};
        CHECK(g_slot_track.load() == nullptr);  // no prune_s: nothing needs the lookup
    }
    pc.hot_warm_prune_s = 60;
    {
        BlockPipeline on{*db, pc};
        CHECK(g_slot_track.load() != nullptr);
    }
    CHECK(g_slot_track.load() == nullptr);
}

TEST_CASE("hotwarm slot table: lookups and touches race with inserts without a lock", "[node][hotwarm]") {
    SlotTrack st;
    const auto addr_of = [](uint64_t i) {
        evmc::address a{};
        const uint64_t x = mix(i + 77);
        for (int b = 0; b < 8; ++b) a.bytes[12 + b] = static_cast<uint8_t>(x >> (8 * b));
        return a;
    };
    constexpr uint64_t kN = 1500;
    std::atomic<bool> go{true};
    std::vector<std::thread> readers;
    for (int r = 0; r < 3; ++r)
        readers.emplace_back([&, r] {
            uint64_t i = static_cast<uint64_t>(r);
            while (go.load()) {
                st.touch(addr_of(i % kN), hashed_slot(i).bytes);
                ++i;
            }
        });
    for (uint64_t i = 0; i < kN; ++i) REQUIRE(st.add(addr_of(i)) != nullptr);
    go = false;
    for (auto& t : readers) t.join();
    uint64_t seen = 0;
    for (uint64_t i = 0; i < kN; ++i) seen += SlotTrack::count(*st.find(addr_of(i)));
    CHECK(seen > 0);
}

TEST_CASE("hotwarm under pressure: halved pick budget, held contracts skipped until 4 x rewarm_s", "[node][hotwarm][pressure]") {
    TempDb tmp{"pressure_pick"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0), b = addr_at(1);
    constexpr int kRowsA = 5000, kRowsB = 1000;
    fill_rows(*db, a, kRowsA);
    fill_rows(*db, b, kRowsB);
    double t = 1000.0;
    const double budget = static_cast<double>(kRowsA + kRowsB) * HotContracts::kRowBytes;
    HotContracts s{*db, cfg(1.0, static_cast<uint64_t>(budget), 100), HotContracts::Clock{[&t] { return t; }}};
    s.note_tx(a);
    s.note_tx(b);
    CHECK(s.pick().size() == 2);                      // both fit the full budget
    const auto cut = s.pick(nullptr, 0.5);            // 3000 rows' worth: only b fits
    REQUIRE(cut.size() == 1);
    CHECK(cut[0].addr == b);
    s.hold(b);
    CHECK(s.pick().size() == 1);                      // b is held
    t += 399;
    CHECK(s.pick().size() == 1);
    t += 2;                                           // 4 x rewarm_s passed
    CHECK(s.pick().size() == 2);
}

namespace {
//! A warmer over a page-tracked contract with pruning due 10 s after its first walk, under a pressure flag.
struct PressureRig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    evmc::address a = addr_at(0);
    SlotTrack st;
    double t = 1000.0, tn = 100.0;
    std::shared_ptr<HotContracts> scorer;
    std::atomic<bool> busy{false}, pool_round{false}, pressure{false};
    std::unique_ptr<PageTrack> track;
    std::unique_ptr<HotWarm> w;
    uint64_t faults = 0, fault_step = 0;
    explicit PressureRig(const char* tag, int rows, uint64_t prune_s) : tmp{tag} {
        db = tmp.open();
        fill_hashed(*db, a, rows);
        track = PageTrack::for_map(tmp.path.filename().string().c_str());
        REQUIRE(track != nullptr);
        scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 100), HotContracts::Clock{[this] { return t; }});
        scorer->note_tx(a);
        w = std::make_unique<HotWarm>(*db, scorer, &busy, -1, false, track.get(),
                                      HotPageOpts{.report_s = 1, .prune_s = prune_s}, &pool_round, &st, &pressure);
        w->now_for_test = [this] { return tn; };
        w->majflt_for_test = [this] { return faults += fault_step; };  // each read of the counter: fault_step more
    }
};
}  // namespace

TEST_CASE("hotwarm under pressure keeps the full re-walk (it refreshes the page list) and only halves the pick budget",
          "[node][hotwarm][pressure]") {
    PressureRig r{"pressure_walk", 9000, 0};
    constexpr uint64_t kRows = 9000;
    r.pressure = true;
    REQUIRE(r.w->warm_one() == kRows);  // the first walk
    const uint64_t walked = r.w->stats().rows;
    for (int i = 1; i <= 3; ++i) {
        r.t += 101;  // past rewarm_s: due again
        CHECK(r.w->warm_one() == kRows);  // page-list re-warms
    }
    CHECK(r.w->stats().rows == walked);
    r.t += 101;
    CHECK(r.w->warm_one() == kRows);  // the 4th walks again, under pressure too
    CHECK(r.w->stats().rows == 2 * walked);
    CHECK(r.w->stats().scaled == 5);
    CHECK(r.w->stats().churn_held == 0);  // no major faults counted
}

TEST_CASE("hotwarm holds a contract whose walk under pressure major-faulted on its pages, and a due prune releases it",
          "[node][hotwarm][pressure]") {
    constexpr int kRows = 20000;
    PressureRig r{"pressure_churn", kRows, 10};
    r.pressure = true;
    REQUIRE(r.w->warm_one() == static_cast<uint64_t>(kRows));  // the first walk faults by definition: no verdict
    r.fault_step = 100000;  // a walk reads the counter twice: far more faults than listed pages
    CHECK(r.w->stats().churn_held == 0);
    for (int i = 1; i <= 3; ++i) {  // page-list re-warms
        r.t += 101;
        CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));
    }
    CHECK(r.w->stats().churn_held == 0);
    r.t += 101;  // the 4th is a full re-walk: it faulted on its pages
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));
    CHECK(r.w->stats().churn_held == 1);
    r.t += 101;  // due again, but held for 4 x rewarm_s
    CHECK(r.w->warm_one() == 0);
    CHECK(r.w->stats().picked == 0);
    // the prune comes due (prune_s past the first walk): the hold does not stand in its way
    r.tn += 20;
    CHECK(r.w->warm_one() == static_cast<uint64_t>(kRows));
    CHECK(r.w->pruned_for_test(r.a));
    // without pressure nothing is held
    PressureRig q{"pressure_calm", kRows, 0};
    q.fault_step = 100000;
    for (int i = 0; i < 5; ++i) {
        q.t += 101;
        (void)q.w->warm_one();
    }
    CHECK(q.w->stats().churn_held == 0);
}

TEST_CASE("hotwarm without pressure walks every 4th re-warm as before", "[node][hotwarm][pressure]") {
    PressureRig r{"pressure_off", 9000, 0};
    (void)r.w->warm_one();
    const uint64_t walked = r.w->stats().rows;
    for (int i = 1; i <= 3; ++i) {
        r.t += 101;
        (void)r.w->warm_one();
    }
    CHECK(r.w->stats().rows == walked);
    r.t += 101;
    (void)r.w->warm_one();
    CHECK(r.w->stats().rows == 2 * walked);
    CHECK(r.w->stats().scaled == 0);
}
