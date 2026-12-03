// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// hot_contracts.hpp: the scorer's cuts (rank rows x traffic, decay, top-frac,
// GiB budget, rewarm) on an injected clock, and the warmer walking exactly the
// picked contract's rows until a payload sets busy at a batch edge.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/hot_contracts.hpp>
#include <zilk_core/node/host_db.hpp>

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
TEST_CASE("hotwarm counts warmed and touched pages and prunes the untouched", "[node][hotwarm]") {
    TempDb tmp{"pages"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 20000;
    fill_rows(*db, a, kRows);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);

    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, /*start_thread=*/false, track.get(), HotPageOpts{.report_s = 1, .prune_s = 1}};
    REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));

    // execution reads one slot through HostDb: its leaf page counts as touched
    g_page_track.store(track.get());
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        evmc::bytes32 slot{};
        slot.bytes[31] = 7;
        CHECK(db->get_storage(*rt, a, slot).has_value());
    }
    g_page_track.store(nullptr);

    const double later = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count() + 10;
    REQUIRE(w.report(later));
    const auto s = w.stats();
    CHECK(s.touched == 1);    // one read, one leaf page
    CHECK(s.pages == 1);      // pruned down to the page execution used
    CHECK(s.pruned > 10);     // 20000 rows span many leaf pages
    CHECK(w.json().find("\"pruned_mib\":") != std::string::npos);
    busy = true;              // a payload in flight: the report steps aside
    CHECK(w.report(later) == true);  // one page left: nothing to poll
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
