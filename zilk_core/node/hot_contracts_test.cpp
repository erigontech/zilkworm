// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// hot_contracts.hpp: the scorer's cuts (rank rows x traffic, decay, top-frac,
// GiB budget, rewarm) on an injected clock, and the warmer walking exactly the
// picked contract's rows until a payload sets busy at a batch edge.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <map>
#include <set>
#include <sys/mman.h>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/hot_contracts.hpp>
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
        CHECK_FALSE(db->get_storage(*rt, a, hashed_slot(100000)).has_value());  // a miss sets nothing
    }
    const uint32_t b3 = SlotTrack::bucket_of(hashed_slot(3).bytes), b9 = SlotTrack::bucket_of(hashed_slot(9).bytes);
    CHECK(SlotTrack::test(*e, b3));
    CHECK(SlotTrack::test(*e, b9));
    CHECK(SlotTrack::count(*e) == (b3 == b9 ? 1u : 2u));
    CHECK(st.find(other) == nullptr);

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

TEST_CASE("hotwarm prune keeps pages with touched rows and drops the rest", "[node][hotwarm]") {
    TempDb tmp{"prune"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 20000;
    fill_hashed(*db, a, kRows);
    auto track = PageTrack::for_map(tmp.path.filename().string().c_str());
    REQUIRE(track != nullptr);
    SlotTrack st;
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, false, track.get(),
              HotPageOpts{.report_s = 1, .prune_s = 1, .prune_pageout = true}, nullptr, &st};
    REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));
    SlotTrack::Entry* e = st.find(a);
    REQUIRE(e != nullptr);  // registered at the first warm

    touch_slots(*db, st, a, {3, 17, 250, 999, 12345});
    const Expect x = expect_of(*db, a, *e);
    REQUIRE(x.dropped.size() > 100);  // 20000 rows span ~400 leaf pages, 5 touched buckets
    REQUIRE(x.kept.size() >= 1);
    REQUIRE(x.kept.size() <= 5 + 1);
    ::sync();  // dirty pages cannot be paged out
    const size_t resident_before = resident_of(x.dropped);

    std::set<uintptr_t> advised;
    w.on_drop_for_test = [&](const std::vector<uintptr_t>& v) { advised.insert(v.begin(), v.end()); };
    const double now = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
    CHECK(w.prune_due(now));  // first warm is not prune_s old yet
    CHECK_FALSE(w.pruned_for_test(a));
    REQUIRE(w.prune_due(now + 10));
    CHECK(w.pruned_for_test(a));
    CHECK(advised == x.dropped);  // exactly the pages with no touched row
    for (const uintptr_t p : x.kept) CHECK(advised.count(p) == 0);

    // after MADV_PAGEOUT the dropped pages leave the cache (where the filesystem lets it), the kept ones stay
    const size_t resident_after = resident_of(x.dropped);
    if (resident_before > 0 && resident_after < resident_before) CHECK(resident_of(x.kept) == x.kept.size());
    else WARN("MADV_PAGEOUT did not evict here (tmpfs or no swap): decided page sets checked only");

    REQUIRE(w.report(now + 10));
    const auto s = w.stats();
    CHECK(s.pruned == x.dropped.size());
    CHECK(s.pages == x.kept.size());     // the page-number report holds the kept pages
    CHECK(s.touched == x.kept.size());   // exact once pruned
    CHECK(s.buckets == SlotTrack::count(*e));
    CHECK(w.json().find("\"buckets\":") != std::string::npos);
    CHECK_FALSE(HotPageOpts{}.prune_pageout);  // cold is the default
}

TEST_CASE("hotwarm prune is a no-op below kMinPruneRows and with no tracker", "[node][hotwarm]") {
    TempDb tmp{"prune_small"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    fill_hashed(*db, a, static_cast<int>(HotWarm::kMinPruneRows) - 1);
    SlotTrack st;
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, false, nullptr, HotPageOpts{.prune_s = 1}, nullptr, &st};
    REQUIRE(w.warm_one() > 0);
    CHECK(w.prune_due(1e12));
    CHECK_FALSE(w.pruned_for_test(a));
    HotWarm off{*db, scorer, &busy, -1, false, nullptr, HotPageOpts{.prune_s = 1}};  // no SlotTrack: nothing to prune by
    CHECK(off.prune_due(1e12));
}

TEST_CASE("hotwarm prune stops on busy at a batch edge and resumes", "[node][hotwarm]") {
    TempDb tmp{"prune_busy"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    fill_hashed(*db, a, 20000);
    SlotTrack st;
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, false, nullptr, HotPageOpts{.prune_s = 1}, nullptr, &st};
    REQUIRE(w.warm_one() == 20000u);
    touch_slots(*db, st, a, {5, 6, 7});
    const Expect x = expect_of(*db, a, *st.find(a));
    std::set<uintptr_t> advised;
    w.on_drop_for_test = [&](const std::vector<uintptr_t>& v) { advised.insert(v.begin(), v.end()); };
    int edges = 0;
    w.on_progress_for_test = [&](uint64_t) { if (++edges == 2) busy = true; };
    CHECK_FALSE(w.prune_due(1e12));  // a payload stopped it
    CHECK_FALSE(w.pruned_for_test(a));
    busy = false;
    w.on_progress_for_test = nullptr;
    CHECK(w.prune_due(1e12));
    CHECK(w.pruned_for_test(a));
    for (const uintptr_t p : x.kept) CHECK(advised.count(p) == 0);  // a stop never drops a touched page
    CHECK(advised == x.dropped);  // the stop lost no page: the resume decided the rest
}

TEST_CASE("hotwarm re-warm after a prune walks only the touched buckets", "[node][hotwarm]") {
    TempDb tmp{"rewarm_ranges"};
    auto db = tmp.open();
    const evmc::address a = addr_at(0);
    constexpr int kRows = 20000;
    fill_hashed(*db, a, kRows);
    SlotTrack st;
    double t = 1000.0;
    auto scorer = std::make_shared<HotContracts>(*db, cfg(1.0, 1ull << 40, 0), HotContracts::Clock{[&t] { return t; }});
    scorer->note_tx(a);
    std::atomic<bool> busy{false};
    HotWarm w{*db, scorer, &busy, -1, false, nullptr, HotPageOpts{.prune_s = 1}, nullptr, &st};
    REQUIRE(w.warm_one() == static_cast<uint64_t>(kRows));
    touch_slots(*db, st, a, {3, 17, 250, 999, 12345});
    const Expect x = expect_of(*db, a, *st.find(a));
    REQUIRE(x.touched_rows >= 5);
    REQUIRE(x.touched_rows < 100);
    REQUIRE(w.prune_due(1e12));
    REQUIRE(w.pruned_for_test(a));

    const uint64_t before = w.stats().rows;
    CHECK(w.warm_one() == static_cast<uint64_t>(kRows));  // reported as the whole contract, rewarm done
    CHECK(w.stats().rows - before == x.touched_rows);     // but only the touched buckets were read
    CHECK(w.stats().done == 1);                           // no full walk again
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
    w.on_progress_for_test = [&](uint64_t) { busy = true; };
    CHECK(w.warm_one() == 0);
    CHECK(w.stats().rows - b3 == 4096);
    busy = false;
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
                st.touch(addr_of(i % kN), hashed_slot(i));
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
