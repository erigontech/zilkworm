// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <random>
#include <thread>
#include <memory>
#include <optional>
#include <vector>

#include <zilk_core/core/common/util.hpp>  // keccak256
#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/catchup_batch.hpp>
#include <zilk_core/node/crit_read_gate.hpp>
#include <zilk_core/node/prefetch.hpp>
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

// ---- trie nodes: the account trie (owner 0), a root branch and leaves one nibble down ----
using prefetch::SharedNodeCache;
using NodeRow = std::pair<evmc::bytes32, Bytes>;

Bytes rlp_branch(uint8_t child) {
    Bytes payload;
    for (uint8_t i = 0; i < 16; ++i) {
        if (i == child) {
            payload.push_back(0xA0);
            payload.append(32, 0x11);
        } else {
            payload.push_back(0x80);
        }
    }
    payload.push_back(0x80);
    Bytes out;
    out.push_back(static_cast<uint8_t>(0xC0 + payload.size()));
    out += payload;
    return out;
}

Bytes rlp_leaf(uint8_t marker) {
    const Bytes payload{0x82, 0x20, marker, 0x83, 0x01, 0x02, 0x03};
    Bytes out;
    out.push_back(static_cast<uint8_t>(0xC0 + payload.size()));
    out += payload;
    return out;
}

evmc::bytes32 nh(uint64_t n) {  // a node hash
    evmc::bytes32 h = word(n);
    h.bytes[0] = 0xA5;
    return h;
}

BlockWriteSet::NodePut node_put(std::vector<uint8_t> path, const evmc::bytes32& hash, const Bytes& rlp) {
    BlockWriteSet::NodePut np{};
    np.hash = hash;
    np.rlp = rlp;
    np.path_len = static_cast<uint8_t>(path.size());
    std::copy(path.begin(), path.end(), np.path.begin());
    return np;
}

//! A block of node writes (and account rows) on `parent`.
BlockWriteSet node_block(uint64_t n, const evmc::bytes32& parent, std::vector<BlockWriteSet::NodePut> puts,
                         std::vector<std::pair<evmc::address, AccountRow>> accounts = {}) {
    BlockWriteSet s{};
    s.number = n;
    s.block_hash = word(1000 + n);
    s.state_root = word(2000 + n);
    s.header.number = n;
    s.header.parent_hash = parent;
    s.header.state_root = s.state_root;
    s.nodes_put = std::move(puts);
    for (auto& [a, r] : accounts) s.accounts.emplace_back(a, r);
    return s;
}

//! The first nibble of an account's trie path.
uint8_t nib0(const evmc::address& a) {
    return silkworm::keccak256(ByteView{a.bytes, 20}).bytes[0] >> 4;
}

std::optional<NodeRow> cache_node(const SharedNodeCache& c, std::vector<uint8_t> path) {
    return c.lookup(evmc::bytes32{}, std::span<const uint8_t>{path.data(), path.size()});
}

std::optional<NodeRow> db_node(const HostDb& db, std::vector<uint8_t> path) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    const auto n = db.get_node_at(*rt, evmc::bytes32{}, std::span<const uint8_t>{path.data(), path.size()});
    if (!n) return std::nullopt;
    return NodeRow{n->first, Bytes{n->second.begin(), n->second.end()}};
}

bool same_node(const std::optional<NodeRow>& a, const std::optional<NodeRow>& b) {
    return a && b && node_hash_matches(a->first, b->first) && a->second == b->second;
}

//! A catch-up batch over db as the overlay, its flush stepped by hand (held at start).
struct HandBatch {
    HostDb& db;
    CatchupBatch b;
    explicit HandBatch(HostDb& d) : db{d} {
        CatchupBatch::Deps deps{};
        deps.db = &db;
        CatchupBatch::Limits lim{};
        lim.max_blocks = 64;
        b.start(std::move(deps), lim);
        b.set_chunk_blocks_for_test(1);
        b.step_flush_for_test(0);
        db.set_overlay(&b);
    }
    ~HandBatch() {
        db.set_overlay(nullptr);
        b.step_flush_for_test(-1);
        b.stop();
    }
    //! A batched catch-up block, as the pipeline runs it: the caches follow, then the overlay takes the rows.
    void block(FlatCache& fc, const BlockWriteSet& ws) {
        fc.apply(ws);
        b.append(BlockWriteSet{ws}, false);
    }
    void land_all() {
        b.step_flush_for_test(-1);
        REQUIRE(b.flush_pending().has_value());
        b.step_flush_for_test(0);
    }
};

AccountRow nonce_row(uint64_t n) {
    AccountRow r{};
    r.nonce = n;
    return r;
}

//! Every account the cache holds equals the store's (overlay: what execution reads) row.
size_t cache_mismatches(HostDb& db, FlatCache& fc, int accounts, bool overlay) {
    auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
    REQUIRE(rt.has_value());
    const auto rd = fc.reader();
    size_t wrong = 0;
    for (int i = 1; i <= accounts; ++i) {
        const evmc::address a = addr(static_cast<uint64_t>(i));
        AccountRow out;
        if (rd.account(a, out) != FlatCache::Hit::kPresent) continue;
        const auto want = db.get_account(*rt, a);
        if (!want || !(*want == out)) ++wrong;
    }
    return wrong;
}

//! Waits until `done` or `ms` pass; the until-loop the tests use for the refill's threads.
bool wait_for(const std::function<bool()>& done, int ms = 10'000) {
    for (int i = 0; i < ms / 5; ++i) {
        if (done()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return done();
}

//! The crit gate's probe runs on the reading thread inside each background unit.
std::function<void()> g_probe;
void probe_fn(CritReadGate::Role) {
    if (g_probe) g_probe();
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

TEST_CASE("warmrefill a record ahead of the store (an unwind): used within the bound, values read at the store's head",
          "[node][warm][cache]") {
    TempDb tmp{"refill_ahead"};
    TempDir record_dir;
    auto db = open_db(tmp);
    const auto slot_a = word(2), v0 = word(100);
    AccountRow row{};
    row.nonce = 1;
    const auto b1 = make_block(1, addr(1), row, slot_a, v0, evmc::bytes32{});
    commit_block(*db, b1);
    {
        WarmRecorder r{*db, rec_cfg(record_dir.path)};
        r.start(false);
        read_slot(*db, addr(1), slot_a, 4);
        REQUIRE(r.stop().ok);
    }
    {  // retag the record as taken 200 blocks past the store head (header head + crc)
        std::fstream io{record_dir.path / "keys.wrec", std::ios::in | std::ios::out | std::ios::binary};
        REQUIRE(io.good());
        uint8_t h[64];
        io.read(reinterpret_cast<char*>(h), 64);
        for (int i = 0; i < 8; ++i) h[24 + i] = static_cast<uint8_t>(uint64_t{201} >> (8 * i));
        const uint32_t c = cache_persist::detail::crc32(h, 36);
        for (int i = 0; i < 4; ++i) h[36 + i] = static_cast<uint8_t>(c >> (8 * i));
        io.seekp(0);
        io.write(reinterpret_cast<const char*>(h), 64);
    }
    FlatCache fc{size_t{16} << 20};
    fc.bind(1, b1.block_hash);
    SECTION("within: the record's key, the store's value") {
        WarmRefill refill{*db, fc, refill_cfg(record_dir.path, {})};
        refill.start(false);
        CHECK(refill.queue_for_test().size() == 1);
        CHECK(refill.refill_some(SIZE_MAX) == 1);
        refill.stop();
        evmc::bytes32 got{};
        CHECK(fc.reader().storage(addr(1), slot_a, got) == FlatCache::Hit::kPresent);
        CHECK(got == v0);
    }
    SECTION("beyond: refused, nothing queued") {
        auto c = refill_cfg(record_dir.path, {});
        c.record_ahead_max = 199;
        WarmRefill refill{*db, fc, c};
        refill.start(false);
        CHECK(refill.queue_for_test().empty());
        refill.stop();
    }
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
    const auto version_of = [](const std::filesystem::path& f) {
        std::ifstream in{f, std::ios::binary};
        uint8_t h[12]{};
        in.read(reinterpret_cast<char*>(h), sizeof h);
        return uint32_t{h[8]} | uint32_t{h[9]} << 8 | uint32_t{h[10]} << 16 | uint32_t{h[11]} << 24;
    };
    CHECK(version_of(v1_dir.path / "keys.wrec") == 1);  // flag off: what older builds load
    CHECK(version_of(v2_dir.path / "keys.wrec") == 2);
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

TEST_CASE("warmrefill node fill: a path read at H never survives a commit that changed it", "[node][warm][cache][trie]") {
    TempDb tmp{"refill_nodes"};
    TempDir dir;
    auto db = open_db(tmp);
    const evmc::address a = addr(1);
    const uint8_t n0 = nib0(a);
    AccountRow row1{}, row2{};
    row1.nonce = 1;
    row2.nonce = 2;
    const auto b1 = node_block(1, evmc::bytes32{},
                               {node_put({}, nh(1), rlp_branch(n0)), node_put({n0}, nh(2), rlp_leaf(0xA1))},
                               {{a, row1}});
    commit_block(*db, b1);
    {
        auto cfg = rec_cfg(dir.path);
        cfg.track_writes = true;
        WarmRecorder r{*db, cfg};
        r.start(false);
        read_account(*db, a, 4);
        r.note_written(b1);
        REQUIRE(r.stop().ok);
    }
    // fill_at's rule, alone: a write-through (tag at H+1, store still at H) or an apply refuses a read of H.
    {
        SharedNodeCache c{size_t{64} << 20};
        c.bind(1, b1.block_hash);
        const auto b2 = node_block(2, b1.block_hash, {node_put({n0}, nh(3), rlp_leaf(0xB2))});
        c.write_through_nodes(b2);
        const Bytes stale = rlp_leaf(0xA1);
        const std::array<uint8_t, 1> leaf{n0};
        CHECK_FALSE(c.fill_at({1, b1.block_hash}, evmc::bytes32{}, leaf, nh(2), ByteView{stale}));
        CHECK(same_node(cache_node(c, {n0}), NodeRow{nh(3), rlp_leaf(0xB2)}));
        c.invalidate();
        CHECK_FALSE(c.fill_at({2, b2.block_hash}, evmc::bytes32{}, leaf, nh(3), ByteView{stale}));
        c.bind(2, b2.block_hash);
        CHECK(c.fill_at({2, b2.block_hash}, evmc::bytes32{}, leaf, nh(3), ByteView{stale}));
    }

    FlatCache fc{size_t{16} << 20};
    fc.bind(1, b1.block_hash);
    SharedNodeCache c{size_t{64} << 20};
    c.bind(1, b1.block_hash);
    CritReadGate gate{4};
    gate.read_probe_for_test = &probe_fn;
    // Block 2 rewrites the leaf and lands (commit + apply) while the refill's walk holds a txn at block 1:
    // the probe of the walk's unit (the second unit: the first is the account's flat read).
    const auto b2 = node_block(2, b1.block_hash, {node_put({n0}, nh(3), rlp_leaf(0xB2))}, {{a, row2}});
    int units = 0;
    g_probe = [&] {
        if (++units != 2) return;
        std::thread{[&] { commit_block(*db, b2); }}.join();  // this thread holds the refill's read txn
        fc.apply(b2);
        c.apply(b2);
    };
    auto cfg = refill_cfg(dir.path, {});
    cfg.nodes = &c;
    cfg.crit_gate = &gate;
    WarmRefill refill{*db, fc, cfg};
    refill.start(false);
    REQUIRE(refill.queue_for_test().size() == 1);
    CHECK(refill.queue_for_test()[0].w == 1);
    CHECK(refill.refill_some(SIZE_MAX) == 1);
    g_probe = nullptr;
    refill.stop();
    CHECK(units == 3);  // the key again from a txn at block 2: its row now held (replayed), its path read
    CHECK(refill.paths() == 2);
    CHECK(same_node(cache_node(c, {n0}), NodeRow{nh(3), rlp_leaf(0xB2)}));  // block 2's, never block 1's
    CHECK(same_node(cache_node(c, {n0}), db_node(*db, {n0})));
    CHECK(same_node(cache_node(c, {}), db_node(*db, {})));
    {
        const auto rd = fc.reader();
        AccountRow out;
        CHECK(rd.account(a, out) == FlatCache::Hit::kPresent);
        CHECK(out.nonce == 2);
    }
    // A fill that landed is moved by the next commit that touches it.
    const auto b3 = node_block(3, b2.block_hash, {node_put({n0}, nh(4), rlp_leaf(0xC3))});
    commit_block(*db, b3);
    c.apply(b3);
    CHECK(same_node(cache_node(c, {n0}), db_node(*db, {n0})));
    CHECK(same_node(cache_node(c, {n0}), NodeRow{nh(4), rlp_leaf(0xC3)}));
}

TEST_CASE("warmrefill a stale node dump: positions only, shallowest first, values re-read at the head",
          "[node][warm][cache][trie]") {
    TempDb tmp{"refill_nodedump"};
    TempDir rec_dir, node_dir;
    auto db = open_db(tmp);
    const auto b1 = node_block(1, evmc::bytes32{},
                               {node_put({}, nh(1), rlp_branch(3)), node_put({3}, nh(2), rlp_leaf(0xA1)),
                                node_put({5}, nh(5), rlp_leaf(0xA5))});
    commit_block(*db, b1);
    {
        SharedNodeCache old{size_t{64} << 20};
        old.bind(1, b1.block_hash);
        for (const auto& np : b1.nodes_put) {
            const std::span<const uint8_t> pos{np.path.data(), np.path_len};
            old.fill(evmc::bytes32{}, pos, np.hash, ByteView{np.rlp});
        }
        REQUIRE(cache_persist::dump(old, node_dir.path, 1, b1.block_hash, b1.state_root).ok);
    }
    const auto b2 = node_block(2, b1.block_hash,
                               {node_put({3}, nh(3), rlp_leaf(0xB2)), node_put({5}, nh(6), rlp_leaf(0xB5))});
    commit_block(*db, b2);

    SharedNodeCache c{size_t{64} << 20};
    c.bind(2, b2.block_hash);
    const auto lr = cache_persist::load(c, node_dir.path, 2, b2.block_hash, b2.state_root, /*keep_others=*/true);
    CHECK_FALSE(lr.ok);
    REQUIRE(std::filesystem::exists(cache_persist::file_of(node_dir.path, 1)));  // kept for the refill
    FlatCache fc{size_t{16} << 20};
    fc.bind(2, b2.block_hash);
    auto cfg = refill_cfg(rec_dir.path, {});
    cfg.nodes = &c;
    cfg.node_dump_dir = node_dir.path;
    WarmRefill refill{*db, fc, cfg};
    refill.start(false);
    const auto& nodes = refill.nodes_for_test();
    REQUIRE(nodes.size() == 3);
    CHECK(nodes[0].nibbles() == 0);  // the root first
    CHECK(nodes[1].nibbles() == 1);
    CHECK_FALSE(std::filesystem::exists(cache_persist::file_of(node_dir.path, 1)));  // read, gone
    CHECK(refill.refill_some(SIZE_MAX) == 3);
    refill.stop();
    CHECK(refill.node_reads() == 3);
    const std::vector<std::vector<uint8_t>> positions{{}, {3}, {5}};
    for (const auto& p : positions) CHECK(same_node(cache_node(c, p), db_node(*db, p)));
    CHECK(same_node(cache_node(c, {3}), NodeRow{nh(3), rlp_leaf(0xB2)}));  // the head's node, not the dump's
    CHECK(same_node(cache_node(c, {5}), NodeRow{nh(6), rlp_leaf(0xB5)}));

    // A shallow cap keeps the root and drops the deepest.
    std::vector<cache_persist::NodeKeyRow> rows;
    {
        SharedNodeCache old{size_t{64} << 20};
        old.bind(2, b2.block_hash);
        for (const auto& np : b1.nodes_put) {
            const std::span<const uint8_t> pos{np.path.data(), np.path_len};
            old.fill(evmc::bytes32{}, pos, np.hash, ByteView{np.rlp});
        }
        REQUIRE(cache_persist::dump(old, node_dir.path, 2, b2.block_hash, b2.state_root).ok);
    }
    const auto k = cache_persist::read_node_keys(node_dir.path, rows, 1);
    REQUIRE(k.ok);
    CHECK(k.truncated);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].nibbles() == 0);
}

TEST_CASE("warmrefill slot window: no refill read from the next slot's expected arrival to the reply",
          "[node][warm][cache]") {
    using W = WarmRefill;
    const W::SlotWindow w{};
    const int64_t t0 = int64_t{1'700'000'004} * 1000;  // the head's slot start
    const int64_t reply = t0 + 1'500;
    CHECK_FALSE(W::slot_open(w, reply + 10, t0, reply));  // just answered
    CHECK(W::slot_open(w, reply + 60, t0, reply));
    CHECK(W::slot_open(w, t0 + 11'999, t0, reply));
    CHECK(W::slot_open(w, t0 + 12'000 + 399, t0, reply));        // the next slot, before its payload
    CHECK_FALSE(W::slot_open(w, t0 + 12'000 + 400, t0, reply));  // expected arrival less the margin
    CHECK_FALSE(W::slot_open(w, t0 + 12'000 + 3'999, t0, reply));
    CHECK(W::slot_open(w, t0 + 12'000 + 4'000, t0, reply));      // no payload: a missed slot
    CHECK_FALSE(W::slot_open(w, t0 + 24'000 + 500, t0, reply));

    TempDb tmp{"refill_slot"};
    TempDir dir;
    auto db = open_db(tmp);
    fill_accounts_slots(*db, 3, 0);
    {
        WarmRecorder r{*db, rec_cfg(dir.path)};
        r.start(false);
        for (int i = 1; i <= 3; ++i) read_account(*db, addr(static_cast<uint64_t>(i)), 4);
        REQUIRE(r.stop().ok);
    }
    FlatCache fc{size_t{16} << 20};
    fc.bind(0, evmc::bytes32{});
    CritReadGate gate{4};
    gate.read_probe_for_test = &probe_fn;
    std::atomic<int64_t> now{t0 + 12'000 + 450};  // the payload is due: closed
    std::atomic<int64_t> reply_ms{reply};
    std::vector<int64_t> read_at;
    g_probe = [&] { read_at.push_back(now.load()); };
    auto cfg = refill_cfg(dir.path, {});
    cfg.crit_gate = &gate;
    cfg.slot_window = true;
    cfg.reply_ms = &reply_ms;
    cfg.wall_ms = [&] { return now.load(); };
    cfg.sleep = [&](std::chrono::milliseconds d) {
        now += d.count();
        return d;
    };
    WarmRefill refill{*db, fc, cfg};
    refill.set_head_time(static_cast<uint64_t>(t0 / 1000));
    refill.start(false);
    CHECK(refill.refill_some(SIZE_MAX) == 3);
    g_probe = nullptr;
    refill.stop();
    REQUIRE(read_at.size() == 3);
    for (int64_t t : read_at) CHECK(t >= t0 + 12'000 + 4'000);  // waited out the closed part
    CHECK(refill.reads() == 3);
}

TEST_CASE("warmrefill a cache wipe rebuilds the queue from the recorder's in-memory ranking", "[node][warm][cache]") {
    TempDb tmp{"refill_wipe"};
    TempDir dir, empty;
    auto db = open_db(tmp);
    fill_accounts_slots(*db, 3, 0);
    auto rcfg = rec_cfg(dir.path);
    rcfg.track_writes = true;
    WarmRecorder r{*db, rcfg};
    r.start(false);
    for (int i = 1; i <= 3; ++i) read_account(*db, addr(static_cast<uint64_t>(i)), 4);
    FlatCache fc{size_t{16} << 20};
    fc.bind(0, evmc::bytes32{});
    auto cfg = refill_cfg(empty.path, {});  // no record file: an empty start
    cfg.recorder = &r;
    cfg.rebuild_min_ms = 0;
    WarmRefill refill{*db, fc, cfg};
    refill.start(false);
    CHECK(refill.queue_for_test().empty());
    CHECK_FALSE(refill.rebuild_if_wiped());  // nothing dropped
    fc.invalidate();
    CHECK_FALSE(refill.rebuild_if_wiped());  // untagged: wait for the bind
    fc.bind(0, evmc::bytes32{});
    CHECK(refill.rebuild_if_wiped());
    CHECK(refill.rebuilds() == 1);
    CHECK(refill.queue_for_test().size() == 3);
    CHECK(refill.refill_some(SIZE_MAX) == 3);
    for (int i = 1; i <= 3; ++i) CHECK(fc.holds_account(addr(static_cast<uint64_t>(i))));
    CHECK_FALSE(refill.rebuild_if_wiped());
    refill.stop();
    (void)r.stop();
}

TEST_CASE("warmrefill identity: caches equal the store under commits, write-throughs and wipes at random refill times",
          "[node][warm][cache][trie]") {
    TempDb tmp{"refill_identity"};
    TempDir dir;
    auto db = open_db(tmp);
    constexpr int kAccounts = 1500;
    std::mt19937_64 rng{0x5EED};
    std::vector<std::pair<evmc::address, AccountRow>> rows;
    for (int i = 1; i <= kAccounts; ++i) {
        AccountRow r{};
        r.nonce = 1;
        rows.emplace_back(addr(static_cast<uint64_t>(i)), r);
    }
    std::vector<BlockWriteSet::NodePut> puts{node_put({}, nh(1), rlp_branch(0))};
    for (uint8_t k = 0; k < 16; ++k) puts.push_back(node_put({k}, nh(100 + k), rlp_leaf(k)));
    auto prev = node_block(1, evmc::bytes32{}, puts, rows);
    commit_block(*db, prev);

    auto rcfg = rec_cfg(dir.path);
    rcfg.track_writes = true;
    WarmRecorder r{*db, rcfg};
    r.start(false);
    for (int i = 1; i <= kAccounts; ++i) read_account(*db, addr(static_cast<uint64_t>(i)), 4);
    r.note_written(prev);
    REQUIRE(r.dump().ok);

    FlatCache fc{size_t{64} << 20};
    fc.bind(1, prev.block_hash);
    SharedNodeCache c{size_t{64} << 20};
    c.bind(1, prev.block_hash);
    auto cfg = refill_cfg(dir.path, {});
    cfg.threads = 3;
    cfg.nodes = &c;
    cfg.recorder = &r;
    cfg.rebuild_min_ms = 0;
    WarmRefill refill{*db, fc, cfg};
    refill.start(true);
    for (uint64_t n = 2; n <= 40; ++n) {
        std::vector<std::pair<evmc::address, AccountRow>> w;
        for (int j = 0; j < 50; ++j) {
            AccountRow ar{};
            ar.nonce = n * 1000 + static_cast<uint64_t>(j);
            w.emplace_back(addr(1 + rng() % kAccounts), ar);
        }
        std::vector<BlockWriteSet::NodePut> np{node_put({}, nh(n * 100), rlp_branch(static_cast<uint8_t>(rng() % 16)))};
        for (int j = 0; j < 4; ++j) {
            const auto k = static_cast<uint8_t>(rng() % 16);
            np.push_back(node_put({k}, nh(n * 100 + 1 + static_cast<uint64_t>(j)), rlp_leaf(static_cast<uint8_t>(n))));
        }
        const auto b = node_block(n, prev.block_hash, np, w);
        const bool through = rng() % 2 == 0;
        if (through) {  // VALID's write-through, then the commit lands a little later
            fc.write_through(b);
            c.write_through_nodes(b);
            std::this_thread::sleep_for(std::chrono::microseconds(rng() % 2000));
        }
        commit_block(*db, b);
        std::this_thread::sleep_for(std::chrono::microseconds(rng() % 1000));
        fc.apply(b);
        c.apply(b);
        r.note_written(b);
        r.set_height(n);
        refill.set_height(n);
        if (n % 8 == 0) {  // a wipe: the refill rebuilds from the recorder
            fc.invalidate();
            c.invalidate();
            fc.bind(n, b.block_hash);
            c.bind(n, b.block_hash);
        }
        prev = b;
        std::this_thread::sleep_for(std::chrono::microseconds(rng() % 5000));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    refill.stop();
    CHECK(refill.reads() > 0);
    CHECK(refill.paths() > 0);
    CHECK(refill.rebuilds() >= 1);
    size_t held = 0, wrong = 0;
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rd = fc.reader();
        for (int i = 1; i <= kAccounts; ++i) {
            const evmc::address a = addr(static_cast<uint64_t>(i));
            AccountRow out;
            if (rd.account(a, out) != FlatCache::Hit::kPresent) continue;
            ++held;
            const auto want = db->get_account(*rt, a);
            if (!want || !(*want == out)) ++wrong;
        }
    }
    CHECK(held > 0);
    CHECK(wrong == 0);
    size_t nodes_held = 0;
    for (int k = -1; k < 16; ++k) {
        const std::vector<uint8_t> p = k < 0 ? std::vector<uint8_t>{} : std::vector<uint8_t>{static_cast<uint8_t>(k)};
        const auto got = cache_node(c, p);
        if (!got) continue;
        ++nodes_held;
        CHECK(same_node(got, db_node(*db, p)));
    }
    CHECK(nodes_held > 0);
    (void)r.stop();
}

TEST_CASE("warmrefill write-through hole: an evicted written key is never refilled from a txn before the commit",
          "[node][warm][cache]") {
    // VALID's write-through moves the tag to H+1 and inserts k; the reply is out (not busy); k is evicted; a
    // refill txn opened before the commit lands sees H. Without the txn-at-tag check the old row is admitted at
    // the current epoch and apply() (after a write-through: no replay) keeps it past the commit.
    TempDb tmp{"refill_hole"};
    TempDir dir;
    auto db = open_db(tmp);
    const evmc::address k = addr(1);
    AccountRow row1{}, row2{};
    row1.nonce = 1;
    row2.nonce = 2;
    const auto b1 = make_block(1, k, row1, word(1), word(5), evmc::bytes32{});
    commit_block(*db, b1);
    {
        WarmRecorder r{*db, rec_cfg(dir.path)};
        r.start(false);
        read_account(*db, k, 4);
        REQUIRE(r.stop().ok);
    }
    FlatCache fc{size_t{256} << 10};  // small: k can be pushed out
    fc.bind(1, b1.block_hash);
    const auto b2 = make_block(2, k, row2, word(1), word(6), b1.block_hash);
    fc.write_through(b2);
    REQUIRE(fc.holds_account(k));
    {
        const auto rd = fc.reader();
        for (uint64_t i = 0; i < 200'000 && fc.holds_account(k); ++i) rd.fill_account(addr(10'000 + i), row1);
    }
    REQUIRE_FALSE(fc.holds_account(k));
    bool committed = false;
    const auto land = [&] {  // the commit lands; apply() after the write-through replays nothing
        std::thread{[&] { commit_block(*db, b2); }}.join();
        fc.apply(b2);
        committed = true;
    };
    auto cfg = refill_cfg(dir.path, {});
    int sleeps = 0;
    cfg.sleep = [&](std::chrono::milliseconds d) {  // the refill waits on the tag: the commit lands meanwhile
        if (++sleeps == 3 && !committed) land();
        return d;
    };
    WarmRefill refill{*db, fc, cfg};
    refill.start(false);
    REQUIRE(refill.queue_for_test().size() == 1);
    CHECK(refill.refill_some(SIZE_MAX) == 1);
    refill.stop();
    if (!committed) land();
    const auto rd = fc.reader();
    AccountRow out;
    if (rd.account(k, out) == FlatCache::Hit::kPresent) CHECK(out.nonce == 2);  // never H's row after H+1 landed
    CHECK(committed);
    CHECK(sleeps >= 3);  // the refill waited for the commit rather than reading H
}

TEST_CASE("warmrefill under a batched catch-up: deferred while the overlay is held, starts after the drain, a new batch pauses it",
          "[node][warm][cache]") {
    TempDb tmp{"refill_batch"};
    TempDir dir;
    auto db = open_db(tmp);
    constexpr int kAccounts = 400;
    std::vector<std::pair<evmc::address, AccountRow>> rows;
    for (int i = 1; i <= kAccounts; ++i) rows.emplace_back(addr(static_cast<uint64_t>(i)), nonce_row(1));
    const auto b1 = node_block(1, evmc::bytes32{}, {}, rows);
    commit_block(*db, b1);
    {
        WarmRecorder r{*db, rec_cfg(dir.path)};
        r.start(false);
        for (int i = 1; i <= kAccounts; ++i) read_account(*db, addr(static_cast<uint64_t>(i)), 4);
        REQUIRE(r.stop().ok);
    }
    FlatCache fc{size_t{16} << 20};
    fc.bind(1, b1.block_hash);
    HandBatch h{*db};
    std::atomic<bool> quiet{false};  // BlockPipeline::overlay_quiet_: a restart begins with a catch-up
    const auto b2 = node_block(2, b1.block_hash, {}, {{addr(1), nonce_row(2)}});
    h.block(fc, b2);

    CritReadGate gate{4};
    gate.read_probe_for_test = &probe_fn;
    std::atomic<int> units{0};
    std::atomic<bool> at_pause{false}, go{false};
    g_probe = [&] {  // the 50th read waits while a new catch-up starts
        if (units.fetch_add(1) + 1 != 50) return;
        at_pause.store(true);
        while (!go.load()) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    };
    auto cfg = refill_cfg(dir.path, {});  // one reader: the 50th read is inside its first chunk
    cfg.crit_gate = &gate;
    cfg.overlay = [&] { return !quiet.load() || h.b.holds_rows(); };  // refill_overlay_held()
    WarmRefill refill{*db, fc, cfg};
    refill.start(true);
    REQUIRE(refill.queue_for_test().size() == kAccounts);
    CHECK(refill.deferred());
    std::this_thread::sleep_for(std::chrono::milliseconds{300});
    CHECK(refill.deferred());
    CHECK(refill.reads() == 0);

    // Landed and reclaimed, but no per-block start yet: still held.
    h.land_all();
    REQUIRE(h.b.reclaim([&] { fc.bump_epoch(); }));
    REQUIRE_FALSE(h.b.holds_rows());
    std::this_thread::sleep_for(std::chrono::milliseconds{200});
    CHECK(refill.deferred());
    CHECK(refill.reads() == 0);

    quiet.store(true);  // the first per-block start after the drain
    REQUIRE(wait_for([&] { return at_pause.load(); }));
    CHECK_FALSE(refill.deferred());
    // A later catch-up: its first block's start, its caches, its overlay rows (block 3 rewrites accounts 1..50).
    quiet.store(false);
    std::vector<std::pair<evmc::address, AccountRow>> w3;
    for (int i = 1; i <= 50; ++i) w3.emplace_back(addr(static_cast<uint64_t>(i)), nonce_row(3));
    const auto b3 = node_block(3, b2.block_hash, {}, w3);
    h.block(fc, b3);
    go.store(true);
    uint64_t last = UINT64_MAX;
    REQUIRE(wait_for([&] {  // the chunks in flight end; then no read while the batch runs
        const uint64_t r = refill.reads();
        const bool still = r == last;
        last = r;
        if (!still) std::this_thread::sleep_for(std::chrono::milliseconds{300});
        return still;
    }));
    std::this_thread::sleep_for(std::chrono::milliseconds{300});
    CHECK(refill.reads() == last);
    CHECK(last < static_cast<uint64_t>(kAccounts));
    CHECK(cache_mismatches(*db, fc, kAccounts, /*overlay=*/true) == 0);

    h.land_all();
    REQUIRE(h.b.reclaim([&] { fc.bump_epoch(); }));
    quiet.store(true);
    CHECK(wait_for([&] { return refill.reads() + refill.held() >= static_cast<uint64_t>(kAccounts); }));
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    refill.stop();
    g_probe = nullptr;
    CHECK(refill.reads() > last);
    CHECK(cache_mismatches(*db, fc, kAccounts, /*overlay=*/false) == 0);
    size_t held = 0;
    for (int i = 1; i <= kAccounts; ++i) held += fc.holds_account(addr(static_cast<uint64_t>(i))) ? 1u : 0u;
    CHECK(held + 64 >= static_cast<size_t>(kAccounts));  // an aborted chunk's lost tail: at most one chunk
}

TEST_CASE("warmrefill identity under batched catch-ups and per-block stretches at random refill times",
          "[node][warm][cache]") {
    TempDb tmp{"refill_batch_identity"};
    TempDir dir;
    auto db = open_db(tmp);
    constexpr int kAccounts = 1500;
    std::mt19937_64 rng{0xBA7C};
    std::vector<std::pair<evmc::address, AccountRow>> rows;
    for (int i = 1; i <= kAccounts; ++i) rows.emplace_back(addr(static_cast<uint64_t>(i)), nonce_row(1));
    auto prev = node_block(1, evmc::bytes32{}, {}, rows);
    commit_block(*db, prev);
    {
        WarmRecorder r{*db, rec_cfg(dir.path)};
        r.start(false);
        for (int i = 1; i <= kAccounts; ++i) read_account(*db, addr(static_cast<uint64_t>(i)), 4);
        REQUIRE(r.stop().ok);
    }
    FlatCache fc{size_t{64} << 20};
    fc.bind(1, prev.block_hash);
    HandBatch h{*db};
    std::atomic<bool> quiet{false};
    auto cfg = refill_cfg(dir.path, {});
    cfg.threads = 3;
    cfg.overlay = [&] { return !quiet.load() || h.b.holds_rows(); };
    WarmRefill refill{*db, fc, cfg};
    refill.start(true);
    CHECK(refill.deferred());
    const auto next = [&](uint64_t n) {
        std::vector<std::pair<evmc::address, AccountRow>> w;
        for (int j = 0; j < 40; ++j) w.emplace_back(addr(1 + rng() % kAccounts), nonce_row(n * 1000 + static_cast<uint64_t>(j)));
        return node_block(n, prev.block_hash, {}, w);
    };
    const auto jitter = [&](uint64_t us) { std::this_thread::sleep_for(std::chrono::microseconds(rng() % us)); };
    size_t wrong_overlay = 0, wrong_store = 0;
    uint64_t n = 2;
    for (int stretch = 0; stretch < 8; ++stretch) {
        // A batched catch-up: per block, reclaim between blocks, the start, the caches, the overlay; lands at random.
        const int cblocks = 2 + static_cast<int>(rng() % 6);
        for (int k = 0; k < cblocks; ++k, ++n) {
            (void)h.b.reclaim([&] { fc.bump_epoch(); });
            quiet.store(false);
            refill.set_height(n);
            const auto b = next(n);
            h.block(fc, b);
            prev = b;
            if (rng() % 3 == 0) h.b.step_flush_for_test(1);
            jitter(3000);
            wrong_overlay += cache_mismatches(*db, fc, kAccounts, /*overlay=*/true);
        }
        // Per-block: the first start drains the batch (sync); write-through or not, then commit and apply.
        h.land_all();
        (void)h.b.reclaim([&] { fc.bump_epoch(); });
        quiet.store(!h.b.holds_rows());
        const int pblocks = 2 + static_cast<int>(rng() % 5);
        for (int k = 0; k < pblocks; ++k, ++n) {
            refill.set_height(n);
            const auto b = next(n);
            if (rng() % 2 == 0) {
                fc.write_through(b);
                jitter(2000);
            }
            commit_block(*db, b);
            jitter(1000);
            fc.apply(b);
            prev = b;
            jitter(8000);
            wrong_store += cache_mismatches(*db, fc, kAccounts, /*overlay=*/false);
        }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{200});
    refill.stop();
    CHECK(refill.reads() > 0);
    CHECK_FALSE(refill.deferred());
    CHECK(wrong_overlay == 0);
    CHECK(wrong_store == 0);
    CHECK(cache_mismatches(*db, fc, kAccounts, /*overlay=*/false) == 0);
}

TEST_CASE("warmrefill paths: a cold node cache walks the top tiers' paths, capped; off walks none",
          "[node][warm][cache][trie]") {
    TempDb tmp{"refill_paths"};
    TempDir dir;
    auto db = open_db(tmp);
    std::vector<evmc::address> keys;  // three accounts on three different nibbles
    std::vector<uint8_t> nibs;
    for (uint64_t i = 1; keys.size() < 3; ++i) {
        const auto a = addr(i);
        if (std::find(nibs.begin(), nibs.end(), nib0(a)) != nibs.end()) continue;
        keys.push_back(a);
        nibs.push_back(nib0(a));
    }
    Bytes full;  // a root branch with all 16 children (a long list: 529 payload bytes)
    {
        Bytes payload;
        for (int i = 0; i < 16; ++i) {
            payload.push_back(0xA0);
            payload.append(32, 0x11);
        }
        payload.push_back(0x80);
        full = Bytes{0xF9, static_cast<uint8_t>(payload.size() >> 8), static_cast<uint8_t>(payload.size() & 0xFF)};
        full += payload;
    }
    std::vector<BlockWriteSet::NodePut> puts{node_put({}, nh(1), full)};
    for (uint8_t k = 0; k < 16; ++k) puts.push_back(node_put({k}, nh(100 + k), rlp_leaf(k)));
    std::vector<std::pair<evmc::address, AccountRow>> rows;
    for (const auto& a : keys) rows.emplace_back(a, AccountRow{});
    const auto b1 = node_block(1, evmc::bytes32{}, puts, rows);
    commit_block(*db, b1);
    {
        WarmRecorder r{*db, rec_cfg(dir.path)};  // no write tracking: no w bit
        r.start(false);
        for (const auto& a : keys) read_account(*db, a, 4);
        REQUIRE(r.stop().ok);
    }
    for (const uint64_t paths_max : {uint64_t{0}, uint64_t{2}, uint64_t{100}}) {
        CAPTURE(paths_max);
        FlatCache fc{size_t{16} << 20};
        fc.bind(1, b1.block_hash);
        SharedNodeCache c{size_t{64} << 20};
        c.bind(1, b1.block_hash);
        auto cfg = refill_cfg(dir.path, {});
        cfg.nodes = &c;
        cfg.paths_max = paths_max;
        WarmRefill refill{*db, fc, cfg};
        refill.start(false);
        REQUIRE(refill.queue_for_test().size() == 3);
        CHECK(refill.refill_some(SIZE_MAX) == 3);
        refill.stop();
        const uint64_t want = std::min<uint64_t>(paths_max, 3);
        CHECK(refill.paths() == want);
        size_t leaves = 0;
        for (const uint8_t k : nibs) {
            const auto got = cache_node(c, {k});
            if (!got) continue;
            ++leaves;
            CHECK(same_node(got, db_node(*db, {k})));
        }
        CHECK(leaves == want);
        CHECK(cache_node(c, {}).has_value() == (want != 0));
    }
}

#endif  // HOST_EXEC
