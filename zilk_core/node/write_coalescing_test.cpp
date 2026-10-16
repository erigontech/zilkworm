// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// WriteCoalescingMeter (write_coalescing.hpp): what it says about a stream of blocks must be what a plain
// set-per-block model says, with the table that holds it grown, shrunk and rebuilt underneath, because the whole
// point of the meter is a number somebody will decide on. The off-by-one that matters is the window: a position
// written 8 blocks ago is in the previous 8 (not new8) and one written 9 blocks ago is not; 32 and 33 likewise.
//
// The first half is the meter alone against that model. The second drives a real BlockPipeline over a real HostDb
// and checks the wiring: the report lands after the commit, belongs to the block it says, and rides the next
// block's Outcome (or the same block's, when the commit is synchronous); with the meter off there is none.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/write_coalescing.hpp>

using namespace zilkworm::host;

namespace {

evmc::bytes32 word(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    return h;
}
evmc::address addr(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xA1;
    return a;
}

//! A trie position: owner 0 is the account trie, anything else a storage trie.
BlockWriteSet::NodePut node(uint64_t owner, const std::vector<uint8_t>& nibbles) {
    BlockWriteSet::NodePut p;
    if (owner != 0) p.owner = word(owner);
    p.path_len = static_cast<uint8_t>(nibbles.size());
    std::copy(nibbles.begin(), nibbles.end(), p.path.begin());
    return p;
}

//! What identifies a position for the model: the row's key, as mdbx has it.
std::string key_of(const BlockWriteSet::NodePut& p) {
    uint8_t buf[kNodeKeyMax];
    const size_t n = encode_node_key(p.owner, std::span<const uint8_t>{p.path.data(), p.path_len}, buf);
    return std::string{reinterpret_cast<const char*>(buf), n};
}
std::string raw(const evmc::address& a) { return std::string{reinterpret_cast<const char*>(a.bytes), 20}; }
std::string raw(const evmc::bytes32& h) { return std::string{reinterpret_cast<const char*>(h.bytes), 32}; }

BlockWriteSet block_at(uint64_t number) {
    BlockWriteSet ws{};
    ws.number = number;
    ws.header.number = number;
    return ws;
}

//! The meter's model: the distinct keys of each block, and for a block the age of each key's last write by looking.
struct Model {
    struct Out {
        uint32_t n{0}, new8{0}, new32{0};
        std::array<uint32_t, 32> age{};
    };
    std::map<uint64_t, std::set<std::string>> blocks;

    Out add(uint64_t b, const std::vector<std::string>& keys) {
        const std::set<std::string> distinct{keys.begin(), keys.end()};
        Out o;
        o.n = static_cast<uint32_t>(distinct.size());
        for (const auto& k : distinct) {
            unsigned age = 0;
            for (unsigned d = 1; d <= 32 && age == 0 && d <= b; ++d) {
                const auto it = blocks.find(b - d);
                if (it != blocks.end() && it->second.count(k) != 0) age = d;
            }
            if (age != 0) ++o.age[age - 1];
            if (age == 0 || age > 8) ++o.new8;
            if (age == 0) ++o.new32;
        }
        blocks[b] = distinct;
        blocks.erase(blocks.begin(), blocks.lower_bound(b > 64 ? b - 64 : 0));
        return o;
    }
};

}  // namespace

// -------------------------------------------------------------------------------------------- the hashes

TEST_CASE("coalescing: a position hashes by the row it is, and nothing else", "[node][coalesce]") {
    // Same owner and path: one row, whatever follows path_len in the array.
    auto a = node(7, {1, 2, 3});
    auto b = node(7, {1, 2, 3});
    b.path[3] = 9;
    b.path[40] = 5;
    CHECK(node_position_hash(a) == node_position_hash(b));
    CHECK(key_of(a) == key_of(b));
    // Different length, owner, nibble: different rows.
    CHECK(node_position_hash(node(7, {1})) != node_position_hash(node(7, {1, 0})));
    CHECK(node_position_hash(node(7, {})) != node_position_hash(node(7, {0})));
    CHECK(node_position_hash(node(7, {1, 2})) != node_position_hash(node(8, {1, 2})));
    CHECK(node_position_hash(node(0, {1, 2})) != node_position_hash(node(7, {1, 2})));
    CHECK(node_position_hash(node(7, {1, 2})) != node_position_hash(node(7, {1, 3})));
    CHECK(node_position_hash(node(7, {1, 2, 3, 4, 5, 6, 7, 8, 9})) !=
          node_position_hash(node(7, {1, 2, 3, 4, 5, 6, 7, 8, 10})));

    // Over a random sample: equal hash if and only if equal mdbx key, and the low bits (which index a table) and the
    // bits above the stamp (its identity) are spread evenly.
    std::mt19937_64 rng{1};
    std::map<uint64_t, std::string> seen;           // hash -> key
    std::map<std::string, uint64_t> hash_of_key;    // key -> hash
    std::array<uint32_t, 1024> low{}, tag{};
    constexpr size_t kN = 200'000;
    for (size_t i = 0; i < kN; ++i) {
        std::vector<uint8_t> nib(rng() % 14);
        for (auto& x : nib) x = static_cast<uint8_t>(rng() % 16);
        const auto p = node(rng() % 3 == 0 ? 0 : rng() % 5000, nib);
        const uint64_t h = node_position_hash(p);
        const std::string key = key_of(p);
        const auto [kt, key_fresh] = hash_of_key.emplace(key, h);
        if (!key_fresh) REQUIRE(kt->second == h);  // the same row always hashes the same
        const auto [it, fresh] = seen.emplace(h, key);
        if (!fresh) {
            REQUIRE(it->second == key);  // a repeat of a position; another row with this hash would be a collision
            continue;
        }
        ++low[h & 1023];
        ++tag[(h >> 24) & 1023];
    }
    // Each distinct position once: that many per bucket on average, give or take 5 standard deviations.
    const double mean = static_cast<double>(seen.size()) / 1024;
    CHECK(seen.size() > 100'000);
    for (const auto* hist : {&low, &tag}) {
        for (const uint32_t c : *hist) {
            CHECK(static_cast<double>(c) > mean - 5 * std::sqrt(mean));
            CHECK(static_cast<double>(c) < mean + 5 * std::sqrt(mean));
        }
    }
    // Accounts and slots: the address alone, and the address with the slot.
    CHECK(account_row_hash(addr(1)) != account_row_hash(addr(2)));
    CHECK(storage_row_hash(addr(1), word(5)) != storage_row_hash(addr(1), word(6)));
    CHECK(storage_row_hash(addr(1), word(5)) != storage_row_hash(addr(2), word(5)));
    CHECK(storage_row_hash(addr(1), word(5)) != account_row_hash(addr(1)));
}

// ------------------------------------------------------------------------------------------ the table

TEST_CASE("coalescing: RecencyTable answers the age of the last touch, across rebuilds", "[node][coalesce]") {
    // Keys are 64-bit values with the high bit set; the table identifies a key by its high 40 bits, as the model does.
    const auto ident = [](uint64_t h) { return h >> 24; };
    for (const auto& [lo, hi] : {std::pair{4u, 18u}, std::pair{10u, 14u}}) {
        CAPTURE(lo, hi);
        std::mt19937_64 rng{lo * 100 + hi};
        RecencyTable t{lo, hi};
        std::unordered_map<uint64_t, uint64_t> last;
        std::vector<uint64_t> universe(4000);
        for (auto& k : universe) k = rng() | (uint64_t{1} << 63);
        size_t max_slots = 0, min_slots_after_growth = SIZE_MAX;
        // 340 blocks, around the point where a 24-bit stamp wraps. The first 60 are busy, then a trickle (the table
        // must shrink), then busy again.
        const uint64_t first = (uint64_t{1} << 24) - 90;
        for (uint64_t b = first; b < first + 340; ++b) {
            const size_t n = b < first + 60 ? 700 : b < first + 260 ? 6 : 900;
            std::vector<uint64_t> keys(n);
            for (auto& k : keys) k = rng() % 3 == 0 ? universe[rng() % 40] : universe[rng() % universe.size()];
            t.begin_block(b, n);
            for (const uint64_t k : keys) {
                uint32_t want = RecencyTable::kFar;
                if (const auto it = last.find(ident(k)); it != last.end()) {
                    const uint64_t age = b - it->second;
                    want = age > 32 ? RecencyTable::kFar : static_cast<uint32_t>(age);
                }
                last[ident(k)] = b;
                REQUIRE(t.touch(k, b) == want);
            }
            max_slots = std::max(max_slots, t.slots());
            if (b >= first + 240 && b < first + 260) {
                min_slots_after_growth = std::min(min_slots_after_growth, t.slots());
            }
            REQUIRE(t.dropped() == 0);
        }
        CHECK(max_slots >= 8192);                       // it grew with the 4000 keys
        CHECK(min_slots_after_growth < max_slots / 4);  // and gave the room back in the lull
    }
}

TEST_CASE("coalescing: RecencyTable full never loops and counts what it dropped", "[node][coalesce]") {
    RecencyTable t{4, 5};  // 16 slots, 32 at most: 28 usable
    std::mt19937_64 rng{3};
    std::vector<uint64_t> keys(200);
    for (auto& k : keys) k = rng() | (uint64_t{1} << 63);
    t.begin_block(1, keys.size());
    for (const uint64_t k : keys) CHECK(t.touch(k, 1) == RecencyTable::kFar);
    const size_t recorded = t.entries();
    CHECK(t.dropped() > 0);
    CHECK(recorded + t.dropped() == keys.size());
    CHECK(recorded <= t.slots() - t.slots() / 8);
    // The next block: the keys the table recorded are found, the others are as new as they were.
    t.begin_block(2, keys.size());
    size_t found = 0;
    for (const uint64_t k : keys) found += t.touch(k, 2) == 1;
    CHECK(found == recorded);
    // Never recorded, never counted as old.
    t.begin_block(3, 1);
    CHECK(t.touch(rng() | (uint64_t{1} << 63), 3) == RecencyTable::kFar);
}

// ------------------------------------------------------------------------------------------ the meter

TEST_CASE("coalescing: the window's edges", "[node][coalesce]") {
    WriteCoalescingMeter m;
    constexpr uint64_t N = 100;
    const auto at = [](uint64_t id) {
        return node(0, {static_cast<uint8_t>(id & 15), static_cast<uint8_t>(id >> 4), 7});
    };
    // Each position is written in the blocks its story says; the rest of every block is a filler of its own.
    const std::map<uint64_t, std::vector<uint64_t>> story = {
        {N - 33, {4}},      // D: 33 blocks before N
        {N - 32, {3}},      // C: 32
        {N - 9, {2}},       // B: 9
        {N - 8, {1}},       // A: 8
        {N - 5, {6}}, {N - 2, {6}},  // G: last written 2 blocks before N
        {N - 1, {7}},       // F: 1
    };
    for (uint64_t b = N - 40; b < N; ++b) {
        auto ws = block_at(b);
        // A filler of the block's own, so that the window is whole.
        ws.nodes_put.push_back(node(9, {static_cast<uint8_t>(b & 15), static_cast<uint8_t>((b >> 4) & 15), 1, 2}));
        if (const auto it = story.find(b); it != story.end()) {
            for (const uint64_t id : it->second) ws.nodes_put.push_back(at(id));
        }
        m.observe(ws);
    }
    auto ws = block_at(N);
    for (uint64_t id = 1; id <= 7; ++id) ws.nodes_put.push_back(at(id));  // 5 was never written
    m.observe(ws);
    const CoalesceReport r = m.report();
    REQUIRE(r.valid);
    CHECK(r.block == N);
    CHECK(r.hist == 32);
    CHECK(r.nodes == 7);
    CHECK(r.age[0] == 1);   // F, written 1 block ago
    CHECK(r.age[1] == 1);   // G, written 2 blocks ago (and 5)
    CHECK(r.age[7] == 1);   // A: 8 blocks ago is within the previous 8
    CHECK(r.age[8] == 1);   // B: 9 is not
    CHECK(r.age[31] == 1);  // C: 32 is within the previous 32
    CHECK(r.new8 == 4);     // B, C, D, 5
    CHECK(r.new32 == 2);    // D (33 ago), 5 (never)
    CHECK(r.new_k(8) == r.new8);
    CHECK(r.new_k(32) == r.new32);
    CHECK(r.new_k(0) == r.nodes);
    CHECK(r.new_k(1) == 6);
    uint32_t sum = 0;
    for (const uint32_t a : r.age) sum += a;
    CHECK(r.nodes - sum == r.new32);
}

TEST_CASE("coalescing: a position is a row: owner and length count, not what follows the path",
          "[node][coalesce]") {
    WriteCoalescingMeter m;
    auto b1 = block_at(1);
    b1.nodes_put = {node(5, {1, 2}), node(6, {1, 2}), node(5, {1}), node(5, {1, 0}), node(0, {1, 2})};
    auto junk = node(5, {1, 2});
    junk.path[2] = 15;
    junk.path[63] = 15;
    b1.nodes_put.push_back(junk);  // the first one again: a block writes a position once
    b1.nodes_put.push_back(node(5, {1, 2}));
    m.observe(b1);
    CHECK(m.report().nodes == 5);
    CHECK(m.report().hist == 0);
    CHECK(m.report().new8 == 5);
    auto b2 = block_at(2);
    b2.nodes_put = {junk, node(6, {1, 2, 0}), node(0, {1, 2})};
    m.observe(b2);
    const auto r = m.report();
    CHECK(r.nodes == 3);
    CHECK(r.age[0] == 2);  // junk is (5, [1,2]) again, and (0, [1,2])
    CHECK(r.new8 == 1);
    CHECK(r.hist == 1);
}

TEST_CASE("coalescing: the meter agrees with a set per block, whatever the table does", "[node][coalesce]") {
    // A small universe, a hot part of it, repeats inside blocks, and a lull. The first meter has tables that start at
    // a handful of slots and must grow, shrink and rebuild all the way; the second has the real ones.
    CoalesceLimits tiny;
    tiny.nodes_min = 5; tiny.nodes_max = 16;
    tiny.acct_min = 4;  tiny.acct_max = 14;
    tiny.slot_min = 4;  tiny.slot_max = 15;
    for (const bool small : {true, false}) {
        CAPTURE(small);
        WriteCoalescingMeter m = small ? WriteCoalescingMeter{tiny} : WriteCoalescingMeter{};
        std::mt19937_64 rng{small ? 11u : 12u};
        std::vector<BlockWriteSet::NodePut> pool;
        std::set<std::string> distinct;
        while (pool.size() < 3000) {
            std::vector<uint8_t> nib(rng() % 12);
            for (auto& x : nib) x = static_cast<uint8_t>(rng() % 16);
            auto p = node(rng() % 4 == 0 ? 0 : 1 + rng() % 25, nib);
            if (distinct.insert(key_of(p)).second) pool.push_back(p);
        }
        Model nodes, accts, slots;
        for (uint64_t b = 5000; b < 5200; ++b) {
            const size_t n = b < 5080 ? 300 + rng() % 700 : b < 5140 ? rng() % 6 : 300 + rng() % 700;
            auto ws = block_at(b);
            std::vector<std::string> nk, ak, sk;
            for (size_t i = 0; i < n; ++i) {
                const auto& p = rng() % 100 < 45 ? pool[rng() % 150] : pool[rng() % pool.size()];
                ws.nodes_put.push_back(p);
                nk.push_back(key_of(p));
            }
            for (size_t i = 0, k = n / 4; i < k; ++i) {
                const uint64_t id = rng() % 100 < 50 ? rng() % 20 : rng() % 600;
                if (rng() % 5 == 0) ws.accounts.emplace_back(addr(id), std::nullopt);
                else ws.accounts.emplace_back(addr(id), AccountRow{});
                ak.push_back(raw(addr(id)));
            }
            for (size_t i = 0, k = n / 2; i < k; ++i) {
                const uint64_t a = rng() % 100 < 60 ? rng() % 8 : rng() % 200;
                const uint64_t s = rng() % 100 < 60 ? rng() % 10 : rng() % 2000;
                ws.storage.emplace_back(addr(a), word(s), word(rng() % 3));
                sk.push_back(raw(addr(a)) + raw(word(s)));
            }
            ws.nodes_unlink.resize(n % 7);
            m.observe(ws);
            const auto r = m.report();
            const auto en = nodes.add(b, nk);
            const auto ea = accts.add(b, ak);
            const auto es = slots.add(b, sk);
            INFO("block " << b);
            REQUIRE(r.valid);
            REQUIRE(r.block == b);
            REQUIRE(r.nodes == en.n);
            REQUIRE(r.new8 == en.new8);
            REQUIRE(r.new32 == en.new32);
            REQUIRE(r.age == en.age);
            REQUIRE(r.acct == ea.n);
            REQUIRE(r.acct_new8 == ea.new8);
            REQUIRE(r.acct_new32 == ea.new32);
            REQUIRE(r.slot == es.n);
            REQUIRE(r.slot_new8 == es.new8);
            REQUIRE(r.slot_new32 == es.new32);
            REQUIRE(r.unlink == n % 7);
            REQUIRE(r.dropped == 0);
            REQUIRE(r.hist == std::min<uint64_t>(b - 5000, 32));
        }
    }
}

TEST_CASE("coalescing: the tables give their memory back after a large block", "[node][coalesce]") {
    CoalesceLimits l;
    l.nodes_min = 8; l.nodes_max = 20;
    WriteCoalescingMeter m{l};
    std::mt19937_64 rng{5};
    const auto fresh_block = [&](uint64_t b, size_t n) {
        auto ws = block_at(b);
        for (size_t i = 0; i < n; ++i) {
            std::vector<uint8_t> nib(10);
            for (auto& x : nib) x = static_cast<uint8_t>(rng() % 16);
            ws.nodes_put.push_back(node(1 + rng() % 1000, nib));
        }
        return ws;
    };
    for (uint64_t b = 1; b <= 40; ++b) m.observe(fresh_block(b, 2000));
    const size_t big = m.bytes();
    CHECK(m.report().new32 == m.report().nodes);  // nothing repeats: every position is new
    for (uint64_t b = 41; b <= 300; ++b) m.observe(fresh_block(b, 3));
    const size_t small = m.bytes();
    CHECK(big > (size_t{1} << 17));
    CHECK(small < big / 4);
}

TEST_CASE("coalescing: gaps, reorgs and restarts", "[node][coalesce]") {
    WriteCoalescingMeter m;
    const auto put = [&](uint64_t b, std::vector<uint64_t> ids) {
        auto ws = block_at(b);
        for (const uint64_t id : ids) ws.nodes_put.push_back(node(0, {static_cast<uint8_t>(id), 1}));
        m.observe(ws);
        return m.report();
    };
    for (uint64_t b = 1; b <= 40; ++b) put(b, {1, b + 100});
    CHECK(m.report().hist == 32);
    // A gap of 5: what was written before it is still found, at its true age; hist starts over.
    auto r = put(45, {1, 2});
    CHECK(r.hist == 0);
    CHECK(r.age[4] == 1);  // position 1: last written at 40, 5 blocks ago
    CHECK(r.new8 == 1);    // position 2 is new
    r = put(46, {1, 2});
    CHECK(r.hist == 1);
    CHECK(r.age[0] == 2);
    // A gap of more than the window: nothing before it is worth finding.
    r = put(100, {1, 2});
    CHECK(r.hist == 0);
    CHECK(r.new32 == 2);
    // The same block again (a sibling after a reorg), and one that goes back: the window is another branch's.
    r = put(101, {1, 2});
    CHECK(r.age[0] == 2);
    CHECK(r.hist == 1);
    r = put(101, {1, 2});
    CHECK(r.hist == 0);
    CHECK(r.new32 == 2);
    r = put(100, {1, 2});
    CHECK(r.hist == 0);
    CHECK(r.new32 == 2);
    r = put(101, {1, 2});
    CHECK(r.hist == 1);
    CHECK(r.age[0] == 2);
    // The first block of a process: nothing before it.
    WriteCoalescingMeter fresh;
    CHECK_FALSE(fresh.report().valid);
    auto ws = block_at(24'000'000);
    ws.nodes_put.push_back(node(0, {1}));
    fresh.observe(ws);
    CHECK(fresh.report().valid);
    CHECK(fresh.report().hist == 0);
    CHECK(fresh.report().new32 == 1);
}

TEST_CASE("coalescing: accounts and slots are counted by their own keys", "[node][coalesce]") {
    WriteCoalescingMeter m;
    auto b1 = block_at(1);
    b1.accounts.emplace_back(addr(1), AccountRow{});
    b1.accounts.emplace_back(addr(2), std::nullopt);  // a delete is a write
    b1.accounts.emplace_back(addr(1), AccountRow{});  // twice in a block: one row
    b1.storage.emplace_back(addr(1), word(1), word(5));
    b1.storage.emplace_back(addr(1), word(2), word(0));  // a zero is a delete: a write
    b1.storage.emplace_back(addr(2), word(1), word(5));  // the same slot of another account is another row
    m.observe(b1);
    auto r = m.report();
    CHECK(r.acct == 2);
    CHECK(r.slot == 3);
    CHECK(r.nodes == 0);
    CHECK(r.acct_new8 == 2);
    CHECK(r.slot_new32 == 3);
    auto b2 = block_at(2);
    b2.accounts.emplace_back(addr(2), AccountRow{});
    b2.accounts.emplace_back(addr(3), AccountRow{});
    b2.storage.emplace_back(addr(2), word(1), word(6));
    b2.storage.emplace_back(addr(2), word(2), word(6));
    m.observe(b2);
    r = m.report();
    CHECK(r.acct == 2);
    CHECK(r.acct_new8 == 1);
    CHECK(r.acct_new32 == 1);
    CHECK(r.slot == 2);
    CHECK(r.slot_new8 == 1);
}

TEST_CASE("coalescing: a reader never sees half a report", "[node][coalesce]") {
    // The report is read by the engine thread while the commit thread may be storing the next one (it is not, by the
    // order of the pipeline, but the lock is what makes it so): a report read is a whole one, and they never go back.
    WriteCoalescingMeter m;
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> torn{0}, reads{0};
    std::thread reader([&] {
        uint64_t last = 0;
        while (!stop.load()) {
            const CoalesceReport r = m.report();
            if (!r.valid) continue;
            uint32_t sum = 0;
            for (const uint32_t a : r.age) sum += a;
            if (r.nodes - sum != r.new32 || r.block < last || r.nodes != 200) ++torn;
            last = r.block;
            ++reads;
        }
    });
    for (uint64_t b = 1; b <= 300; ++b) {
        auto ws = block_at(b);
        for (uint8_t i = 0; i < 200; ++i) {
            ws.nodes_put.push_back(node(1 + i % 7u, {static_cast<uint8_t>(i % 16), static_cast<uint8_t>(i / 16),
                                                     static_cast<uint8_t>(b % 3)}));
        }
        m.observe(ws);
    }
    stop.store(true);
    reader.join();
    CHECK(torn.load() == 0);
    CHECK(reads.load() > 0);
}

TEST_CASE("coalescing: the report as a JSON object, and what a batch would write", "[node][coalesce]") {
    CoalesceReport r;
    r.valid = true;
    r.block = 24'000'001;
    r.hist = 32;
    r.nodes = 100;
    r.age[0] = 20;
    r.age[1] = 10;
    r.age[2] = 5;
    r.age[7] = 5;
    r.new32 = 60;
    r.new8 = 65;  // (the meter makes these two itself)
    r.acct = 7;
    r.slot = 9;
    r.dirty_kb = 90'000;
    r.retired_kb = 80'000;
    r.cost_us = 412;
    const std::string j = r.json();
    // Valid JSON, whatever else: what a log reader parses.
    const auto parsed = nlohmann::json::parse(j);
    CHECK(parsed["nodes"] == 100);
    CHECK(parsed["new8"] == 65);
    CHECK(parsed["new32"] == 60);
    CHECK(parsed["acct"] == 7);
    CHECK(parsed["slot"] == 9);
    CHECK(parsed["dirty_kb"] == 90000);
    CHECK(parsed["block"] == 24000001);
    CHECK(parsed["hist"] == 32);
    REQUIRE(parsed["age"].is_array());
    CHECK(parsed["age"].size() == 32);
    CHECK(parsed["age"][7] == 5);
    CHECK_FALSE(parsed.contains("dropped"));
    CHECK(j.rfind("{\"nodes\":100,\"new8\":65,\"new32\":60,\"acct\":7,\"slot\":9,", 0) == 0);
    CHECK(j.find("\"dirty_kb\":90000,\"retired_kb\":80000,\"hist\":32,\"block\":24000001,\"cost_us\":412,") !=
          std::string::npos);
    CHECK(j.find("\"dropped\"") == std::string::npos);
    CHECK(j.find(",\"age\":[20,10,5,0,0,0,0,5,0,") != std::string::npos);
    CHECK(j.back() == '}');
    CHECK(std::count(j.begin(), j.end(), '{') == 1);
    CHECK(std::count(j.begin(), j.end(), ',') == 14 + 1 + 31);  // between 15 scalars, before the array, inside it
    r.dropped = 3;
    CHECK(r.json().find("\"cost_us\":412,\"dropped\":3,\"age\"") != std::string::npos);

    // new_k and the aligned batch: the i-th block of a batch writes what the i blocks before it in the batch did not.
    CHECK(r.new_k(0) == 100);
    CHECK(r.new_k(1) == 80);
    CHECK(r.new_k(2) == 70);
    CHECK(r.new_k(3) == 65);
    CHECK(r.new_k(8) == 60);
    CHECK(r.batched_writes(1) == 100);
    CHECK(r.batched_writes(2) == 100 + 80);
    CHECK(r.batched_writes(4) == 100 + 80 + 70 + 65);
    // ...which is never less than the same number of sliding windows of the full length.
    for (unsigned k = 1; k <= 32; ++k) CHECK(r.batched_writes(k) >= uint64_t{k} * r.new_k(k));
}

TEST_CASE("coalescing: a block of real size, its cost and its memory", "[node][coalesce]") {
    // 64 blocks of 30 k positions, 40% of them from a hot set that every block rewrites: the memory the tables take is
    // the point, and the time is printed (the engine thread pays none of it; the commit thread pays this).
    WriteCoalescingMeter m;
    std::mt19937_64 rng{9};
    std::vector<BlockWriteSet::NodePut> hot;
    for (size_t i = 0; i < 12'000; ++i) {
        std::vector<uint8_t> nib(3 + rng() % 8);
        for (auto& x : nib) x = static_cast<uint8_t>(rng() % 16);
        hot.push_back(node(rng() % 50, nib));
    }
    double total_ms = 0;
    uint32_t worst_us = 0;
    for (uint64_t b = 1; b <= 64; ++b) {
        auto ws = block_at(b);
        for (size_t i = 0; i < 30'000; ++i) {
            if (i % 5 < 2) {
                ws.nodes_put.push_back(hot[rng() % hot.size()]);
            } else {
                std::vector<uint8_t> nib(5 + rng() % 5);
                for (auto& x : nib) x = static_cast<uint8_t>(rng() % 16);
                ws.nodes_put.push_back(node(1 + rng() % 20'000, nib));
            }
        }
        for (size_t i = 0; i < 2500; ++i) ws.accounts.emplace_back(addr(rng() % 100'000), AccountRow{});
        for (size_t i = 0; i < 6000; ++i) ws.storage.emplace_back(addr(rng() % 700), word(rng() % 50'000), word(1));
        const auto t0 = std::chrono::steady_clock::now();
        m.observe(ws);
        total_ms += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        worst_us = std::max(worst_us, m.report().cost_us);
    }
    const auto r = m.report();
    std::fprintf(stderr,
                 "[coalesce] 30k positions + 2.5k accounts + 6k slots: %.2f ms per block on average (worst %u us), "
                 "tables %.1f MB, last block: nodes %u new8 %u new32 %u\n",
                 total_ms / 64, worst_us, static_cast<double>(m.bytes()) / (1 << 20), r.nodes, r.new8, r.new32);
    CHECK(r.hist == 32);
    CHECK(r.nodes > 20'000);
    CHECK(r.new32 <= r.new8);
    CHECK(r.new8 < r.nodes);
    CHECK(m.bytes() < (size_t{40} << 20));
    CHECK(total_ms / 64 < 250.0);  // a loose guard against something quadratic, not a speed claim
}

// -------------------------------------------------------------------------------- the pipeline's wiring

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_coalesce_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++) +
                ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

//! A chain in which every rule of the merge is in force from the first block, so a block needs no proof of work
//! and no transactions: withdrawals change the state.
silkworm::ChainConfig test_chain() {
    silkworm::ChainConfig c;
    c.chain_id = 1337;
    c.homestead_block = c.tangerine_whistle_block = c.spurious_dragon_block = c.byzantium_block = 0;
    c.constantinople_block = c.petersburg_block = c.istanbul_block = c.muir_glacier_block = c.berlin_block = 0;
    c.london_block = c.arrow_glacier_block = c.gray_glacier_block = 0;
    c.terminal_total_difficulty = 0;
    c.merge_netsplit_block = 0;
    c.shanghai_time = 0;
    return c;
}

silkworm::BlockHeader base_header() {
    silkworm::BlockHeader h;
    h.number = 1;
    h.ommers_hash = silkworm::kEmptyListHash;
    h.state_root = silkworm::kEmptyRoot;
    h.transactions_root = silkworm::kEmptyRoot;
    h.receipts_root = silkworm::kEmptyRoot;
    h.withdrawals_root = silkworm::kEmptyRoot;
    h.gas_limit = 30'000'000;
    h.gas_used = 15'000'000;
    h.timestamp = 1000;
    h.base_fee_per_gas = 1'000'000'000;
    return h;
}

silkworm::Block make_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                           const evmc::bytes32& state_root) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = addr(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    h.receipts_root = silkworm::kEmptyRoot;
    h.number = parent.number + 1;
    h.gas_limit = parent.gas_limit;
    h.timestamp = parent.timestamp + 12;
    h.prev_randao = word(h.number);
    h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
    h.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    return b;
}

//! A database that holds block 1's header, and a pipeline over it.
struct Rig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<BlockPipeline> pipe;
    silkworm::BlockHeader head = base_header();

    Rig(const char* tag, bool async, bool meter) : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 64;
        o.write_hash_nodes = false;  // as the mainnet node runs
        auto opened = HostDb::open(tmp.path, o);
        REQUIRE(opened.has_value());
        db = std::move(*opened);
        BlockWriteSet ws{};
        ws.number = 1;
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = false;
        pc.keep_witness = 0;
        pc.async_commit = async;
        pc.prefetch_threads = 2;
        pc.prewarm_threads = 2;
        pc.coalesce_meter = meter;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
    }

    //! The block on top of the head, found by running it once with a wrong root (INVALID, nothing written) and then
    //! for real. `senders` are paid by withdrawals.
    BlockPipeline::Outcome next(const std::vector<uint64_t>& recipients) {
        std::vector<silkworm::Withdrawal> w;
        for (const uint64_t r : recipients) {
            silkworm::Withdrawal x;
            x.index = index++;
            x.validator_index = 1000 + r;
            x.address = addr(r);
            x.amount = 1 + r;
            w.push_back(x);
        }
        const auto probe = pipe->execute(make_block(head, w, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        auto blk = make_block(head, w, probe.state_root);
        const auto header = blk.header;
        auto out = pipe->execute(std::move(blk));
        REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
        head = header;
        return out;
    }
    uint64_t index{0};
};

}  // namespace

TEST_CASE("coalescing: BlockPipeline reports each landed block, one block late when the commit is in the background",
          "[node][coalesce][pipeline]") {
    const bool async = GENERATE(true, false);
    CAPTURE(async);
    Rig rig{"wire", async, true};
    // Withdrawals to 12 accounts, a few of them again each block: their trie positions are rewritten.
    const std::vector<std::vector<uint64_t>> plan = {{1, 2, 3, 4, 5, 6},
                                                     {1, 2, 7, 8},
                                                     {1, 9, 10, 11, 12},
                                                     {1, 2, 3},
                                                     {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
                                                     {1},
                                                     {1}};
    uint64_t number = 1;
    for (const auto& recipients : plan) {
        ++number;
        const auto out = rig.next(recipients);
        INFO("block " << number);
        if (!async) {
            // The commit has landed when execute() returns: this block's own report.
            REQUIRE(out.coalesce.valid);
            CHECK(out.coalesce.block == number);
            CHECK(out.coalesce.nodes == out.nodes_put);
            CHECK(out.coalesce.nodes > 0);
            CHECK(out.coalesce.acct == recipients.size());
            CHECK(out.coalesce.dirty_kb > 0);
            CHECK(out.coalesce.hist == std::min<uint64_t>(number - 2, 32));
            CHECK(out.coalesce.cost_us < 1'000'000);
        } else if (number == 2) {
            CHECK_FALSE(out.coalesce.valid);  // nothing has landed before block 2
        } else {
            // The previous block's, whose commit execute() joined at its start.
            REQUIRE(out.coalesce.valid);
            CHECK(out.coalesce.block == number - 1);
            CHECK(out.coalesce.acct == plan[number - 3].size());
            CHECK(out.coalesce.nodes > 0);
            CHECK(out.coalesce.dirty_kb > 0);
        }
        // Whatever the mode, the JSON is the report's.
        if (out.coalesce.valid) {
            CHECK(out.coalesce.json().rfind("{\"nodes\":", 0) == 0);
        }
    }
    // Block 5 rewrites 12 accounts that blocks 3 and 4 wrote: the trie positions above them recur.
    REQUIRE(rig.pipe->sync().has_value());
}

TEST_CASE("coalescing: the meter's blocks coalesce like the trie says", "[node][coalesce][pipeline]") {
    // One account rewritten every block: its whole path from the root is rewritten each time, so after the first
    // block nothing it writes is new, and the same positions come out at every age.
    Rig rig{"same", false, true};
    CoalesceReport last;
    for (int i = 0; i < 6; ++i) {
        const auto out = rig.next({1});
        REQUIRE(out.coalesce.valid);
        last = out.coalesce;
        if (i == 0) CHECK(last.new8 == last.nodes);
    }
    CHECK(last.nodes > 0);
    CHECK(last.new8 == 0);
    CHECK(last.age[0] == last.nodes);  // all of it written by the block before
    CHECK(last.hist == 5);
}

TEST_CASE("coalescing: with the meter off the pipeline reports nothing", "[node][coalesce][pipeline]") {
    Rig rig{"off", false, false};
    for (int i = 0; i < 3; ++i) {
        const auto out = rig.next({1, 2});
        CHECK_FALSE(out.coalesce.valid);
    }
}
