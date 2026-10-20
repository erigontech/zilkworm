// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// SharedNodeCache (prefetch.hpp): the trie-node cache that lives across blocks.
//
// What keeps it correct is a set of rules that span files and that nothing else
// enforces:
//   - apply(ws) mirrors what HostDb::commit_block writes: a put_node_at for every
//     entry of ws.nodes_put, in vector order (commit_block's stable sort leaves
//     the last write of a repeated position standing), and no commit deletes a row;
//   - every other writer of node rows (unwind_to, apply_diff) is preceded by
//     invalidate(), and the cache is tagged again with bind() afterwards;
//   - the cache serves, and takes fills, only while it is tagged with the head the
//     database is at.
// Break one and the cache serves a row the database no longer holds; with the
// hash-keyed node table off that is a missing-node fold failure on every block
// that touches the position, which only the re-run before a verdict absorbs.
//
// The first half drives the cache alone against a model database that, like
// commit_block, only ever puts. The second half drives it against a real HostDb.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/prefetch.hpp>

using namespace zilkworm::host;
using zilkworm::host::prefetch::CachedNode;
using zilkworm::host::prefetch::SharedNodeCache;
using zilkworm::host::prefetch::warm_path;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

using Path = std::vector<uint8_t>;  // nibbles, relative to the trie's root

constexpr size_t kShards = SharedNodeCache::kShards;

evmc::bytes32 h32(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    h.bytes[0] = 0xA5;
    return h;
}

std::span<const uint8_t> nibbles(const Path& p) { return {p.data(), p.size()}; }

//! The row identity: what HostDb keys a node row by.
std::string row_key(const evmc::bytes32& owner, const Path& path) {
    uint8_t kb[kMemKeyMax];
    const size_t n = encode_mem_key(owner, nibbles(path), kb);
    return std::string{reinterpret_cast<const char*>(kb), n};
}

//! What the cache charges for an entry against its byte budget.
size_t charge(const std::string& key, size_t rlp_len) {
    return key.size() + rlp_len + SharedNodeCache::kEntryOverhead;
}

struct Row {
    evmc::bytes32 hash{};
    Bytes rlp;
    bool operator==(const Row&) const = default;
};

Row make_row(uint64_t tag, size_t len) {
    Row r;
    r.hash = h32(tag);
    r.rlp.assign(len, static_cast<uint8_t>(tag));
    return r;
}

struct Pos {
    evmc::bytes32 owner{};
    Path path;
    std::string key() const { return row_key(owner, path); }
};

BlockWriteSet::NodePut make_put(const Pos& p, const Row& r) {
    BlockWriteSet::NodePut np{};
    np.owner = p.owner;
    np.hash = r.hash;
    np.rlp = r.rlp;
    np.path_len = static_cast<uint8_t>(p.path.size());
    std::copy(p.path.begin(), p.path.end(), np.path.begin());
    return np;
}

//! A write set of the shape apply() looks at: its number, its hash, its parent's
//! hash, and the node writes.
BlockWriteSet make_ws(uint64_t number, const evmc::bytes32& block_hash, const evmc::bytes32& parent_hash,
                      std::vector<BlockWriteSet::NodePut> puts = {}) {
    BlockWriteSet ws{};
    ws.number = number;
    ws.block_hash = block_hash;
    ws.header.number = number;
    ws.header.parent_hash = parent_hash;
    ws.nodes_put = std::move(puts);
    return ws;
}

//! What a database that only ever puts holds: the node rows. commit() is what
//! commit_block does with ws.nodes_put -- in vector order, so the last write of a
//! position is the one that stands.
struct ModelDb {
    std::map<std::string, Row> rows;
    void commit(const BlockWriteSet& ws) {
        for (const auto& np : ws.nodes_put) {
            const Path p(np.path.begin(), np.path.begin() + np.path_len);
            rows[row_key(np.owner, p)] = Row{np.hash, np.rlp};
        }
    }
    const Row* find(const Pos& p) const {
        const auto it = rows.find(p.key());
        return it == rows.end() ? nullptr : &it->second;
    }
};

using Held = std::optional<std::pair<evmc::bytes32, Bytes>>;
Held get(const SharedNodeCache& c, const Pos& p) { return c.lookup(p.owner, nibbles(p.path)); }
void offer(SharedNodeCache& c, const Pos& p, const Row& r) {
    c.fill(p.owner, nibbles(p.path), r.hash, ByteView{r.rlp.data(), r.rlp.size()});
}
bool holds(const SharedNodeCache& c, const Pos& p, const Row& r) {
    const auto g = get(c, p);
    return g && node_hash_matches(g->first, r.hash) && g->second == r.rlp;
}

//! Probes every position of `universe` and checks what the cache answers
//! against the database: a hit must be the row the database holds, the entry
//! count must be the number of hits, and the accounted bytes must be what those
//! entries cost and within the budget.
struct Audit {
    size_t hits{0};
    size_t wrong{0};
    size_t charged{0};
};
Audit audit(const SharedNodeCache& c, const ModelDb& db, const std::vector<Pos>& universe) {
    Audit a;
    for (const auto& p : universe) {
        const auto g = get(c, p);
        if (!g) continue;
        ++a.hits;
        const Row* row = db.find(p);
        if (row == nullptr || !node_hash_matches(g->first, row->hash) || row->rlp != g->second) ++a.wrong;
        a.charged += charge(p.key(), g->second.size());
    }
    return a;
}

//! Every position of the small trie the model tests use: three owners (the
//! account trie and two storage tries), paths of 0 to 3 nibbles over {0..3}.
std::vector<Pos> small_universe() {
    std::vector<Pos> u;
    for (uint64_t o = 0; o < 3; ++o) {
        const evmc::bytes32 owner = o == 0 ? evmc::bytes32{} : h32(o);
        u.push_back({owner, {}});
        for (uint8_t a = 0; a < 4; ++a) {
            u.push_back({owner, {a}});
            for (uint8_t b = 0; b < 4; ++b) {
                u.push_back({owner, {a, b}});
                for (uint8_t c = 0; c < 4; ++c) u.push_back({owner, {a, b, c}});
            }
        }
    }
    return u;
}

constexpr size_t kAmple = kShards * (64 << 10);  // nothing is evicted
constexpr size_t kTight = kShards * 512;          // a couple of entries per shard

}  // namespace

// ------------------------------------------------------------ the cache alone

TEST_CASE("SharedNodeCache with no budget does nothing", "[node][prefetch][sharednodecache]") {
    SharedNodeCache c{0};
    CHECK_FALSE(c.enabled());
    const Pos p{evmc::bytes32{}, {1, 2}};
    const Row r = make_row(1, 40);
    c.bind(1, h32(1));
    offer(c, p, r);
    CHECK_FALSE(get(c, p).has_value());
    c.apply(make_ws(2, h32(2), h32(1), {make_put(p, r)}));
    c.invalidate();
    CHECK(c.entries() == 0);
    CHECK(c.bytes() == 0);
    const auto s = c.stats();
    CHECK(s.fills == 0);
    CHECK(s.hits == 0);
    CHECK(s.misses == 0);
    CHECK(s.clears == 0);
}

TEST_CASE("SharedNodeCache serves nothing and takes no fills until it is tagged",
          "[node][prefetch][sharednodecache]") {
    SharedNodeCache c{kAmple};
    CHECK(c.enabled());
    const Pos p{evmc::bytes32{}, {1, 2}};
    const Row r = make_row(1, 40);

    offer(c, p, r);  // not tagged: refused
    CHECK(c.entries() == 0);
    CHECK_FALSE(get(c, p).has_value());

    c.bind(7, h32(7));
    CHECK_FALSE(get(c, p).has_value());  // tagged, and nothing was kept from before
    offer(c, p, r);
    CHECK(c.entries() == 1);
    CHECK(holds(c, p, r));
}

TEST_CASE("SharedNodeCache fills only absent positions, and lookup hands out a copy",
          "[node][prefetch][sharednodecache]") {
    SharedNodeCache c{kAmple};
    c.bind(1, h32(1));
    const Pos p{h32(9), {3, 3}};
    const Row first = make_row(1, 40);
    const Row second = make_row(2, 55);

    offer(c, p, first);
    offer(c, p, second);  // mdbx answered the same position twice (two threads): the first stands
    CHECK(c.entries() == 1);
    CHECK(c.stats().fills == 1);
    CHECK(holds(c, p, first));

    auto copy = get(c, p);
    REQUIRE(copy.has_value());
    c.invalidate();  // frees the entry the copy was made from
    CHECK(node_hash_matches(copy->first, first.hash));
    CHECK(copy->second == first.rlp);
}

TEST_CASE("SharedNodeCache::bind keeps its entries only for the exact head it was built for",
          "[node][prefetch][sharednodecache]") {
    SharedNodeCache c{kAmple};
    const Pos p{evmc::bytes32{}, {5}};
    const Row r = make_row(1, 40);
    c.bind(5, h32(0xA));
    offer(c, p, r);
    REQUIRE(c.entries() == 1);

    const auto clears = c.stats().clears;
    c.bind(5, h32(0xA));  // the head the database is at: unchanged
    CHECK(c.entries() == 1);
    CHECK(c.stats().clears == clears);
    CHECK(holds(c, p, r));

    c.bind(5, h32(0xB));  // same height, another block: a reorg the cache never saw
    CHECK(c.entries() == 0);
    CHECK(c.stats().clears > clears);
    offer(c, p, r);  // and it now serves the new head
    CHECK(holds(c, p, r));

    c.bind(6, h32(0xB));  // same hash, another height
    CHECK(c.entries() == 0);
    offer(c, p, r);
    c.bind(4, h32(0xB));  // behind: after an unwind the cache cannot be trusted either
    CHECK(c.entries() == 0);
    CHECK(c.bytes() == 0);
}

TEST_CASE("SharedNodeCache::invalidate drops everything and is inert until the next bind",
          "[node][prefetch][sharednodecache]") {
    SharedNodeCache c{kAmple};
    const Pos p{evmc::bytes32{}, {1}};
    const Pos q{evmc::bytes32{}, {1, 0}};  // packs to the same bytes as {1}: only the length tells them apart
    const Row r = make_row(1, 40);
    c.bind(1, h32(1));
    offer(c, p, r);
    offer(c, q, r);
    REQUIRE(c.entries() == 2);

    c.invalidate();
    CHECK(c.entries() == 0);
    CHECK(c.bytes() == 0);
    const auto s0 = c.stats();
    CHECK_FALSE(get(c, p).has_value());
    offer(c, p, r);
    CHECK(c.entries() == 0);
    CHECK(c.stats().fills == s0.fills);
    CHECK(c.stats().misses == s0.misses);  // a lookup on an untagged cache is not a miss: it was not asked of the cache

    c.bind(1, h32(1));  // the database head, whatever the tag was before
    offer(c, p, r);
    CHECK(c.entries() == 1);
    CHECK(holds(c, p, r));
    CHECK_FALSE(get(c, q).has_value());
}

TEST_CASE("SharedNodeCache::apply keeps the cache only when the block follows the tagged head",
          "[node][prefetch][sharednodecache]") {
    const Pos p{evmc::bytes32{}, {1, 2}};
    const Row r = make_row(1, 40);
    auto fresh = [&](SharedNodeCache& c) {
        c.bind(5, h32(0xA));
        offer(c, p, r);
        REQUIRE(c.entries() == 1);
    };

    SECTION("number + 1 and the tagged hash as parent: kept, and moved to the block") {
        SharedNodeCache c{kAmple};
        fresh(c);
        c.apply(make_ws(6, h32(0xB), h32(0xA)));
        CHECK(holds(c, p, r));
        const auto clears = c.stats().clears;
        c.bind(6, h32(0xB));  // tagged with the block just committed
        CHECK(c.entries() == 1);
        CHECK(c.stats().clears == clears);
        // ...and the next block follows it in turn.
        c.apply(make_ws(7, h32(0xC), h32(0xB)));
        CHECK(holds(c, p, r));
    }
    SECTION("another parent hash: dropped, and tagged with the block all the same") {
        SharedNodeCache c{kAmple};
        fresh(c);
        c.apply(make_ws(6, h32(0xB), h32(0xEE)));
        CHECK(c.entries() == 0);
        offer(c, p, r);  // serves the committed head
        CHECK(holds(c, p, r));
        c.bind(6, h32(0xB));
        CHECK(c.entries() == 1);
    }
    SECTION("a gap in the numbers: dropped") {
        SharedNodeCache c{kAmple};
        fresh(c);
        c.apply(make_ws(7, h32(0xB), h32(0xA)));
        CHECK(c.entries() == 0);
        CHECK(c.bytes() == 0);
    }
    SECTION("an untagged cache is brought to the committed head, empty") {
        SharedNodeCache c{kAmple};
        c.apply(make_ws(6, h32(0xB), h32(0xA)));
        CHECK(c.entries() == 0);
        offer(c, p, r);
        CHECK(holds(c, p, r));
        c.bind(6, h32(0xB));
        CHECK(c.entries() == 1);
    }
    SECTION("an invalidated cache is brought to the committed head, empty") {
        SharedNodeCache c{kAmple};
        fresh(c);
        c.invalidate();
        c.apply(make_ws(6, h32(0xB), h32(0xA)));  // a re-run's commit after a fold failure
        CHECK(c.entries() == 0);
        offer(c, p, r);
        CHECK(holds(c, p, r));
    }
}

TEST_CASE("SharedNodeCache::apply overwrites held positions in write order and never inserts",
          "[node][prefetch][sharednodecache]") {
    SharedNodeCache c{kAmple};
    const evmc::bytes32 acct{};
    const Pos p1{acct, {1, 2}}, p2{acct, {1, 2, 3}}, p3{h32(4), {}};
    const Pos unknown{acct, {9}};
    const Pos same_bytes_other_len{acct, {1, 2, 0}};  // packs like {1,2}: a different position
    const Row v1 = make_row(1, 40), v2 = make_row(2, 60), v3 = make_row(3, 70), v4 = make_row(4, 33);
    c.bind(1, h32(1));
    offer(c, p1, v1);
    offer(c, p2, v1);
    offer(c, p3, v1);
    offer(c, same_bytes_other_len, v1);
    REQUIRE(c.entries() == 4);

    // One block: p1 written twice (the later one stands), p2 once, p3 not at all,
    // and a position the cache never held.
    c.apply(make_ws(2, h32(2), h32(1),
                    {make_put(p1, v2), make_put(unknown, v2), make_put(p2, v4), make_put(p1, v3)}));

    CHECK(holds(c, p1, v3));
    CHECK(holds(c, p2, v4));
    CHECK(holds(c, p3, v1));                  // untouched
    CHECK(holds(c, same_bytes_other_len, v1));  // a key that packs alike is not the position
    CHECK_FALSE(get(c, unknown).has_value());  // an absent position is not recorded...
    CHECK(c.entries() == 4);                   // ...so a later write that creates it leaves no stale "absent"
    CHECK(c.stats().overwrites == 3);          // the three writes to held positions
    size_t expected = 0;
    expected += charge(p1.key(), v3.rlp.size());
    expected += charge(p2.key(), v4.rlp.size());
    expected += charge(p3.key(), v1.rlp.size());
    expected += charge(same_bytes_other_len.key(), v1.rlp.size());
    CHECK(c.bytes() == expected);  // the sizes followed the overwrites

    // The block after it creates the position the cache did not hold: still not inserted,
    // and what mdbx then answers can be offered and sticks.
    c.apply(make_ws(3, h32(3), h32(2), {make_put(unknown, v3)}));
    CHECK_FALSE(get(c, unknown).has_value());
    offer(c, unknown, v3);
    CHECK(holds(c, unknown, v3));
    c.apply(make_ws(4, h32(4), h32(3), {make_put(unknown, v4)}));
    CHECK(holds(c, unknown, v4));  // held now, so it follows the block
}

TEST_CASE("SharedNodeCache stays within its byte budget and evicts what was not used",
          "[node][prefetch][sharednodecache]") {
    SECTION("fills") {
        SharedNodeCache c{kTight};
        c.bind(1, h32(1));
        ModelDb db;
        std::vector<Pos> all;
        for (uint64_t i = 0; i < 20000; ++i) {
            Pos p{h32(i % 7), {static_cast<uint8_t>(i & 15), static_cast<uint8_t>((i >> 4) & 15),
                               static_cast<uint8_t>((i >> 8) & 15), static_cast<uint8_t>((i >> 12) & 15)}};
            const Row r = make_row(i, 20 + static_cast<size_t>(i % 90));
            db.rows[p.key()] = r;
            offer(c, p, r);
            all.push_back(std::move(p));
            if (i % 101 == 0) REQUIRE(c.bytes() <= kTight);
        }
        CHECK(c.bytes() <= kTight);
        CHECK(c.stats().fills == 20000);
        CHECK(c.stats().evictions > 0);
        const auto a = audit(c, db, all);
        CHECK(a.wrong == 0);
        CHECK(a.hits == c.entries());   // nothing is held that was not asked about
        CHECK(a.charged == c.bytes());  // the accounted bytes are what the entries cost
        CHECK(a.hits > 0);
        CHECK(a.hits < 20000);
    }
    SECTION("overwrites that grow an entry") {
        SharedNodeCache c{kTight};
        c.bind(1, h32(1));
        ModelDb db;
        std::vector<Pos> all;
        std::vector<BlockWriteSet::NodePut> puts;
        for (uint64_t i = 0; i < 400; ++i) {
            Pos p{h32(i % 5), {static_cast<uint8_t>(i & 15), static_cast<uint8_t>((i >> 4) & 15)}};
            const Row r = make_row(i, 30);
            if (db.rows.contains(p.key())) continue;
            db.rows[p.key()] = r;
            offer(c, p, r);
            puts.push_back(make_put(p, make_row(i + 1000, 400)));  // 13x the size
            all.push_back(std::move(p));
        }
        const auto before = c.entries();
        REQUIRE(before > 0);
        const auto ws = make_ws(2, h32(2), h32(1), puts);
        db.commit(ws);
        c.apply(ws);
        CHECK(c.bytes() <= kTight);  // growing entries evict instead of overshooting
        const auto a = audit(c, db, all);
        CHECK(a.wrong == 0);
        CHECK(a.hits == c.entries());
        CHECK(a.charged == c.bytes());
    }
    SECTION("an entry larger than a shard's budget is not kept") {
        SharedNodeCache c{kTight};
        c.bind(1, h32(1));
        const Pos small{evmc::bytes32{}, {1}}, huge{evmc::bytes32{}, {2}};
        offer(c, small, make_row(1, 20));
        offer(c, huge, make_row(2, 4096));
        CHECK_FALSE(get(c, huge).has_value());
        CHECK(c.bytes() <= kTight);
    }
    SECTION("entries used since the clock hand last passed survive a storm of fills") {
        // About twenty entries per shard, so a shard's clock has room to give second chances.
        SharedNodeCache c{kShards * 4500};
        c.bind(1, h32(1));
        auto cold = [&](uint64_t i) { offer(c, Pos{h32(5000 + i), {2}}, make_row(i, 60)); };
        uint64_t next = 0;
        for (; next < 10000; ++next) cold(next);  // fill every shard and let the hands pass
        std::vector<Pos> hot, control;
        for (uint64_t i = 0; i < 64; ++i) {
            hot.push_back({h32(1000 + i), {1}});
            control.push_back({h32(2000 + i), {1}});
            offer(c, hot.back(), make_row(i, 60));
            offer(c, control.back(), make_row(i, 60));
        }
        for (; next < 50000; ++next) {
            cold(next);
            if (next % 32 == 0) {
                for (const auto& h : hot) (void)get(c, h);  // the hot set keeps being asked for
            }
        }
        size_t hot_kept = 0, control_kept = 0;
        for (uint64_t i = 0; i < 64; ++i) {
            if (get(c, hot[i])) ++hot_kept;
            if (get(c, control[i])) ++control_kept;
        }
        CHECK(c.stats().evictions > 0);
        // A clock, not a perfect LRU: a sweep that finds every entry used (new entries start
        // used) evicts the oldest whatever it is, so some hot entries go. What must hold is that
        // used entries outlast the ones nobody asks for again, which first-in-first-out would
        // not give: after this many evictions it keeps neither.
        CHECK(hot_kept >= 32);
        CHECK(control_kept * 4 < hot_kept);
    }
}

// ------------------------------------------------- against a database that only puts

TEST_CASE("SharedNodeCache never serves a row the database does not hold (model-based)",
          "[node][prefetch][sharednodecache]") {
    const size_t budget = GENERATE(as<size_t>{}, kTight, kAmple);
    const uint64_t seed = GENERATE(as<uint64_t>{}, 1, 2, 3, 4, 5, 6);
    CAPTURE(budget, seed);
    std::mt19937_64 rng{seed};
    const auto universe = small_universe();
    auto pick = [&]() -> const Pos& { return universe[rng() % universe.size()]; };

    SharedNodeCache c{budget};
    ModelDb db;
    uint64_t number = 10;
    evmc::bytes32 head = h32(10);
    c.bind(number, head);
    uint64_t tag = 100;

    size_t checks = 0;
    for (int step = 0; step < 600; ++step) {
        const unsigned op = static_cast<unsigned>(rng() % 100);
        if (op < 45) {
            // A read, the way warm_path does it: the cache first, mdbx on a miss, and
            // what mdbx answered is offered to the cache.
            const Pos& p = pick();
            const Row* row = db.find(p);
            if (const auto g = get(c, p)) {
                REQUIRE(row != nullptr);
                REQUIRE(node_hash_matches(g->first, row->hash));
                REQUIRE(g->second == row->rlp);
            } else if (row != nullptr) {
                offer(c, p, *row);
            }
        } else if (op < 75) {
            // A block commits: the node writes land in order, and then the cache follows.
            std::vector<BlockWriteSet::NodePut> puts;
            const size_t n = 1 + rng() % 12;
            for (size_t i = 0; i < n; ++i) puts.push_back(make_put(pick(), make_row(++tag, 1 + rng() % 150)));
            const evmc::bytes32 block_hash = h32(++tag);
            const auto ws = make_ws(number + 1, block_hash, head, std::move(puts));
            db.commit(ws);
            c.apply(ws);
            ++number;
            head = block_hash;
        } else if (op < 85) {
            c.bind(number, head);  // refresh_head with nothing moved
        } else if (op < 92) {
            // An unwind or a diff: rows change under the cache, and invalidate() came first.
            c.invalidate();
            for (size_t i = 0, n = 1 + rng() % 20; i < n; ++i) {
                const Pos& p = pick();
                if (rng() % 3 == 0) db.rows.erase(p.key());
                else db.rows[p.key()] = make_row(++tag, 1 + rng() % 150);
            }
            if (number > 5 && rng() % 2 == 0) --number;
            head = h32(++tag);
            offer(c, pick(), make_row(1, 10));  // not tagged: refused
            REQUIRE(c.entries() == 0);
            c.bind(number, head);
        } else {
            // A fold failure: the cache is dropped and the block re-runs from the database.
            c.invalidate();
            REQUIRE(c.entries() == 0);
            const Pos& p = pick();
            if (const Row* row = db.find(p)) offer(c, p, *row);
            REQUIRE(c.entries() == 0);
            REQUIRE_FALSE(get(c, p).has_value());
        }
        if (step % 20 == 0) {
            const auto a = audit(c, db, universe);
            REQUIRE(a.wrong == 0);
            REQUIRE(a.hits == c.entries());
            REQUIRE(a.charged == c.bytes());
            REQUIRE(c.bytes() <= budget);
            ++checks;
        }
    }
    CHECK(checks > 0);
}

// ------------------------------------------------------------ concurrent readers

TEST_CASE("SharedNodeCache serves concurrent readers that also fill it", "[node][prefetch][sharednodecache]") {
    // lookup() and fill() are what the warming threads call, all at once, under one tag;
    // apply(), bind() and invalidate() are ordered against them by the pipeline.
    constexpr size_t kBudget = kShards * 6000;  // a few thousand entries of ~12000 positions
    SharedNodeCache c{kBudget};
    c.bind(1, h32(1));

    std::vector<Pos> universe;
    std::vector<Row> rows;
    ModelDb db;
    for (uint64_t i = 0; i < 12000; ++i) {
        Pos p{h32(i % 4), {static_cast<uint8_t>(i & 15), static_cast<uint8_t>((i >> 4) & 15),
                           static_cast<uint8_t>((i >> 8) & 15), static_cast<uint8_t>((i >> 12) & 3)}};
        if (db.rows.contains(p.key())) continue;
        Row r = make_row(i, 20 + static_cast<size_t>((i * 37) % 300));
        db.rows[p.key()] = r;
        universe.push_back(std::move(p));
        rows.push_back(std::move(r));
    }

    constexpr unsigned kThreads = 8;
    constexpr uint64_t kOps = 30000;
    std::atomic<uint64_t> wrong{0}, lookups{0};
    std::atomic<unsigned> ready{0};
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            std::mt19937_64 rng{0xC0FFEEull + t};
            ready.fetch_add(1);
            while (ready.load() < kThreads) std::this_thread::yield();
            uint64_t bad = 0;
            for (uint64_t i = 0; i < kOps; ++i) {
                // Overlapping working sets: every thread favours the first half, so the
                // same positions are looked up, filled and evicted by several at once.
                const size_t idx = (rng() % 4 != 0) ? rng() % (universe.size() / 2) : rng() % universe.size();
                const Pos& p = universe[idx];
                const Row& row = rows[idx];
                if (const auto g = get(c, p)) {
                    if (!node_hash_matches(g->first, row.hash) || g->second != row.rlp) ++bad;
                } else {
                    offer(c, p, row);
                }
            }
            lookups.fetch_add(kOps);
            wrong.fetch_add(bad);
        });
    }
    for (auto& th : threads) th.join();

    CHECK(wrong.load() == 0);
    const auto s = c.stats();
    CHECK(s.hits + s.misses == lookups.load());
    CHECK(s.misses > 0);
    CHECK(s.hits > 0);
    CHECK(s.evictions > 0);
    CHECK(c.bytes() <= kBudget);
    const auto a = audit(c, db, universe);
    CHECK(a.wrong == 0);
    CHECK(a.hits == c.entries());
    CHECK(a.charged == c.bytes());
}

// ------------------------------------------------------------- against a real HostDb

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_sharednodes_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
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
        o.map_size = 256ull << 20;  // the tests do not need 2 TB of address space
        o.retention = 8;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

void commit(HostDb& db, const BlockWriteSet& ws) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    REQUIRE(db.commit_block(*w, ws).has_value());
    REQUIRE(w->commit().has_value());
}

//! What the database holds at a position, as mdbx answers a reader.
std::optional<Row> db_row(const HostDb& db, const Pos& p) {
    auto r = db.begin_read();
    REQUIRE(r.has_value());
    const auto n = db.get_node_at(*r, p.owner, nibbles(p.path));
    if (!n) return std::nullopt;
    return Row{n->first, Bytes{n->second.begin(), n->second.end()}};
}

//! What a warm_path read of the database does with the cache: offers what it found.
void read_into(const HostDb& db, SharedNodeCache& c, const std::vector<Pos>& universe) {
    for (const auto& p : universe) {
        if (const auto row = db_row(db, p)) offer(c, p, *row);
    }
}

//! The cache against the database over the whole universe: a hit must be the row
//! mdbx holds.
void expect_consistent(const HostDb& db, const SharedNodeCache& c, const std::vector<Pos>& universe) {
    for (const auto& p : universe) {
        const auto g = get(c, p);
        if (!g) continue;
        const auto row = db_row(db, p);
        REQUIRE(row.has_value());
        CHECK(node_hash_matches(g->first, row->hash));
        CHECK(g->second == row->rlp);
    }
}

}  // namespace

TEST_CASE("SharedNodeCache follows HostDb::commit_block, including a repeated position and a deleted account",
          "[node][prefetch][sharednodecache][hostdb]") {
    TempDb tmp{"commit"};
    auto db = tmp.open();
    const evmc::bytes32 acct{};
    evmc::address victim{};
    victim.bytes[19] = 0x42;
    // A storage trie's owner is the hash of its account's address, which is how the pipeline names it
    // and so how a delete of a dead account's trie would find its rows.
    const evmc::bytes32 victim_trie = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{victim.bytes, 20}));

    const std::vector<Pos> universe{
        {acct, {}}, {acct, {1}}, {acct, {1, 2}}, {acct, {1, 2, 3}}, {acct, {3}}, {acct, {7}},
        {victim_trie, {}}, {victim_trie, {5}}, {victim_trie, {5, 5}},
    };
    // Block 1 writes the first six positions of each trie that exist and the victim's account.
    auto ws1 = make_ws(1, h32(1), evmc::bytes32{});
    for (size_t i : {0u, 1u, 2u, 3u, 4u, 6u, 7u}) ws1.nodes_put.push_back(make_put(universe[i], make_row(i + 1, 40 + i)));
    ws1.state_root = h32(101);
    AccountRow row{};
    row.nonce = 1;
    row.balance = 5;
    ws1.accounts.emplace_back(victim, row);
    ws1.undo.accounts.emplace_back(victim, std::nullopt);
    commit(*db, ws1);

    SharedNodeCache c{kAmple};
    c.bind(1, h32(1));
    read_into(*db, c, universe);
    REQUIRE(c.entries() == 7);
    expect_consistent(*db, c, universe);

    // Block 2: {1,2} rewritten; {1,2,3} written twice in one block (the later one stands, which
    // commit_block's stable sort preserves); {7} and the victim's {5,5} created; the victim
    // account deleted. (commit_block removes no trie row. If it ever does -- node_key.hpp anticipates
    // a range delete of a deleted account's storage trie -- the victim's rows are the ones it takes,
    // and the cache must mirror that: this check is what fails.)
    auto ws2 = make_ws(2, h32(2), h32(1));
    ws2.nodes_put.push_back(make_put(universe[3], make_row(50, 61)));
    ws2.nodes_put.push_back(make_put(universe[2], make_row(51, 62)));
    ws2.nodes_put.push_back(make_put(universe[3], make_row(52, 63)));
    ws2.nodes_put.push_back(make_put(universe[5], make_row(53, 64)));
    ws2.nodes_put.push_back(make_put(universe[8], make_row(54, 65)));
    ws2.state_root = h32(102);
    ws2.accounts.emplace_back(victim, std::nullopt);
    ws2.undo.accounts.emplace_back(victim, row);
    commit(*db, ws2);
    c.apply(ws2);

    expect_consistent(*db, c, universe);
    CHECK(holds(c, universe[3], make_row(52, 63)));  // the last write of the repeated position
    CHECK(holds(c, universe[2], make_row(51, 62)));
    CHECK_FALSE(get(c, universe[5]).has_value());    // created by the block: not held, so not inserted
    CHECK_FALSE(get(c, universe[8]).has_value());
    CHECK(c.entries() == 7);

    // What mdbx answers for the positions the cache did not hold is offered and agrees.
    read_into(*db, c, universe);
    expect_consistent(*db, c, universe);
    CHECK(c.entries() == 9);

    // The next block follows, and so on.
    auto ws3 = make_ws(3, h32(3), h32(2));
    ws3.nodes_put.push_back(make_put(universe[5], make_row(60, 33)));
    ws3.nodes_put.push_back(make_put(universe[0], make_row(61, 34)));
    ws3.state_root = h32(103);
    commit(*db, ws3);
    c.apply(ws3);
    expect_consistent(*db, c, universe);
    CHECK(holds(c, universe[5], make_row(60, 33)));
}

TEST_CASE("SharedNodeCache after an unwind: invalidate, unwind_to, bind, and the replacement branch",
          "[node][prefetch][sharednodecache][hostdb]") {
    TempDb tmp{"unwind"};
    auto db = tmp.open();
    const evmc::bytes32 acct{};
    const std::vector<Pos> universe{{acct, {}}, {acct, {1}}, {acct, {2}}, {acct, {2, 2}}};

    auto ws1 = make_ws(1, h32(1), evmc::bytes32{});
    ws1.nodes_put.push_back(make_put(universe[0], make_row(1, 40)));
    ws1.nodes_put.push_back(make_put(universe[1], make_row(2, 41)));
    ws1.state_root = h32(101);
    commit(*db, ws1);

    SharedNodeCache c{kAmple};
    c.bind(1, h32(1));
    read_into(*db, c, universe);

    // Block 2 rewrites {} and {1} and creates {2}; the cache follows, and then reads {2}.
    auto ws2 = make_ws(2, h32(2), h32(1));
    ws2.nodes_put.push_back(make_put(universe[0], make_row(3, 50)));
    ws2.nodes_put.push_back(make_put(universe[1], make_row(4, 51)));
    ws2.nodes_put.push_back(make_put(universe[2], make_row(5, 52)));
    ws2.state_root = h32(102);
    commit(*db, ws2);
    c.apply(ws2);
    read_into(*db, c, universe);
    expect_consistent(*db, c, universe);
    REQUIRE(holds(c, universe[2], make_row(5, 52)));

    // The unwind deletes {2} and puts the old rows back; the pipeline invalidates before
    // it, and refresh_head() tags the cache with the head the database is at.
    c.invalidate();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 1).has_value());
        REQUIRE(w->commit().has_value());
    }
    c.bind(1, h32(1));
    CHECK(c.entries() == 0);
    read_into(*db, c, universe);
    expect_consistent(*db, c, universe);
    CHECK(holds(c, universe[0], make_row(1, 40)));
    CHECK_FALSE(get(c, universe[2]).has_value());  // gone from the database, and never served

    // The replacement block 2' creates {2} with another node.
    auto ws2b = make_ws(2, h32(0x22), h32(1));
    ws2b.nodes_put.push_back(make_put(universe[2], make_row(6, 53)));
    ws2b.nodes_put.push_back(make_put(universe[3], make_row(7, 54)));
    ws2b.state_root = h32(0x1022);
    commit(*db, ws2b);
    c.apply(ws2b);
    expect_consistent(*db, c, universe);
    read_into(*db, c, universe);
    expect_consistent(*db, c, universe);
    CHECK(holds(c, universe[2], make_row(6, 53)));
}

namespace {

//! A branch node (17 items) whose child at `child` is a 32-byte reference.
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
    out.push_back(static_cast<uint8_t>(0xC0 + payload.size()));  // 49 bytes: a short list
    out += payload;
    return out;
}

//! A leaf node: [hex-prefix(leaf, even length), value].
Bytes rlp_leaf(uint8_t marker) {
    const Bytes payload{0x82, 0x20, marker, 0x83, 0x01, 0x02, 0x03};
    Bytes out;
    out.push_back(static_cast<uint8_t>(0xC0 + payload.size()));
    out += payload;
    return out;
}

bool same(const std::vector<CachedNode>& a, const std::vector<CachedNode>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].key != b[i].key || a[i].hash != b[i].hash || a[i].rlp != b[i].rlp) return false;
    }
    return true;
}

}  // namespace

TEST_CASE("warm_path through the SharedNodeCache reads the same nodes as warm_path from mdbx",
          "[node][prefetch][sharednodecache][hostdb]") {
    TempDb tmp{"warm"};
    auto db = tmp.open();
    const evmc::bytes32 acct{};
    evmc::bytes32 key{};
    key.bytes[0] = 0x3F;  // nibbles 3, 15, ...: the walk goes root -> {3}

    const Pos root{acct, {}}, leaf{acct, {3}};
    auto ws1 = make_ws(1, h32(1), evmc::bytes32{});
    ws1.nodes_put.push_back(make_put(root, Row{h32(0x71), rlp_branch(3)}));
    ws1.nodes_put.push_back(make_put(leaf, Row{h32(0x72), rlp_leaf(0xA1)}));
    ws1.state_root = h32(101);
    commit(*db, ws1);

    SharedNodeCache c{kAmple};
    c.bind(1, h32(1));

    auto walk = [&](std::vector<CachedNode>& capture, SharedNodeCache* shared) {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return warm_path(*db, *rt, acct, key, &capture, nullptr, shared);
    };

    std::vector<CachedNode> plain, first, second;
    CHECK(walk(plain, nullptr) == 2);
    CHECK(walk(first, &c) == 2);  // from mdbx, offering what it found
    CHECK(c.stats().fills == 2);
    CHECK(c.entries() == 2);
    CHECK(walk(second, &c) == 2);  // from the cache now
    CHECK(c.stats().hits == 2);
    CHECK(c.stats().fills == 2);
    CHECK(same(plain, first));
    CHECK(same(plain, second));

    // A block rewrites the leaf; the cache follows it, and the walk sees the new node
    // whether it reads the cache or mdbx.
    auto ws2 = make_ws(2, h32(2), h32(1));
    ws2.nodes_put.push_back(make_put(leaf, Row{h32(0x73), rlp_leaf(0xB2)}));
    ws2.state_root = h32(102);
    commit(*db, ws2);
    c.apply(ws2);
    std::vector<CachedNode> plain2, cached2;
    CHECK(walk(plain2, nullptr) == 2);
    CHECK(walk(cached2, &c) == 2);
    CHECK(same(plain2, cached2));
    CHECK_FALSE(same(plain, plain2));
    REQUIRE(cached2.size() == 2);
    CHECK(node_hash_matches(cached2[1].hash, h32(0x73)));
}
