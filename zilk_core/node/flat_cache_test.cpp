// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// FlatCache (flat_cache.hpp): the accounts, storage slots and code that live across blocks.
//
// What keeps it correct is a set of rules that span files and that nothing else enforces:
//   - apply(ws) mirrors what HostDb::commit_block writes to the flat tables, in its order:
//     every account put or delete, in vector order, and then every storage put, in vector
//     order -- and a delete removes the account's storage with it (del_account), so a slot put
//     after it in the same block re-creates the row, and a zero put is no row at all;
//   - a block writes only rows it read, so apply() updates the rows held and never inserts: a
//     miss is always answered by mdbx, and a row that was not read cannot be wrong;
//   - every other writer of flat rows (unwind_to, apply_diff) is preceded by invalidate(), and
//     the cache is tagged again with bind() afterwards;
//   - the cache serves, and takes fills from, a Reader only while the epoch the Reader noted
//     before it began its read transaction is current: a reader that straddles a commit is not
//     served any more, and cannot put a pre-commit value back after apply() has moved on.
// Break one and the cache serves a row the database no longer holds: a wrong nonce, a fee the
// sender cannot pay, a root that differs, or -- worst -- a witness whose recorded pre-state is
// not the parent's, which only the background replay of served witnesses would notice.
//
// The first half drives the cache alone against a model database that does what commit_block
// does to the flat tables. The second half drives it against a real HostDb, through
// DbHostBackend and DirectState, and through the engine's unwind and diff hooks. The last
// drives BlockPipeline with signed transactions -- speculative workers, reuse, the early key
// prefetch and the pool's pre-warm rounds all reading through the cache -- and compares what it
// produces with a pipeline that has none.

#include <unistd.h>

#include <sched.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <evmone_precompiles/secp256k1.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/cl_stamps.hpp>  // --engine-pin-first-byte: the server's pin, by hand
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/pipeline_util.hpp>
#include <zilk_core/node/fault_attrib.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;
using silkworm::Bytes;
using silkworm::ByteView;
using Hit = FlatCache::Hit;
using Kind = FlatCache::Kind;

namespace {

constexpr size_t kAmple = size_t{256} << 20;  // nothing is evicted
constexpr size_t kTight = 100 * 1024;         // a few entries per shard in each table

evmc::bytes32 word(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    return h;
}
evmc::bytes32 h32(uint64_t n) {
    evmc::bytes32 h = word(n);
    h.bytes[0] = 0xC0;
    return h;
}
evmc::address addr(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xA1;
    return a;
}
//! A row that differs with `n` in every field a row has.
AccountRow row(uint64_t n) {
    AccountRow r;
    r.nonce = n;
    r.balance = intx::uint256{n} * 1000 + 1;
    if (n % 3 == 0) r.code_hash = h32(n);
    if (n % 4 == 0) r.storage_root = h32(n + 7);
    return r;
}
Bytes body(uint64_t n, size_t len) { return Bytes(len, static_cast<uint8_t>(n)); }
ByteView view(const Bytes& b) { return ByteView{b.data(), b.size()}; }

std::string raw(const evmc::address& a) { return std::string{reinterpret_cast<const char*>(a.bytes), 20}; }
std::string raw(const evmc::bytes32& h) { return std::string{reinterpret_cast<const char*>(h.bytes), 32}; }

//! A write set of the shape apply() looks at: its number, its hash, its parent's hash, and the
//! flat writes.
BlockWriteSet make_ws(uint64_t number, const evmc::bytes32& block_hash, const evmc::bytes32& parent_hash) {
    BlockWriteSet ws{};
    ws.number = number;
    ws.block_hash = block_hash;
    ws.header.number = number;
    ws.header.parent_hash = parent_hash;
    return ws;
}

//! What a database that does what HostDb::commit_block does to the flat tables holds. commit()
//! is written from the reading of commit_block, not from the cache: accounts first, in vector
//! order (a delete takes the account's storage with it), then storage in vector order (a zero is
//! no row), then code (never replacing a row).
struct Model {
    std::map<std::string, AccountRow> accounts;
    std::map<std::string, evmc::bytes32> storage;  // addr(20) || slot(32); never a zero value
    std::map<std::string, Bytes> code;

    static std::string skey(const evmc::address& a, const evmc::bytes32& s) { return raw(a) + raw(s); }

    std::optional<AccountRow> account(const evmc::address& a) const {
        const auto it = accounts.find(raw(a));
        return it == accounts.end() ? std::nullopt : std::optional<AccountRow>{it->second};
    }
    std::optional<evmc::bytes32> slot(const evmc::address& a, const evmc::bytes32& s) const {
        const auto it = storage.find(skey(a, s));
        return it == storage.end() ? std::nullopt : std::optional<evmc::bytes32>{it->second};
    }
    const Bytes* body_of(const evmc::bytes32& h) const {
        const auto it = code.find(raw(h));
        return it == code.end() ? nullptr : &it->second;
    }
    void wipe(const evmc::address& a) {
        const std::string prefix = raw(a);
        for (auto it = storage.lower_bound(prefix); it != storage.end() && it->first.compare(0, 20, prefix) == 0;) {
            it = storage.erase(it);
        }
    }
    void commit(const BlockWriteSet& ws) {
        for (const auto& [a, r] : ws.accounts) {
            if (r) {
                accounts[raw(a)] = *r;
            } else {
                accounts.erase(raw(a));
                wipe(a);
            }
        }
        for (const auto& [a, s, v] : ws.storage) {
            if (evmc::is_zero(v)) {
                storage.erase(skey(a, s));
            } else {
                storage[skey(a, s)] = v;
            }
        }
        for (const auto& [h, c] : ws.code) code.emplace(raw(h), c);
    }
};

//! How a read went: answered by the cache, or by the database.
struct Tally {
    size_t hits{0}, reads{0};
};

//! What the pipeline's readers do: the cache first, the database on a miss, and what the
//! database answered is offered to the cache.
std::optional<AccountRow> read_account(const FlatCache::Reader& r, const Model& db, const evmc::address& a,
                                       Tally& t) {
    AccountRow held;
    switch (r.account(a, held)) {
        case Hit::kPresent: ++t.hits; return held;
        case Hit::kAbsent: ++t.hits; return std::nullopt;
        case Hit::kMiss: break;
    }
    ++t.reads;
    auto v = db.account(a);
    r.fill_account(a, v);
    return v;
}
std::optional<evmc::bytes32> read_slot(const FlatCache::Reader& r, const Model& db, const evmc::address& a,
                                       const evmc::bytes32& s, Tally& t) {
    evmc::bytes32 held{};
    switch (r.storage(a, s, held)) {
        case Hit::kPresent: ++t.hits; return held;
        case Hit::kAbsent: ++t.hits; return std::nullopt;
        case Hit::kMiss: break;
    }
    ++t.reads;
    auto v = db.slot(a, s);
    r.fill_storage(a, s, v);
    return v;
}
std::shared_ptr<const Bytes> read_code(const FlatCache::Reader& r, const Model& db, const evmc::bytes32& h,
                                       Tally& t) {
    if (auto held = r.code(h)) {
        ++t.hits;
        return held;
    }
    ++t.reads;
    const Bytes* b = db.body_of(h);
    if (b == nullptr) return nullptr;
    r.fill_code(h, view(*b));
    return std::make_shared<const Bytes>(*b);
}

//! The keys a test universe is made of.
struct Universe {
    std::vector<evmc::address> accounts;
    std::vector<evmc::bytes32> slots;
    std::vector<evmc::bytes32> codes;
};

//! Probes every key of `u` and checks what the cache answers against the database: a hit must
//! be the row the database holds, the entry count of each table must be the number of hits, and
//! the accounted bytes must be what those entries cost and within the table's budget.
struct Audit {
    size_t acc_hits{0}, slot_hits{0}, code_hits{0};
    size_t wrong{0};
    size_t acc_charged{0}, slot_charged{0}, code_charged{0};
};
Audit audit(FlatCache& c, const Model& db, const Universe& u) {
    Audit a;
    const auto r = c.reader();
    for (const auto& x : u.accounts) {
        AccountRow held;
        const Hit h = r.account(x, held);
        if (h == Hit::kMiss) continue;
        ++a.acc_hits;
        a.acc_charged += FlatCache::kAccountCharge;
        const auto want = db.account(x);
        if (h == Hit::kAbsent ? want.has_value() : (!want || !(*want == held))) ++a.wrong;
    }
    for (const auto& x : u.accounts) {
        for (const auto& s : u.slots) {
            evmc::bytes32 v{};
            const Hit h = r.storage(x, s, v);
            if (h == Hit::kMiss) continue;
            ++a.slot_hits;
            a.slot_charged += FlatCache::kSlotCharge;
            const auto want = db.slot(x, s);
            if (h == Hit::kAbsent ? want.has_value() : (!want || !(*want == v))) ++a.wrong;
        }
    }
    for (const auto& h : u.codes) {
        const auto held = r.code(h);
        if (!held) continue;
        ++a.code_hits;
        a.code_charged += FlatCache::kCodeOverhead + held->size();
        const Bytes* want = db.body_of(h);
        if (want == nullptr || *want != *held) ++a.wrong;
    }
    return a;
}

//! The audit's counts against the cache's own, and the budgets.
void expect_audit(FlatCache& c, const Model& db, const Universe& u) {
    const Audit a = audit(c, db, u);
    CHECK(a.wrong == 0);
    CHECK(a.acc_hits == c.entries(Kind::kAccount));
    CHECK(a.slot_hits == c.entries(Kind::kSlot));
    CHECK(a.code_hits == c.entries(Kind::kCode));
    CHECK(a.acc_charged == c.bytes(Kind::kAccount));
    CHECK(a.slot_charged == c.bytes(Kind::kSlot));
    CHECK(a.code_charged == c.bytes(Kind::kCode));
    CHECK(c.bytes(Kind::kAccount) <= c.budget(Kind::kAccount));
    CHECK(c.bytes(Kind::kSlot) <= c.budget(Kind::kSlot));
    CHECK(c.bytes(Kind::kCode) <= c.budget(Kind::kCode));
}

}  // namespace

// ------------------------------------------------------------ the cache alone

TEST_CASE("FlatCache with no budget does nothing", "[node][flatcache]") {
    FlatCache c{0};
    CHECK_FALSE(c.enabled());
    c.bind(1, h32(1));
    const auto r = c.reader();
    CHECK_FALSE(r.active());
    r.fill_account(addr(1), row(1));
    r.fill_storage(addr(1), word(1), word(2));
    const Bytes b = body(1, 40);
    r.fill_code(h32(1), view(b));
    AccountRow out;
    evmc::bytes32 v{};
    CHECK(r.account(addr(1), out) == Hit::kMiss);
    CHECK(r.storage(addr(1), word(1), v) == Hit::kMiss);
    CHECK(r.code(h32(1)) == nullptr);
    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), row(2));
    c.apply(ws);
    c.invalidate();
    CHECK(c.epoch() == 0);
    CHECK(c.entries() == 0);
    CHECK(c.bytes() == 0);
    const auto s = c.stats();
    CHECK(s.hits() == 0);
    CHECK(s.misses() == 0);
    CHECK(s.fills == 0);
    CHECK(s.clears == 0);
}

TEST_CASE("FlatCache serves nothing and takes no fills until it is tagged", "[node][flatcache]") {
    FlatCache c{kAmple};
    CHECK(c.enabled());
    CHECK(c.epoch() == 0);
    const auto early = c.reader();
    CHECK_FALSE(early.active());
    early.fill_account(addr(1), row(1));  // not tagged: refused
    CHECK(c.entries() == 0);
    AccountRow out;
    CHECK(early.account(addr(1), out) == Hit::kMiss);

    c.bind(7, h32(7));
    CHECK(c.epoch() != 0);
    early.fill_account(addr(1), row(1));  // a reader noted before the tag is inert for good
    CHECK(c.entries() == 0);
    const auto r = c.reader();
    CHECK(r.active());
    r.fill_account(addr(1), row(1));
    CHECK(c.entries() == 1);
    CHECK(r.account(addr(1), out) == Hit::kPresent);
    CHECK(out == row(1));
    CHECK(early.account(addr(1), out) == Hit::kMiss);
}

TEST_CASE("FlatCache answers what mdbx answered, absences included, and the first fill stands",
          "[node][flatcache]") {
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    const auto r = c.reader();
    AccountRow out = row(99);
    evmc::bytes32 v = word(99);

    SECTION("accounts") {
        CHECK(r.account(addr(1), out) == Hit::kMiss);
        r.fill_account(addr(1), row(1));
        r.fill_account(addr(2), std::nullopt);  // a row mdbx did not have
        r.fill_account(addr(1), row(5));        // two threads read the same key: the first stands
        r.fill_account(addr(2), row(6));
        CHECK(c.entries(Kind::kAccount) == 2);
        CHECK(c.stats().fills == 2);
        CHECK(r.account(addr(1), out) == Hit::kPresent);
        CHECK(out == row(1));
        out = row(99);
        CHECK(r.account(addr(2), out) == Hit::kAbsent);
        CHECK(out == row(99));  // `out` is for a present row only
        const auto s = c.stats();
        CHECK(s.accounts.hits == 2);  // an absence is an answer: an mdbx read avoided
        CHECK(s.accounts.misses == 1);
    }
    SECTION("slots: an absent row, a zero-padded value, and the same slot of another account") {
        CHECK(r.storage(addr(1), word(1), v) == Hit::kMiss);
        r.fill_storage(addr(1), word(1), word(7));
        r.fill_storage(addr(1), word(2), std::nullopt);
        r.fill_storage(addr(2), word(1), word(8));
        r.fill_storage(addr(1), word(1), word(9));  // the first fill stands
        CHECK(c.entries(Kind::kSlot) == 3);
        CHECK(r.storage(addr(1), word(1), v) == Hit::kPresent);
        CHECK(v == word(7));
        v = word(99);
        CHECK(r.storage(addr(1), word(2), v) == Hit::kAbsent);
        CHECK(v == word(99));
        CHECK(r.storage(addr(2), word(1), v) == Hit::kPresent);
        CHECK(v == word(8));
        CHECK(r.storage(addr(2), word(2), v) == Hit::kMiss);  // not the slot of the other account
        const auto s = c.stats();
        CHECK(s.slots.hits == 3);
        CHECK(s.slots.misses == 2);
    }
    SECTION("code: shared bytes, never empty, an absence never recorded") {
        CHECK(r.code(h32(1)) == nullptr);
        const Bytes b = body(1, 300);
        r.fill_code(h32(1), view(b));
        r.fill_code(h32(2), ByteView{});  // DirectState reads an empty body as a database that lost it
        r.fill_code(h32(1), view(body(2, 50)));
        CHECK(c.entries(Kind::kCode) == 1);
        const auto held = r.code(h32(1));
        REQUIRE(held != nullptr);
        CHECK(*held == b);
        CHECK(r.code(h32(2)) == nullptr);
        CHECK(c.stats().codes.hits == 1);
        // The bytes are the caller's for as long as it keeps them.
        c.invalidate();
        CHECK(c.entries() == 0);
        CHECK(*held == b);
    }
}

TEST_CASE("FlatCache::bind keeps its entries only for the exact head it was built for", "[node][flatcache]") {
    FlatCache c{kAmple};
    c.bind(5, h32(0xA));
    const auto e1 = c.epoch();
    auto r = c.reader();
    r.fill_account(addr(1), row(1));
    REQUIRE(c.entries() == 1);

    const auto clears = c.stats().clears;
    c.bind(5, h32(0xA));  // the head the database is at: unchanged, and so is the epoch
    CHECK(c.entries() == 1);
    CHECK(c.stats().clears == clears);
    CHECK(c.epoch() == e1);
    AccountRow out;
    CHECK(r.account(addr(1), out) == Hit::kPresent);

    c.bind(5, h32(0xB));  // same height, another block: a reorg the cache never saw
    CHECK(c.entries() == 0);
    CHECK(c.stats().clears > clears);
    CHECK(c.epoch() != e1);
    CHECK(r.account(addr(1), out) == Hit::kMiss);  // the reader of the old head is not served...
    r.fill_account(addr(2), row(2));               // ...and takes no fills
    CHECK(c.entries() == 0);
    r = c.reader();
    r.fill_account(addr(1), row(1));  // while a new one serves the new head
    CHECK(c.entries() == 1);

    c.bind(6, h32(0xB));  // same hash, another height
    CHECK(c.entries() == 0);
    c.reader().fill_account(addr(1), row(1));
    c.bind(4, h32(0xB));  // behind: after an unwind the cache cannot be trusted either
    CHECK(c.entries() == 0);
    CHECK(c.bytes() == 0);
}

TEST_CASE("FlatCache::invalidate drops everything and is inert until the next bind", "[node][flatcache]") {
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    auto r = c.reader();
    r.fill_account(addr(1), row(1));
    r.fill_storage(addr(1), word(1), word(1));
    const Bytes b = body(1, 60);
    r.fill_code(h32(1), view(b));
    REQUIRE(c.entries() == 3);

    c.invalidate();
    CHECK(c.epoch() == 0);
    CHECK(c.entries() == 0);
    CHECK(c.bytes() == 0);
    const auto s0 = c.stats();
    AccountRow out;
    CHECK(r.account(addr(1), out) == Hit::kMiss);  // a reader that was running is not served any more
    r.fill_account(addr(1), row(1));
    CHECK(c.entries() == 0);
    CHECK_FALSE(c.reader().active());
    c.reader().fill_account(addr(1), row(1));
    CHECK(c.entries() == 0);
    CHECK(c.stats().fills == s0.fills);
    CHECK(c.stats().misses() == s0.misses());  // a lookup it was not tagged for is not a miss: it was not asked

    c.bind(1, h32(1));  // the database head, whatever the tag was before
    CHECK(c.reader().active());
    c.reader().fill_account(addr(1), row(1));
    CHECK(c.entries() == 1);
    CHECK(r.account(addr(1), out) == Hit::kMiss);  // and the reader from before the invalidation stays out
}

TEST_CASE("FlatCache::apply keeps the cache only when the block follows the tagged head", "[node][flatcache]") {
    auto fresh = [&](FlatCache& c) {
        c.bind(5, h32(0xA));
        c.reader().fill_account(addr(1), row(1));
        REQUIRE(c.entries() == 1);
    };
    AccountRow out;

    SECTION("number + 1 and the tagged hash as parent: kept, and moved to the block") {
        FlatCache c{kAmple};
        fresh(c);
        c.apply(make_ws(6, h32(0xB), h32(0xA)));
        CHECK(c.reader().account(addr(1), out) == Hit::kPresent);
        const auto clears = c.stats().clears;
        c.bind(6, h32(0xB));  // tagged with the block just committed
        CHECK(c.entries() == 1);
        CHECK(c.stats().clears == clears);
        c.apply(make_ws(7, h32(0xC), h32(0xB)));  // and the next block follows it in turn
        CHECK(c.reader().account(addr(1), out) == Hit::kPresent);
    }
    SECTION("another parent hash: dropped, and tagged with the block all the same") {
        FlatCache c{kAmple};
        fresh(c);
        c.apply(make_ws(6, h32(0xB), h32(0xEE)));
        CHECK(c.entries() == 0);
        c.reader().fill_account(addr(1), row(1));  // serves the committed head
        CHECK(c.entries() == 1);
        c.bind(6, h32(0xB));
        CHECK(c.entries() == 1);
    }
    SECTION("a gap in the numbers: dropped") {
        FlatCache c{kAmple};
        fresh(c);
        c.apply(make_ws(7, h32(0xB), h32(0xA)));
        CHECK(c.entries() == 0);
        CHECK(c.bytes() == 0);
    }
    SECTION("an untagged cache is brought to the committed head, empty") {
        FlatCache c{kAmple};
        c.apply(make_ws(6, h32(0xB), h32(0xA)));
        CHECK(c.entries() == 0);
        c.reader().fill_account(addr(1), row(1));
        CHECK(c.entries() == 1);
        c.bind(6, h32(0xB));
        CHECK(c.entries() == 1);
    }
    SECTION("an invalidated cache is brought to the committed head, empty") {
        FlatCache c{kAmple};
        fresh(c);
        c.invalidate();
        c.apply(make_ws(6, h32(0xB), h32(0xA)));  // a re-run's commit after a failed check
        CHECK(c.entries() == 0);
        c.reader().fill_account(addr(1), row(1));
        CHECK(c.entries() == 1);
    }
}

TEST_CASE("FlatCache::apply updates held rows in write order and never inserts", "[node][flatcache]") {
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    const auto r = c.reader();
    // Held: three accounts (one an absence), four slots (one an absence), one body.
    r.fill_account(addr(1), row(1));
    r.fill_account(addr(2), row(2));
    r.fill_account(addr(3), std::nullopt);
    r.fill_storage(addr(1), word(1), word(11));
    r.fill_storage(addr(1), word(2), word(12));
    r.fill_storage(addr(2), word(1), std::nullopt);
    r.fill_storage(addr(2), word(2), word(22));
    const Bytes b1 = body(1, 80);
    r.fill_code(h32(1), view(b1));
    REQUIRE(c.entries() == 8);
    const size_t bytes_before = c.bytes();

    // One block: addr(1) written twice (the later stands), addr(3) created, addr(2) deleted; a
    // slot put twice, one zeroed, one created that was an absence, one nobody read, and a new body.
    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), row(10));
    ws.accounts.emplace_back(addr(3), row(30));
    ws.accounts.emplace_back(addr(1), row(11));
    ws.accounts.emplace_back(addr(4), row(40));  // never read
    ws.accounts.emplace_back(addr(2), std::nullopt);
    ws.storage.emplace_back(addr(1), word(1), word(101));
    ws.storage.emplace_back(addr(1), word(2), evmc::bytes32{});  // zero: no row
    ws.storage.emplace_back(addr(1), word(1), word(102));
    ws.storage.emplace_back(addr(1), word(3), word(103));  // never read
    ws.storage.emplace_back(addr(5), word(1), word(51));   // an account nobody read
    ws.code.emplace_back(h32(1), body(9, 10));             // a row that exists is never replaced
    ws.code.emplace_back(h32(2), body(2, 90));             // a new body: not held, so not inserted
    c.apply(ws);

    AccountRow out;
    evmc::bytes32 v{};
    const auto r2 = c.reader();
    CHECK(r2.account(addr(1), out) == Hit::kPresent);
    CHECK(out == row(11));
    CHECK(r2.account(addr(3), out) == Hit::kPresent);  // an absence that the block ended
    CHECK(out == row(30));
    CHECK(r2.account(addr(2), out) == Hit::kAbsent);   // deleted
    CHECK(r2.account(addr(4), out) == Hit::kMiss);     // not read, not inserted
    CHECK(r2.storage(addr(1), word(1), v) == Hit::kPresent);
    CHECK(v == word(102));  // the later write of the repeated slot
    CHECK(r2.storage(addr(1), word(2), v) == Hit::kAbsent);  // zeroed
    CHECK(r2.storage(addr(1), word(3), v) == Hit::kMiss);
    CHECK(r2.storage(addr(5), word(1), v) == Hit::kMiss);
    // The deleted account's slots went with it: its absence and its value are both absences now.
    CHECK(r2.storage(addr(2), word(1), v) == Hit::kAbsent);
    CHECK(r2.storage(addr(2), word(2), v) == Hit::kAbsent);
    CHECK(*r2.code(h32(1)) == b1);
    CHECK(r2.code(h32(2)) == nullptr);
    CHECK(c.entries() == 8);
    CHECK(c.bytes() == bytes_before);  // fixed-size rows: the sizes did not move
    CHECK(c.stats().overwrites >= 6);

    // A block after it that creates a row the cache did not hold: still not inserted, and what mdbx
    // then answers can be offered and sticks; held, it follows the next block.
    auto ws3 = make_ws(3, h32(3), h32(2));
    ws3.accounts.emplace_back(addr(4), row(41));
    c.apply(ws3);
    const auto r3 = c.reader();
    CHECK(r3.account(addr(4), out) == Hit::kMiss);
    r3.fill_account(addr(4), row(41));
    auto ws4 = make_ws(4, h32(4), h32(3));
    ws4.accounts.emplace_back(addr(4), row(42));
    c.apply(ws4);
    CHECK(c.reader().account(addr(4), out) == Hit::kPresent);
    CHECK(out == row(42));
}

TEST_CASE("FlatCache::apply: a deleted account takes its slots, and a slot put after it re-creates the row",
          "[node][flatcache]") {
    // collect_write_set can emit (X, nullopt) in accounts and (X, slot, value) in storage for the same
    // X, and commit_block runs every delete before the first slot put: del_account purges the account's
    // storage, then put_storage writes the slot back.
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    const auto r = c.reader();
    for (uint64_t s = 1; s <= 4; ++s) {
        r.fill_storage(addr(1), word(s), word(10 + s));  // X = addr(1)
        r.fill_storage(addr(2), word(s), word(20 + s));  // an account that stays
    }
    r.fill_account(addr(1), row(1));
    REQUIRE(c.entries() == 9);
    CHECK(c.stats().wipes == 0);

    auto ws = make_ws(2, h32(2), h32(1));
    ws.storage.emplace_back(addr(1), word(2), word(200));  // listed BEFORE the delete in vector order...
    ws.accounts.emplace_back(addr(1), std::nullopt);       // ...but storage is applied after every account
    ws.storage.emplace_back(addr(1), word(3), evmc::bytes32{});
    ws.storage.emplace_back(addr(1), word(4), word(204));
    c.apply(ws);

    evmc::bytes32 v{};
    AccountRow out;
    const auto r2 = c.reader();
    CHECK(r2.account(addr(1), out) == Hit::kAbsent);
    CHECK(r2.storage(addr(1), word(1), v) == Hit::kAbsent);  // wiped, and not put back
    CHECK(r2.storage(addr(1), word(2), v) == Hit::kPresent);  // wiped, then re-created
    CHECK(v == word(200));
    CHECK(r2.storage(addr(1), word(3), v) == Hit::kAbsent);   // wiped, then a zero put
    CHECK(r2.storage(addr(1), word(4), v) == Hit::kPresent);
    CHECK(v == word(204));
    for (uint64_t s = 1; s <= 4; ++s) {
        CHECK(r2.storage(addr(2), word(s), v) == Hit::kPresent);  // other accounts keep theirs
        CHECK(v == word(20 + s));
    }
    CHECK(c.stats().wipes == 1);
    CHECK(c.entries() == 9);
}

TEST_CASE("FlatCache::apply scans the slot table for a deleted account only if a present row of it is held",
          "[node][flatcache]") {
    // The usual deletion is of an account created and destroyed in one transaction, or one touched empty: nothing of
    // it is held, or only absences (a slot of a new contract read from mdbx is an absence), and the delete leaves
    // exactly that. No scan.
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    const auto r = c.reader();
    for (uint64_t i = 1; i <= 40; ++i) r.fill_storage(addr(i), word(1), word(i));
    r.fill_account(addr(500), std::nullopt);  // read before it was created, as a CREATE2 target is
    r.fill_storage(addr(50), word(1), std::nullopt);
    r.fill_storage(addr(50), word(2), std::nullopt);

    auto ws = make_ws(2, h32(2), h32(1));
    for (uint64_t i = 100; i < 130; ++i) ws.accounts.emplace_back(addr(i), std::nullopt);
    ws.accounts.emplace_back(addr(500), std::nullopt);
    ws.accounts.emplace_back(addr(50), std::nullopt);  // holds two absences, no row
    c.apply(ws);
    CHECK(c.stats().wipes == 0);
    evmc::bytes32 v{};
    CHECK(c.reader().storage(addr(50), word(1), v) == Hit::kAbsent);
    CHECK(c.reader().storage(addr(50), word(2), v) == Hit::kAbsent);

    // An account that does hold a present row is wiped, whatever else is deleted with it.
    auto ws3 = make_ws(3, h32(3), h32(2));
    ws3.accounts.emplace_back(addr(7), std::nullopt);
    ws3.accounts.emplace_back(addr(131), std::nullopt);
    c.apply(ws3);
    CHECK(c.stats().wipes == 1);
    CHECK(c.reader().storage(addr(7), word(1), v) == Hit::kAbsent);
    CHECK(c.reader().storage(addr(8), word(1), v) == Hit::kPresent);
    CHECK(v == word(8));

    // Once wiped it holds none: deleting it again is no scan.
    auto ws4 = make_ws(4, h32(4), h32(3));
    ws4.accounts.emplace_back(addr(7), std::nullopt);
    c.apply(ws4);
    CHECK(c.stats().wipes == 1);
}

TEST_CASE("FlatCache::apply: a row that was evicted is no row, and its account's deletion costs no scan",
          "[node][flatcache]") {
    FlatCache c{kTight};
    c.bind(1, h32(1));
    const auto r = c.reader();
    r.fill_storage(addr(1), word(1), word(1));
    evmc::bytes32 v{};
    REQUIRE(r.storage(addr(1), word(1), v) == Hit::kPresent);
    for (uint64_t i = 0; i < 20000; ++i) r.fill_storage(addr(1000 + i % 97), word(i), word(i + 1));  // evicts it
    REQUIRE(c.stats().evictions > 0);
    REQUIRE(r.storage(addr(1), word(1), v) == Hit::kMiss);
    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), std::nullopt);
    c.apply(ws);
    CHECK(c.stats().wipes == 0);
}

TEST_CASE("FlatCache: a row that a block turns from an absence into a value is wiped by the block after that deletes "
          "its account",
          "[node][flatcache]") {
    // The registry of present rows must follow the transitions apply() itself makes, or an account whose first row
    // arrived through a commit would keep it past its own deletion.
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    c.reader().fill_storage(addr(1), word(1), std::nullopt);  // held as an absence
    auto ws2 = make_ws(2, h32(2), h32(1));
    ws2.storage.emplace_back(addr(1), word(1), word(11));  // the block writes it
    c.apply(ws2);
    evmc::bytes32 v{};
    REQUIRE(c.reader().storage(addr(1), word(1), v) == Hit::kPresent);
    auto ws3 = make_ws(3, h32(3), h32(2));
    ws3.accounts.emplace_back(addr(1), std::nullopt);
    c.apply(ws3);
    CHECK(c.stats().wipes == 1);
    CHECK(c.reader().storage(addr(1), word(1), v) == Hit::kAbsent);

    // And the other way: a value that a block zeroes is no longer a row, whatever happens to its account after.
    c.reader().fill_storage(addr(2), word(1), word(5));
    auto ws4 = make_ws(4, h32(4), h32(3));
    ws4.storage.emplace_back(addr(2), word(1), evmc::bytes32{});
    c.apply(ws4);
    auto ws5 = make_ws(5, h32(5), h32(4));
    ws5.accounts.emplace_back(addr(2), std::nullopt);
    c.apply(ws5);
    CHECK(c.stats().wipes == 1);  // nothing of addr(2) was a row any more: no second scan
    CHECK(c.reader().storage(addr(2), word(1), v) == Hit::kAbsent);
}

TEST_CASE("FlatCache: a reader noted before a commit is not served, and cannot put a stale row back",
          "[node][flatcache]") {
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    const auto old = c.reader();  // a pool round: begun at head 1, still running when block 2 commits
    old.fill_account(addr(1), row(1));
    old.fill_storage(addr(1), word(1), word(1));

    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), row(2));
    ws.accounts.emplace_back(addr(2), row(20));  // not held when the block lands
    ws.storage.emplace_back(addr(1), word(1), word(2));
    ws.storage.emplace_back(addr(1), word(9), word(9));
    c.apply(ws);

    AccountRow out;
    evmc::bytes32 v{};
    CHECK(old.account(addr(1), out) == Hit::kMiss);
    CHECK(old.storage(addr(1), word(1), v) == Hit::kMiss);
    // Its snapshot predates the commit, so what it read for these is the OLD value: refused.
    old.fill_account(addr(2), std::nullopt);
    old.fill_storage(addr(1), word(9), std::nullopt);
    CHECK(c.entries() == 2);  // the two rows it filled, updated; neither of these two added
    const auto now = c.reader();
    CHECK(now.account(addr(2), out) == Hit::kMiss);
    CHECK(now.storage(addr(1), word(9), v) == Hit::kMiss);
    CHECK(now.account(addr(1), out) == Hit::kPresent);
    CHECK(out == row(2));
    CHECK(now.storage(addr(1), word(1), v) == Hit::kPresent);
    CHECK(v == word(2));
    // The reader of the new head is the one that fills, from a snapshot that includes the commit.
    now.fill_account(addr(2), row(20));
    CHECK(now.account(addr(2), out) == Hit::kPresent);
    CHECK(out == row(20));
}

TEST_CASE("FlatCache --pool-fill-keep: a pool fill past a commit lands for unwritten keys and never for written ones",
          "[node][flatcache][pool]") {
    using FO = FlatCache::FillOut;
    const auto P = FlatCache::Src::kPool;
    FlatCache c{kAmple};
    c.set_keep_pool_fills(true);
    c.bind(1, h32(1));
    const auto pool = c.reader(P);
    const auto blk = c.reader();  // a block reader's fills past a commit are dropped, flag or no

    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), row(2));
    ws.accounts.emplace_back(addr(2), std::nullopt);  // deleted: its slots are gone
    ws.storage.emplace_back(addr(1), word(1), word(2));
    c.apply(ws);

    pool.fill_account(addr(1), row(1));  // written: refused
    pool.fill_account(addr(3), row(3));  // not written: kept
    pool.fill_storage(addr(1), word(1), word(1));  // written: refused
    pool.fill_storage(addr(1), word(5), word(5));  // account written, slot not: kept
    pool.fill_storage(addr(2), word(7), word(7));  // account deleted: refused
    pool.fill_storage(addr(4), word(7), word(7));  // kept
    pool.fill_code(h32(9), view(body(9, 40)));     // content-addressed: kept
    blk.fill_account(addr(5), row(5));
    blk.fill_code(h32(8), view(body(8, 8)));

    const auto now = c.reader();
    AccountRow out;
    evmc::bytes32 v{};
    CHECK(now.account(addr(1), out) == Hit::kMiss);  // apply() inserts nothing, the stale fill did not either
    CHECK(now.account(addr(3), out) == Hit::kPresent);
    CHECK(out == row(3));
    CHECK(now.storage(addr(1), word(1), v) == Hit::kMiss);
    CHECK(now.storage(addr(1), word(5), v) == Hit::kPresent);
    CHECK(now.storage(addr(2), word(7), v) == Hit::kMiss);
    CHECK(now.storage(addr(4), word(7), v) == Hit::kPresent);
    CHECK(now.code(h32(9)) != nullptr);
    CHECK(now.account(addr(5), out) == Hit::kMiss);
    CHECK(now.code(h32(8)) == nullptr);

    const auto st = c.stats();
    CHECK(st.fill(P, Kind::kAccount, FO::kKept) == 1);
    CHECK(st.fill(P, Kind::kAccount, FO::kRejected) == 1);
    CHECK(st.fill(P, Kind::kSlot, FO::kKept) == 2);
    CHECK(st.fill(P, Kind::kSlot, FO::kRejected) == 2);
    CHECK(st.fill(P, Kind::kCode, FO::kKept) == 1);
    CHECK(st.fill(FlatCache::Src::kBlock, Kind::kAccount, FO::kDropped) == 1);
    CHECK(st.fill(FlatCache::Src::kBlock, Kind::kCode, FO::kDropped) == 1);
}

TEST_CASE("FlatCache --pool-fill-keep: off drops every pool fill past a commit; a move with no write record refuses them",
          "[node][flatcache][pool]") {
    using FO = FlatCache::FillOut;
    const auto P = FlatCache::Src::kPool;
    SECTION("flag off") {
        FlatCache c{kAmple};
        c.bind(1, h32(1));
        const auto pool = c.reader(P);
        c.apply(make_ws(2, h32(2), h32(1)));
        pool.fill_account(addr(3), row(3));
        AccountRow out;
        CHECK(c.reader().account(addr(3), out) == Hit::kMiss);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kDropped) == 1);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kKept) == 0);
    }
    SECTION("bump_epoch and a bind elsewhere leave no record") {
        FlatCache c{kAmple};
        c.set_keep_pool_fills(true);
        c.bind(1, h32(1));
        const auto a = c.reader(P);
        c.bump_epoch();
        a.fill_account(addr(3), row(3));
        c.apply(make_ws(2, h32(2), h32(1)));
        const auto b = c.reader(P);
        c.apply(make_ws(3, h32(3), h32(2)));
        b.fill_account(addr(3), row(3));  // one write record after b's epoch: kept
        a.fill_account(addr(4), row(4));  // a's epoch is two moves back, the bump has no record: refused
        AccountRow out;
        const auto now = c.reader();
        CHECK(now.account(addr(3), out) == Hit::kPresent);
        CHECK(now.account(addr(4), out) == Hit::kMiss);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kRejected) == 2);
        const auto d = c.reader(P);
        c.bind(9, h32(9));  // drops all, no record
        d.fill_account(addr(5), row(5));
        CHECK(c.entries() == 0);
    }
    SECTION("a targeted unwind leaves no record") {
        FlatCache c{kAmple};
        c.set_keep_pool_fills(true);
        c.bind(1, h32(1));
        c.apply(make_ws(2, h32(2), h32(1)));
        const auto p = c.reader(P);
        UndoRecord u{};
        u.accounts.emplace_back(addr(1), row(1));
        c.targeted_unwind({u}, 2, h32(2), 1, h32(1));
        REQUIRE(c.stats().targeted == 1);
        p.fill_account(addr(3), row(3));
        AccountRow out;
        CHECK(c.reader().account(addr(3), out) == Hit::kMiss);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kRejected) == 1);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kKept) == 0);
    }
    SECTION("a reader inert at its start never fills") {
        FlatCache c{kAmple};
        c.set_keep_pool_fills(true);
        const auto untagged = c.reader(P);
        c.bind(1, h32(1));
        untagged.fill_account(addr(3), row(3));
        CHECK(c.entries() == 0);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kDropped) == 1);
    }
}

TEST_CASE("FlatCache --pool-fill-keep: the ring holds 8 moves; past it, and in the lag window, fills are refused",
          "[node][flatcache][pool]") {
    using FO = FlatCache::FillOut;
    const auto P = FlatCache::Src::kPool;
    auto next = [](FlatCache& c, uint64_t n, std::optional<evmc::address> writes = std::nullopt) {
        auto ws = make_ws(n, h32(n), h32(n - 1));
        if (writes) ws.accounts.emplace_back(*writes, row(n));
        c.apply(ws);
    };
    AccountRow out;
    SECTION("8 moves after the reader keep, 9 refuse") {
        for (const uint64_t moves : std::initializer_list<uint64_t>{8, 9}) {
            FlatCache c{kAmple};
            c.set_keep_pool_fills(true);
            c.bind(1, h32(1));
            const auto p = c.reader(P);
            for (uint64_t n = 2; n < 2 + moves; ++n) next(c, n);
            p.fill_account(addr(3), row(3));
            CAPTURE(moves);
            CHECK(c.stats().fill(P, Kind::kAccount, FO::kKept) == (moves == 8 ? 1 : 0));
            CHECK(c.stats().fill(P, Kind::kAccount, FO::kRejected) == (moves == 8 ? 0 : 1));
        }
    }
    SECTION("the move into the reader's epoch, and the two before it, are checked") {
        // block 2 writes addr(2) (apply inserts nothing: the key is not held); the reader's epoch is `back` moves after it
        for (const uint64_t back : std::initializer_list<uint64_t>{0, 1, 2, 3}) {
            FlatCache c{kAmple};
            c.set_keep_pool_fills(true);
            c.bind(1, h32(1));
            next(c, 2, addr(2));
            for (uint64_t n = 3; n < 3 + back; ++n) next(c, n);
            const auto p = c.reader(P);
            next(c, 3 + back);  // one more move after the reader
            p.fill_account(addr(2), row(2));
            p.fill_account(addr(4), row(4));  // written by nobody
            CAPTURE(back);
            CHECK(c.reader().account(addr(4), out) == Hit::kPresent);
            // back 0..2: the database may still be behind that block's tag: refused; 3: kept
            CHECK((c.reader().account(addr(2), out) == Hit::kPresent) == (back == 3));
        }
    }
    SECTION("a record that left the ring within the lag window refuses everything") {
        FlatCache c{kAmple};
        c.set_keep_pool_fills(true);
        c.bind(1, h32(1));
        next(c, 2, addr(2));
        const auto p = c.reader(P);  // at the move that block 2's record describes
        for (uint64_t n = 3; n <= 10; ++n) next(c, n);  // 8 more records: block 2's is dropped
        p.fill_account(addr(2), row(2));
        p.fill_account(addr(4), row(4));
        CHECK(c.entries() == 0);
        CHECK(c.stats().fill(P, Kind::kAccount, FO::kRejected) == 2);
    }
}

TEST_CASE("FlatCache --pool-fill-keep: write-through moves are recorded too, and the block that held a pool entry clears its mark",
          "[node][flatcache][pool]") {
    const auto P = FlatCache::Src::kPool;
    FlatCache c{kAmple};
    c.set_keep_pool_fills(true);
    c.bind(1, h32(1));
    const auto pool = c.reader(P);
    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), row(2));
    c.write_through(ws);
    c.apply(ws);  // finds the tag there: no second move
    pool.fill_account(addr(1), row(1));  // written by block 2: refused
    pool.fill_account(addr(3), row(3));
    pool.fill_storage(addr(3), word(1), word(1));
    const auto blk = c.reader();
    AccountRow out;
    evmc::bytes32 v{};
    CHECK(blk.account(addr(1), out) == Hit::kPresent);
    CHECK(out == row(2));
    CHECK(blk.account(addr(3), out) == Hit::kPresent);
    CHECK(blk.account(addr(3), out) == Hit::kPresent);  // the second read saves nothing more
    CHECK(blk.storage(addr(3), word(1), v) == Hit::kPresent);
    auto st = c.stats();
    CHECK(st.pool_hits[0] == 1);
    CHECK(st.pool_hits[1] == 1);
    // A pool entry a commit rewrites is the commit's, not the pool's.
    c.reader(P).fill_account(addr(6), row(6));
    auto ws3 = make_ws(3, h32(3), h32(2));
    ws3.accounts.emplace_back(addr(6), row(7));
    c.apply(ws3);
    CHECK(c.reader().account(addr(6), out) == Hit::kPresent);
    CHECK(out == row(7));
    CHECK(c.stats().pool_hits[0] == 1);
}

TEST_CASE("FlatCache stays within its byte budget, table by table, and evicts what was not used",
          "[node][flatcache]") {
    SECTION("fills of every kind, with the accounting exact") {
        FlatCache c{kTight};
        c.bind(1, h32(1));
        const auto r = c.reader();
        Model db;
        Universe u;
        for (uint64_t i = 0; i < 400; ++i) u.accounts.push_back(addr(i));
        for (uint64_t i = 1; i <= 20; ++i) u.slots.push_back(word(i));
        for (uint64_t i = 0; i < 300; ++i) u.codes.push_back(h32(i));
        for (const auto& a : u.accounts) {
            db.accounts[raw(a)] = row(a.bytes[19] + 256u * a.bytes[18]);
            for (const auto& s : u.slots) db.storage[Model::skey(a, s)] = word(7);
        }
        for (uint64_t i = 0; i < 300; ++i) db.code[raw(h32(i))] = body(i, 20 + i % 90);
        Tally t;
        for (const auto& a : u.accounts) {
            (void)read_account(r, db, a, t);
            for (const auto& s : u.slots) (void)read_slot(r, db, a, s, t);
        }
        for (const auto& h : u.codes) (void)read_code(r, db, h, t);
        const auto s = c.stats();
        CHECK(s.evictions > 0);
        CHECK(s.fills == t.reads);
        CHECK(c.bytes() <= kTight);
        CHECK(c.entries(Kind::kAccount) > 0);
        CHECK(c.entries(Kind::kSlot) > 0);
        CHECK(c.entries(Kind::kCode) > 0);
        CHECK(c.entries(Kind::kAccount) < u.accounts.size());
        expect_audit(c, db, u);
    }
    SECTION("flooding one table does not evict another's rows") {
        FlatCache c{kTight};
        c.bind(1, h32(1));
        const auto r = c.reader();
        for (uint64_t i = 0; i < 8; ++i) r.fill_account(addr(i), row(i));
        const size_t accounts = c.entries(Kind::kAccount);
        for (uint64_t i = 0; i < 20000; ++i) r.fill_storage(addr(i % 50), word(i), word(i + 1));
        CHECK(c.entries(Kind::kAccount) == accounts);
        CHECK(c.bytes(Kind::kSlot) <= c.budget(Kind::kSlot));
        CHECK(c.stats().evictions > 0);
    }
    SECTION("an entry larger than a shard's share is not kept") {
        FlatCache c{kTight};
        c.bind(1, h32(1));
        const auto r = c.reader();
        r.fill_code(h32(1), view(body(1, 40)));
        r.fill_code(h32(2), view(body(2, 8192)));
        CHECK(r.code(h32(1)) != nullptr);
        CHECK(r.code(h32(2)) == nullptr);
        CHECK(c.bytes() <= kTight);
    }
    SECTION("a body an evicted entry handed out stays valid") {
        FlatCache c{kTight};
        c.bind(1, h32(1));
        const auto r = c.reader();
        r.fill_code(h32(0), view(body(0, 60)));
        const auto held = r.code(h32(0));
        REQUIRE(held != nullptr);
        for (uint64_t i = 1; i < 5000; ++i) r.fill_code(h32(i), view(body(i, 60)));
        CHECK(*held == body(0, 60));
        CHECK(c.stats().evictions > 0);
    }
    SECTION("entries used since the clock hand last passed survive a storm of fills") {
        // About forty slot rows per shard, so a shard's clock has room to give second chances.
        FlatCache c{FlatCache::kShards * FlatCache::kSlotCharge * 40 * 100 / FlatCache::kSlotPercent};
        c.bind(1, h32(1));
        const auto r = c.reader();
        auto cold = [&](uint64_t i) { r.fill_storage(addr(5000 + i), word(1), word(i)); };
        uint64_t next = 0;
        for (; next < 10000; ++next) cold(next);  // fill every shard and let the hands pass
        std::vector<evmc::address> hot, control;
        for (uint64_t i = 0; i < 64; ++i) {
            hot.push_back(addr(1000 + i));
            control.push_back(addr(2000 + i));
            r.fill_storage(hot.back(), word(1), word(i));
            r.fill_storage(control.back(), word(1), word(i));
        }
        evmc::bytes32 v{};
        for (; next < 50000; ++next) {
            cold(next);
            if (next % 32 == 0) {
                for (const auto& h : hot) (void)r.storage(h, word(1), v);  // the hot set keeps being asked for
            }
        }
        size_t hot_kept = 0, control_kept = 0;
        for (uint64_t i = 0; i < 64; ++i) {
            if (r.storage(hot[i], word(1), v) != Hit::kMiss) ++hot_kept;
            if (r.storage(control[i], word(1), v) != Hit::kMiss) ++control_kept;
        }
        CHECK(c.stats().evictions > 0);
        // A clock, not a perfect LRU: a sweep that finds every entry used evicts the oldest whatever it is,
        // so some hot entries go. What must hold is that used entries outlast the ones nobody asks for
        // again, which first-in-first-out would not give.
        CHECK(hot_kept >= 32);
        CHECK(control_kept * 4 < hot_kept);
    }
}

TEST_CASE("AccountRow survives the database's codec unchanged, so apply() may store the row it was given",
          "[node][flatcache]") {
    // apply() puts ws.accounts' row into the cache as it is; mdbx holds decode(encode(row)). They are the
    // same row for every row, which is what this checks on the edges and on random rows.
    std::mt19937_64 rng{42};
    auto rnd32 = [&] {
        evmc::bytes32 h{};
        for (auto& b : h.bytes) b = static_cast<uint8_t>(rng());
        return h;
    };
    std::vector<AccountRow> rows;
    rows.push_back(AccountRow{});
    {
        AccountRow r;
        r.nonce = UINT64_MAX;
        r.balance = ~intx::uint256{0};
        r.code_hash = evmc::bytes32{};
        r.storage_root = evmc::bytes32{};  // all-zero hashes are not the empty ones: they are kept
        rows.push_back(r);
    }
    for (int i = 0; i < 2000; ++i) {
        AccountRow r;
        if (rng() % 2) r.nonce = rng() >> (rng() % 64);
        if (rng() % 2) r.balance = intx::uint256{rng(), rng(), rng(), rng()} >> (rng() % 256);
        if (rng() % 3 == 0) r.code_hash = rnd32();
        if (rng() % 3 == 0) r.storage_root = rnd32();
        rows.push_back(r);
    }
    for (const auto& r : rows) {
        uint8_t buf[kAccountRowMaxEncoded];
        const size_t n = encode(r, buf);
        const auto back = decode_account_row(ByteView{buf, n});
        REQUIRE(back.has_value());
        CHECK(*back == r);
    }
}

// ------------------------------------------------- against a database that only commits

namespace {

//! A small universe, so that the same rows are read, written, deleted and re-created over and over: eight
//! accounts, six slots each, and ten bodies.
Universe small_universe() {
    Universe u;
    for (uint64_t i = 1; i <= 8; ++i) u.accounts.push_back(addr(i));
    for (uint64_t i = 1; i <= 6; ++i) u.slots.push_back(word(i));
    for (uint64_t i = 1; i <= 10; ++i) u.codes.push_back(h32(i));
    return u;
}

//! One block's write set, random over the universe: deletes (with and without slot puts after them), zero
//! slots, repeated rows, new bodies.
BlockWriteSet random_ws(std::mt19937_64& rng, const Universe& u, uint64_t number, const evmc::bytes32& hash,
                        const evmc::bytes32& parent, uint64_t& tag) {
    auto ws = make_ws(number, hash, parent);
    auto pick = [&](const auto& v) -> const auto& { return v[rng() % v.size()]; };
    for (size_t i = 0, n = rng() % 6; i < n; ++i) {
        if (rng() % 4 == 0) {
            ws.accounts.emplace_back(pick(u.accounts), std::nullopt);
        } else {
            ws.accounts.emplace_back(pick(u.accounts), row(++tag));
        }
    }
    for (size_t i = 0, n = rng() % 12; i < n; ++i) {
        ws.storage.emplace_back(pick(u.accounts), pick(u.slots), rng() % 3 == 0 ? evmc::bytes32{} : word(++tag));
    }
    for (size_t i = 0, n = rng() % 2; i < n; ++i) ws.code.emplace_back(pick(u.codes), body(++tag, 10 + rng() % 200));
    return ws;
}

}  // namespace

TEST_CASE("FlatCache never serves a row the database does not hold (model-based)", "[node][flatcache]") {
    const size_t budget = GENERATE(as<size_t>{}, kTight, kAmple);
    const uint64_t seed = GENERATE(as<uint64_t>{}, 1, 2, 3, 4, 5, 6, 7, 8);
    CAPTURE(budget, seed);
    std::mt19937_64 rng{seed};
    const Universe u = small_universe();
    FlatCache c{budget};
    Model db;
    uint64_t number = 10;
    evmc::bytes32 head = h32(10);
    uint64_t tag = 100;
    c.bind(number, head);

    size_t checks = 0;
    for (int step = 0; step < 800; ++step) {
        const unsigned op = static_cast<unsigned>(rng() % 100);
        if (op < 45) {
            // A block's reads, the way the pipeline does them: a reader noted first, then each row from the cache,
            // else from the database, and what the database answered offered back.
            const auto r = c.reader();
            Tally t;
            for (int i = 0; i < 12; ++i) {
                const auto& a = u.accounts[rng() % u.accounts.size()];
                switch (rng() % 3) {
                    case 0: {
                        const auto got = read_account(r, db, a, t);
                        const auto want = db.account(a);
                        REQUIRE(got.has_value() == want.has_value());
                        if (want) REQUIRE(*got == *want);
                        break;
                    }
                    case 1: {
                        const auto& s = u.slots[rng() % u.slots.size()];
                        const auto got = read_slot(r, db, a, s, t);
                        const auto want = db.slot(a, s);
                        REQUIRE(got.has_value() == want.has_value());
                        if (want) REQUIRE(*got == *want);
                        break;
                    }
                    default: {
                        const auto& h = u.codes[rng() % u.codes.size()];
                        const auto got = read_code(r, db, h, t);
                        const Bytes* want = db.body_of(h);
                        REQUIRE((got != nullptr) == (want != nullptr));
                        if (want) REQUIRE(*got == *want);
                        break;
                    }
                }
            }
        } else if (op < 75) {
            // A block commits: the writes land, and then the cache follows.
            const evmc::bytes32 block_hash = h32(++tag);
            const auto ws = random_ws(rng, u, number + 1, block_hash, head, tag);
            db.commit(ws);
            c.apply(ws);
            ++number;
            head = block_hash;
        } else if (op < 85) {
            c.bind(number, head);  // refresh_head with nothing moved
        } else if (op < 92) {
            // An unwind or a diff: rows change under the cache, and invalidate() came first.
            c.invalidate();
            for (size_t i = 0, n = 1 + rng() % 10; i < n; ++i) {
                const auto& a = u.accounts[rng() % u.accounts.size()];
                const auto& s = u.slots[rng() % u.slots.size()];
                switch (rng() % 4) {
                    case 0: db.accounts[raw(a)] = row(++tag); break;
                    case 1: db.accounts.erase(raw(a)); db.wipe(a); break;
                    case 2: db.storage[Model::skey(a, s)] = word(++tag); break;
                    default: db.storage.erase(Model::skey(a, s)); break;
                }
            }
            if (number > 5 && rng() % 2 == 0) --number;
            head = h32(++tag);
            c.reader().fill_account(u.accounts[0], row(1));  // not tagged: refused
            REQUIRE(c.entries() == 0);
            c.bind(number, head);
        } else {
            // A failed check: the cache is dropped and the block runs again from the database.
            c.invalidate();
            REQUIRE(c.entries() == 0);
            Tally t;
            (void)read_account(c.reader(), db, u.accounts[rng() % u.accounts.size()], t);
            REQUIRE(c.entries() == 0);
            c.bind(number, head);  // the next execute()'s refresh_head
        }
        if (step % 10 == 0) {
            expect_audit(c, db, u);
            ++checks;
        }
    }
    CHECK(checks > 0);
    expect_audit(c, db, u);
}

// ------------------------------------------------------------ concurrent readers

TEST_CASE("FlatCache serves concurrent readers that also fill it", "[node][flatcache][mt]") {
    // lookups and fills are what the speculative workers do, all at once, under one tag, while the cache evicts.
    FlatCache c{FlatCache::kShards * 24 * 1024};  // a few thousand rows of tens of thousands
    c.bind(1, h32(1));
    Model db;
    Universe u;
    for (uint64_t i = 1; i <= 600; ++i) {
        u.accounts.push_back(addr(i));
        db.accounts[raw(addr(i))] = row(i);
    }
    for (uint64_t i = 1; i <= 24; ++i) u.slots.push_back(word(i));
    for (const auto& a : u.accounts) {
        for (const auto& s : u.slots) {
            if ((a.bytes[19] + s.bytes[31]) % 5 != 0) {
                db.storage[Model::skey(a, s)] = word(a.bytes[19] * 100u + s.bytes[31]);
            }
        }
    }
    for (uint64_t i = 1; i <= 200; ++i) {
        u.codes.push_back(h32(i));
        db.code[raw(h32(i))] = body(i, 50 + (i * 37) % 400);
    }

    constexpr unsigned kThreads = 8;
    constexpr uint64_t kOps = 30000;
    std::atomic<uint64_t> wrong{0}, lookups{0};
    std::atomic<unsigned> ready{0};
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            std::mt19937_64 rng{0xC0FFEEull + t};
            const auto r = c.reader();
            ready.fetch_add(1);
            while (ready.load() < kThreads) std::this_thread::yield();
            uint64_t bad = 0, n = 0;
            Tally tally;
            for (uint64_t i = 0; i < kOps; ++i) {
                // Overlapping working sets: every thread favours the first half, so the same rows are looked up,
                // filled and evicted by several at once.
                const size_t ai = (rng() % 4 != 0) ? rng() % (u.accounts.size() / 2) : rng() % u.accounts.size();
                const auto& a = u.accounts[ai];
                switch (rng() % 4) {
                    case 0: {
                        const auto got = read_account(r, db, a, tally);
                        const auto want = db.account(a);
                        bad += got.has_value() != want.has_value() || (want && !(*got == *want));
                        ++n;
                        break;
                    }
                    case 1:
                    case 2: {
                        const auto& s = u.slots[rng() % u.slots.size()];
                        const auto got = read_slot(r, db, a, s, tally);
                        const auto want = db.slot(a, s);
                        bad += got.has_value() != want.has_value() || (want && !(*got == *want));
                        ++n;
                        break;
                    }
                    default: {
                        const auto& h = u.codes[rng() % u.codes.size()];
                        const auto got = read_code(r, db, h, tally);
                        const Bytes* want = db.body_of(h);
                        bad += (got != nullptr) != (want != nullptr) || (want && *got != *want);
                        ++n;
                        break;
                    }
                }
            }
            lookups.fetch_add(n);
            wrong.fetch_add(bad);
        });
    }
    for (auto& th : threads) th.join();

    CHECK(wrong.load() == 0);
    const auto s = c.stats();
    CHECK(s.hits() + s.misses() == lookups.load());
    CHECK(s.misses() > 0);
    CHECK(s.hits() > 0);
    CHECK(s.evictions > 0);
    CHECK(c.bytes() <= FlatCache::kShards * 24 * 1024);
    expect_audit(c, db, u);
}

TEST_CASE("FlatCache keeps no row from before a commit that a reader brought in after it (concurrent)",
          "[node][flatcache][mt]") {
    // keep: pool readers with --pool-fill-keep, over one or two commits a round: fills of unwritten keys may land, of
    // written keys never.
    const bool keep = GENERATE(false, true);
    CAPTURE(keep);
    // Each round: readers note their epoch and begin (a snapshot of version n-1), the writer commits version n
    // and then apply()s it while the readers keep reading from their old snapshot, as a pool round that spans a
    // commit does. A hit a reader is given must be what its own snapshot holds, and when the round is over no row
    // of the cache may be anything but the new version -- a reader's late fill of an old value into a row that
    // apply() did not hold is what that would be.
    const Universe u = small_universe();
    std::mt19937_64 rng{7};
    Model db;
    uint64_t tag = 1000;
    for (const auto& a : u.accounts) {
        db.accounts[raw(a)] = row(++tag);
        for (const auto& s : u.slots) db.storage[Model::skey(a, s)] = word(++tag);
    }
    FlatCache c{kAmple};
    c.set_keep_pool_fills(keep);
    uint64_t number = 1;
    evmc::bytes32 head = h32(1);
    c.bind(number, head);

    constexpr unsigned kThreads = 6;
    std::atomic<uint64_t> wrong{0}, served{0};
    for (int round = 0; round < 300; ++round) {
        if (round % 2 == 0) {  // an empty cache at the start of every other round: nothing is held to be updated
            c.invalidate();
            c.bind(number, head);
        }
        const Model before = db;  // the readers' snapshot
        const auto probe = c.reader(FlatCache::Src::kPool);
        std::atomic<unsigned> ready{0};
        std::atomic<bool> applied{false};
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t] {
                std::mt19937_64 trng{static_cast<uint64_t>(round) * 100 + t};
                const auto r = c.reader(keep ? FlatCache::Src::kPool : FlatCache::Src::kBlock);  // noted BEFORE the snapshot
                ready.fetch_add(1);
                if (keep && t % 2 == 1) {  // fills only after the commit: where --pool-fill-keep matters
                    while (!applied.load()) std::this_thread::yield();
                }
                uint64_t bad = 0, hits = 0;
                Tally tally;
                for (uint64_t i = 0;; ++i) {
                    if (applied.load() && i % 64 == 0 && trng() % 2 == 0) break;
                    const auto& a = u.accounts[trng() % u.accounts.size()];
                    if (trng() % 2 == 0) {
                        const size_t reads = tally.reads;
                        const auto got = read_account(r, before, a, tally);
                        const auto want = before.account(a);
                        bad += got.has_value() != want.has_value() || (want && !(*got == *want));
                        hits += tally.reads == reads;
                    } else {
                        if (keep && t % 2 == 0 && !applied.load()) continue;  // the slots are left to the late readers
                        const auto& s = u.slots[trng() % u.slots.size()];
                        const size_t reads = tally.reads;
                        const auto got = read_slot(r, before, a, s, tally);
                        const auto want = before.slot(a, s);
                        bad += got.has_value() != want.has_value() || (want && !(*got == *want));
                        hits += tally.reads == reads;
                    }
                    if (i % 16 == 0) std::this_thread::yield();
                }
                wrong.fetch_add(bad);
                served.fetch_add(hits);
            });
        }
        while (ready.load() < kThreads) std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::microseconds(rng() % 300));
        for (int blocks = 1 + (keep ? round % 2 : 0); blocks > 0; --blocks) {
            const evmc::bytes32 block_hash = h32(++tag);
            const auto ws = random_ws(rng, u, number + 1, block_hash, head, tag);
            db.commit(ws);  // the commit lands...
            c.apply(ws);    // ...and then the cache follows
            ++number;
            head = block_hash;
        }
        applied.store(true);
        if (keep) probe.fill_account(addr(9000 + static_cast<uint64_t>(round)), std::nullopt);  // outside the universe, written by no block
        for (auto& th : threads) th.join();
        const Audit a = audit(c, db, u);
        REQUIRE(a.wrong == 0);
    }
    CHECK(wrong.load() == 0);
    CHECK(served.load() > 0);
    const auto st = c.stats();
    using FO = FlatCache::FillOut;
    const auto kept = st.fill(FlatCache::Src::kPool, Kind::kAccount, FO::kKept) +
                      st.fill(FlatCache::Src::kPool, Kind::kSlot, FO::kKept);
    if (keep) {
        CHECK(st.fill(FlatCache::Src::kPool, Kind::kAccount, FO::kKept) >= 300);  // the probe's, one a round
    } else {
        CHECK(kept == 0);
    }
}

TEST_CASE("FlatCache: a slot filled as its account is deleted does not outlive the delete (concurrent)",
          "[node][flatcache][mt]") {
    // The first slot of an account is filled by a reader that began before the commit that deletes the
    // account, at the very moment apply() decides whether the account may hold slots. Whichever wins, no row
    // of the account may be served as present afterwards: the fill is either refused (apply() had stopped
    // service), finished before apply() looked (so apply() wipes it), or -- the case the barrier in the
    // wipe is for -- begun before apply() stopped service, when apply() must wait for it before it counts.
    FlatCache c{FlatCache::kShards * 64 * 1024};
    const evmc::address a = addr(1);
    constexpr unsigned kThreads = 3;
    constexpr uint64_t kRounds = 4000;
    uint64_t number = 1;
    evmc::bytes32 head = h32(1);
    std::mt19937_64 rng{11};
    size_t stale = 0, filled_before = 0;
    // A busy wait: the two sides are to meet within nanoseconds of each other, which a sleep cannot do.
    auto spin_for = [](uint64_t n) {
        for (uint64_t i = 0; i < n; ++i) __asm__ __volatile__("" ::: "memory");
    };
    for (uint64_t round = 0; round < kRounds; ++round) {
        c.invalidate();
        c.bind(number, head);
        std::atomic<unsigned> ready{0};
        std::atomic<bool> go{false};
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < kThreads; ++t) {
            const uint64_t spin = rng() % 600;
            threads.emplace_back([&, t, spin] {
                const auto r = c.reader();  // begun before the commit
                ready.fetch_add(1);
                while (!go.load()) {
                }
                spin_for(spin);
                r.fill_storage(a, word(t + 1), word(100 + t));
            });
        }
        while (ready.load() < kThreads) std::this_thread::yield();
        auto ws = make_ws(number + 1, h32(1000 + round), head);
        ws.accounts.emplace_back(a, std::nullopt);
        go.store(true);
        spin_for(rng() % 300);
        c.apply(ws);
        for (auto& th : threads) th.join();
        ++number;
        head = h32(1000 + round);
        const auto r = c.reader();
        for (unsigned t = 0; t < kThreads; ++t) {
            evmc::bytes32 v{};
            const Hit h = r.storage(a, word(t + 1), v);
            stale += h == Hit::kPresent;
            filled_before += h == Hit::kAbsent;
        }
    }
    // How often the fill beat the delete (and was wiped) rather than lost to it depends on how many CPUs the
    // threads get to run on at once: not a property to assert, only to show.
    INFO("fills that landed before the delete and were wiped: " << filled_before << " of " << kRounds * kThreads);
    CHECK(stale == 0);
}

// ------------------------------------------------------------- against a real HostDb

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        // The process id too: ctest runs each test case as a process of its own, and in parallel.
        path = std::filesystem::temp_directory_path() /
               ("z6m_flatcache_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" +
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

//! What mdbx answers for the rows of a universe, offered to the cache the way a reader's misses are.
void read_through_db(const HostDb& db, const FlatCache::Reader& r, const Universe& u) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    for (const auto& a : u.accounts) {
        AccountRow held;
        if (r.account(a, held) == Hit::kMiss) r.fill_account(a, db.get_account(*rt, a));
        for (const auto& s : u.slots) {
            evmc::bytes32 v{};
            if (r.storage(a, s, v) == Hit::kMiss) r.fill_storage(a, s, db.get_storage(*rt, a, s));
        }
    }
    for (const auto& h : u.codes) {
        if (r.code(h) == nullptr) {
            if (const auto b = db.get_code(*rt, h)) r.fill_code(h, *b);
        }
    }
}

//! The cache against the database over the whole universe: a hit must be what mdbx holds. Returns how
//! many rows the cache answered.
size_t expect_consistent(const HostDb& db, FlatCache& c, const Universe& u) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    const auto r = c.reader();
    size_t hits = 0;
    for (const auto& a : u.accounts) {
        AccountRow held;
        const Hit h = r.account(a, held);
        if (h != Hit::kMiss) {
            ++hits;
            const auto row = db.get_account(*rt, a);
            CHECK(row.has_value() == (h == Hit::kPresent));
            if (row && h == Hit::kPresent) CHECK(*row == held);
        }
        for (const auto& s : u.slots) {
            evmc::bytes32 v{};
            const Hit sh = r.storage(a, s, v);
            if (sh == Hit::kMiss) continue;
            ++hits;
            const auto got = db.get_storage(*rt, a, s);
            CHECK(got.has_value() == (sh == Hit::kPresent));
            if (got && sh == Hit::kPresent) CHECK(*got == v);
        }
    }
    for (const auto& h : u.codes) {
        const auto held = r.code(h);
        if (!held) continue;
        ++hits;
        const auto got = db.get_code(*rt, h);
        REQUIRE(got.has_value());
        CHECK(Bytes{got->begin(), got->end()} == *held);
    }
    return hits;
}

}  // namespace

TEST_CASE("FlatCache follows HostDb::commit_block, including a deleted account's storage and its re-creation",
          "[node][flatcache][hostdb]") {
    TempDb tmp{"commit"};
    auto db = tmp.open();
    const evmc::address x = addr(1), y = addr(2), z = addr(3), w = addr(4);
    Universe u;
    u.accounts = {x, y, z, w};
    u.slots = {word(1), word(2), word(3)};
    u.codes = {h32(1), h32(2)};

    // Block 1: x, y, z exist; x and y have slots, z one.
    auto ws1 = make_ws(1, h32(1), evmc::bytes32{});
    ws1.accounts.emplace_back(x, row(1));
    ws1.accounts.emplace_back(y, row(2));
    ws1.accounts.emplace_back(z, row(3));
    ws1.storage.emplace_back(x, word(1), word(11));
    ws1.storage.emplace_back(x, word(2), word(12));
    ws1.storage.emplace_back(y, word(1), word(21));
    ws1.storage.emplace_back(z, word(3), word(33));
    ws1.code.emplace_back(h32(1), body(1, 70));
    ws1.state_root = h32(101);
    commit(*db, ws1);

    FlatCache c{kAmple};
    c.bind(1, h32(1));
    read_through_db(*db, c.reader(), u);
    // 4 accounts + 12 slots + 1 body held (absences included: w has no row, and most slots are none).
    CHECK(c.entries(Kind::kAccount) == 4);
    CHECK(c.entries(Kind::kSlot) == 12);
    CHECK(c.entries(Kind::kCode) == 1);
    CHECK(expect_consistent(*db, c, u) == 17);

    // Block 2: x is deleted (and its slot 1 with it) yet slot 2 is put in the same block -- commit_block
    // deletes first, so the row is back; y's row changes and its slot 1 goes to zero; w is created with a
    // slot; z's slot changes; a body is added.
    auto ws2 = make_ws(2, h32(2), h32(1));
    ws2.accounts.emplace_back(x, std::nullopt);
    ws2.accounts.emplace_back(y, row(20));
    ws2.accounts.emplace_back(w, row(4));
    ws2.storage.emplace_back(x, word(2), word(22));
    ws2.storage.emplace_back(y, word(1), evmc::bytes32{});
    ws2.storage.emplace_back(w, word(1), word(41));
    ws2.storage.emplace_back(z, word(3), word(34));
    ws2.code.emplace_back(h32(2), body(2, 90));
    ws2.state_root = h32(102);
    commit(*db, ws2);
    c.apply(ws2);

    CHECK(expect_consistent(*db, c, u) == 17);  // nothing was dropped, nothing inserted
    const auto r = c.reader();
    AccountRow out;
    evmc::bytes32 v{};
    CHECK(r.account(x, out) == Hit::kAbsent);
    CHECK(r.storage(x, word(1), v) == Hit::kAbsent);  // taken with the account
    CHECK(r.storage(x, word(2), v) == Hit::kPresent);  // put back after it
    CHECK(v == word(22));
    CHECK(r.account(y, out) == Hit::kPresent);
    CHECK(out == row(20));
    CHECK(r.storage(y, word(1), v) == Hit::kAbsent);
    CHECK(r.account(w, out) == Hit::kPresent);  // was an absence the cache held
    CHECK(out == row(4));
    CHECK(r.storage(w, word(1), v) == Hit::kPresent);
    CHECK(v == word(41));
    CHECK(r.storage(z, word(3), v) == Hit::kPresent);
    CHECK(v == word(34));
    CHECK(r.code(h32(2)) == nullptr);  // a new body is not held until a read brings it

    // What mdbx answers for the rest is offered and agrees.
    read_through_db(*db, c.reader(), u);
    CHECK(expect_consistent(*db, c, u) == 18);

    // And the next block follows it in turn.
    auto ws3 = make_ws(3, h32(3), h32(2));
    ws3.accounts.emplace_back(z, std::nullopt);
    ws3.state_root = h32(103);
    commit(*db, ws3);
    c.apply(ws3);
    expect_consistent(*db, c, u);
    CHECK(c.reader().storage(z, word(3), v) == Hit::kAbsent);
}

TEST_CASE("FlatCache after an unwind: invalidate, unwind_to, bind, and the replacement branch",
          "[node][flatcache][hostdb]") {
    TempDb tmp{"unwind"};
    auto db = tmp.open();
    const evmc::address x = addr(1), y = addr(2);
    Universe u;
    u.accounts = {x, y};
    u.slots = {word(1), word(2)};

    auto ws1 = make_ws(1, h32(1), evmc::bytes32{});
    ws1.accounts.emplace_back(x, row(1));
    ws1.storage.emplace_back(x, word(1), word(11));
    ws1.state_root = h32(101);
    commit(*db, ws1);

    FlatCache c{kAmple};
    c.bind(1, h32(1));
    read_through_db(*db, c.reader(), u);

    // Block 2 changes x and its slot and creates y and its slot, with the pre-images an unwind restores from;
    // the cache follows, and then reads what it did not hold.
    auto ws2 = make_ws(2, h32(2), h32(1));
    ws2.accounts.emplace_back(x, row(2));
    ws2.accounts.emplace_back(y, row(10));
    ws2.storage.emplace_back(x, word(1), word(12));
    ws2.storage.emplace_back(y, word(1), word(21));
    ws2.undo.accounts.emplace_back(x, row(1));
    ws2.undo.accounts.emplace_back(y, std::nullopt);
    ws2.undo.storage.emplace_back(x, word(1), word(11));
    ws2.undo.storage.emplace_back(y, word(1), evmc::bytes32{});
    ws2.state_root = h32(102);
    commit(*db, ws2);
    c.apply(ws2);
    read_through_db(*db, c.reader(), u);
    expect_consistent(*db, c, u);
    evmc::bytes32 v{};
    REQUIRE(c.reader().storage(y, word(1), v) == Hit::kPresent);

    // The unwind puts block 1's rows back; the pipeline invalidates before it, and refresh_head() tags the
    // cache with the head the database is at.
    const auto stale = c.reader();
    c.invalidate();
    {
        auto wt = db->begin_write();
        REQUIRE(wt.has_value());
        REQUIRE(db->unwind_to(*wt, 1).has_value());
        REQUIRE(wt->commit().has_value());
    }
    c.bind(1, h32(1));
    CHECK(c.entries() == 0);
    stale.fill_account(y, row(10));  // the reader that was running through it fills nothing
    CHECK(c.entries() == 0);
    read_through_db(*db, c.reader(), u);
    CHECK(expect_consistent(*db, c, u) == 2 + 4);
    AccountRow out;
    CHECK(c.reader().account(y, out) == Hit::kAbsent);
    CHECK(c.reader().storage(x, word(1), v) == Hit::kPresent);
    CHECK(v == word(11));

    // The replacement block 2' goes the other way.
    auto ws2b = make_ws(2, h32(0x22), h32(1));
    ws2b.accounts.emplace_back(y, row(30));
    ws2b.storage.emplace_back(y, word(2), word(23));
    ws2b.state_root = h32(0x1022);
    commit(*db, ws2b);
    c.apply(ws2b);
    expect_consistent(*db, c, u);
    CHECK(c.reader().account(y, out) == Hit::kPresent);
    CHECK(out == row(30));
    CHECK(c.reader().storage(y, word(2), v) == Hit::kPresent);
    CHECK(v == word(23));
}

namespace {

//! What a HostBackend answered for a list of questions, in a form that compares.
struct Answers {
    std::vector<std::string> lines;
    bool operator==(const Answers&) const = default;
};

std::string hexs(const uint8_t* p, size_t n) { return silkworm::to_hex(ByteView{p, n}); }

std::string describe(const ::zilkworm::Account& a) {
    return hexs(a.addr, 20) + "/" + std::to_string(a.nonce) + "/" + hexs(a.balance, 32) + "/" + hexs(a.code_hash, 32) +
           "/" + hexs(a.storage_root, 32) + "/rlp=" + hexs(a.acc_rlp_buf, a.acc_rlp_len) + "/" +
           std::to_string(a.acc_rlp_sroot_off) + "/" + std::to_string(a.deleted) + std::to_string(a.modified) +
           std::to_string(a.slot_count) + "/" + std::to_string(a.code_store_len);
}

//! The questions DirectState's first touches put to the port, in the order execution would.
Answers ask(const ::zilkworm::HostBackend& be, const Universe& u) {
    Answers out;
    for (const auto& a : u.accounts) {
        ::zilkworm::Account acc{};
        const bool found = be.get_account(a, acc);
        out.lines.push_back("A " + hexs(a.bytes, 20) + (found ? " " + describe(acc) : " absent"));
        for (const auto& s : u.slots) {
            evmc::bytes32 v;
            std::memset(v.bytes, 0xEE, 32);  // an absence must leave zero, whatever was there
            const bool f = be.get_storage(a, s, v);
            out.lines.push_back("S " + hexs(a.bytes, 20) + " " + hexs(s.bytes, 32) + (f ? " " : " absent ") +
                                hexs(v.bytes, 32));
        }
    }
    for (const auto& h : u.codes) {
        const ByteView c = be.get_code(h);
        out.lines.push_back("C " + hexs(h.bytes, 32) + " " + hexs(c.data(), c.size()));
    }
    return out;
}

//! A database of three accounts (one a contract), some slots, one body.
std::unique_ptr<HostDb> backend_db(const TempDb& tmp, Universe& u) {
    auto db = tmp.open();
    const evmc::address eoa = addr(1), contract = addr(2), empty = addr(3), nobody = addr(9);
    u.accounts = {eoa, contract, empty, nobody};
    u.slots = {word(1), word(2), word(3)};
    u.codes = {h32(1), h32(2)};  // h32(2) is a body the database does not hold
    auto ws = make_ws(1, h32(1), evmc::bytes32{});
    ws.accounts.emplace_back(eoa, row(1));
    AccountRow c = row(2);
    c.code_hash = h32(1);
    ws.accounts.emplace_back(contract, c);
    ws.accounts.emplace_back(empty, AccountRow{});
    ws.storage.emplace_back(contract, word(1), word(5));
    ws.storage.emplace_back(contract, word(3), word(7));
    ws.storage.emplace_back(eoa, word(2), word(8));
    ws.code.emplace_back(h32(1), body(1, 130));
    ws.state_root = h32(101);
    commit(*db, ws);
    return db;
}

}  // namespace

TEST_CASE("DbHostBackend with the flat cache answers what it answers without, and reads mdbx only for the rest",
          "[node][flatcache][hostdb]") {
    TempDb tmp{"backend"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));

    Answers plain, cold, warm;
    DbHostBackend::ReadStats plain_stats{}, cold_stats{}, warm_stats{};
    silkworm::BackendReads plain_reads, cold_reads, warm_reads;  // as the serial pass's meter takes them
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        plain = ask(be, u);
        CHECK(be.read_stats().account_hits == 0);
        CHECK(be.read_stats().accounts == u.accounts.size());
        plain_stats = be.read_stats();
        plain_reads = be.backend_reads();
    }
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        cold = ask(be, u);
        cold_stats = be.read_stats();
        cold_reads = be.backend_reads();
    }
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        warm = ask(be, u);
        warm_stats = be.read_stats();
        warm_reads = be.backend_reads();
    }
    REQUIRE(plain.lines.size() == 4 + 4 * 3 + 2);
    CHECK(cold == plain);
    CHECK(warm == plain);
    // Cold: everything went to mdbx and was offered. Warm: nothing did -- absences included.
    CHECK(cold_stats.accounts == 4);
    CHECK(cold_stats.slots == 12);
    CHECK(cold_stats.codes == 2);
    CHECK(cold_stats.account_hits + cold_stats.slot_hits + cold_stats.code_hits == 0);
    CHECK(warm_stats.accounts == 0);
    CHECK(warm_stats.slots == 0);
    CHECK(warm_stats.account_hits == 4);
    CHECK(warm_stats.slot_hits == 12);
    CHECK(warm_stats.code_hits == 1);  // the body the database lacks is never recorded: asked of mdbx again
    CHECK(warm_stats.codes == 1);
    CHECK(c.entries(Kind::kAccount) == 4);
    CHECK(c.entries(Kind::kSlot) == 12);
    CHECK(c.entries(Kind::kCode) == 1);

    // The serial pass's meter takes the same counts per kind: the reads that reached the backend (hits and misses), the ones
    // mdbx answered (the misses), and the time in all of them -- both halves of the ReadStats split, since its counts are
    // both halves too. A figure under another kind's name would show here.
    using Reads = silkworm::BackendReads;
    auto check_reads = [](const char* what, const silkworm::BackendReads& r, const DbHostBackend::ReadStats& s,
                          const size_t calls[Reads::kKinds], const size_t from_db[Reads::kKinds]) {
        INFO(what);
        for (unsigned k = 0; k < Reads::kKinds; ++k) {
            INFO("kind " << k);
            CHECK(r.calls[k] == calls[k]);
            CHECK(r.db[k] == from_db[k]);
        }
        CHECK(r.wait_ns == s.account_ns + s.slot_ns + s.code_ns + s.account_hit_ns + s.slot_hit_ns + s.code_hit_ns);
        CHECK(r.wait_ns > 0);
    };
    const size_t every[Reads::kKinds] = {4, 12, 2}, last_code[Reads::kKinds] = {0, 0, 1};
    check_reads("without the cache", plain_reads, plain_stats, every, every);
    check_reads("cold", cold_reads, cold_stats, every, every);
    check_reads("warm", warm_reads, warm_stats, every, last_code);  // the body the database lacks is asked of mdbx again

    // A view handed out stays valid for the backend's life, whatever happens to the cache.
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        const ByteView code = be.get_code(h32(1));
        REQUIRE(code.size() == 130);
        c.invalidate();
        c.bind(1, h32(1));
        for (uint64_t i = 100; i < 600; ++i) c.reader().fill_code(h32(i), view(body(i, 100)));
        CHECK(Bytes{code.begin(), code.end()} == body(1, 130));
    }
}

TEST_CASE("get_code hands back the shared body it serves (--loop-code-ref), and none when it holds none",
          "[node][flatcache][hostdb]") {
    // The port's promise for the state's code-by-reference: the shared body behind the view, handed out only when the
    // backend has one, and the very object the cache keeps -- so that keeping it is keeping the same bytes.
    TempDb tmp{"codeheld"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    auto rt = db->begin_read();
    REQUIRE(rt.has_value());
    {
        // No cache: the view is mdbx's, and nothing is handed out.
        DbHostBackend be{*db, *rt};
        std::shared_ptr<const Bytes> held;
        const ByteView code = be.get_code(h32(1), &held);
        CHECK(code.size() == 130);
        CHECK(held == nullptr);
    }
    {
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(c.reader());
        // A miss: the fill's copy, the bytes the view has.
        std::shared_ptr<const Bytes> filled;
        const ByteView cold = be.get_code(h32(1), &filled);
        REQUIRE(filled != nullptr);
        CHECK(Bytes{cold.begin(), cold.end()} == *filled);
        // A hit: the very body the cache keeps, no copy.
        std::shared_ptr<const Bytes> warm;
        const ByteView hit = be.get_code(h32(1), &warm);
        CHECK(warm == filled);
        CHECK(Bytes{hit.begin(), hit.end()} == *warm);
        // The body the database lacks: no fill, nothing shared.
        std::shared_ptr<const Bytes> absent;
        const ByteView none = be.get_code(h32(2), &absent);
        CHECK(none.empty());
        CHECK(absent == nullptr);
    }
}

TEST_CASE("BlockReadMemo: one value per key per generation; a closed block's ticket puts nothing", "[node][flatcache][read-memo]") {
    using MH = BlockReadMemo::Hit;
    BlockReadMemo m{4, 4};  // 16 slots each: probes wrap and fill up
    AccountRow out;
    evmc::bytes32 v{};
    CHECK(m.ticket(5) == 0);  // never opened
    m.begin(5);
    CHECK(m.ticket(6) == 0);  // another snapshot
    CHECK(m.ticket(0) == 0);
    const uint64_t t1 = m.ticket(5);
    REQUIRE(t1 != 0);
    CHECK(m.put_account(t1, addr(1), row(1)));
    CHECK(m.put_account(t1, addr(2), std::nullopt));
    CHECK_FALSE(m.put_account(t1, addr(1), row(9)));  // held: the first answer stays (one value per key per block)
    CHECK(m.put_storage(t1, addr(1), word(1), word(3)));
    CHECK(m.put_storage(t1, addr(1), word(2), std::nullopt));
    REQUIRE(m.get_account(addr(1), out) == MH::kPresent);
    CHECK(out == row(1));
    CHECK(m.get_account(addr(2), out) == MH::kAbsent);
    CHECK(m.get_account(addr(3), out) == MH::kMiss);
    REQUIRE(m.get_storage(addr(1), word(1), v) == MH::kPresent);
    CHECK(v == word(3));
    CHECK(m.get_storage(addr(1), word(2), v) == MH::kAbsent);
    CHECK(m.get_storage(addr(2), word(1), v) == MH::kMiss);  // same slot, other account
    m.add_puts(t1, 4);
    CHECK(m.puts() == 4);
    // Full: 16 slots take at most 16 keys, the rest are dropped and miss.
    for (uint64_t i = 10; i < 40; ++i) m.put_account(t1, addr(i), row(i));
    size_t held = 0;
    for (uint64_t i = 10; i < 40; ++i) {
        const auto h = m.get_account(addr(i), out);
        if (h == MH::kMiss) continue;
        ++held;
        CHECK(out == row(i));
    }
    CHECK(held <= 14);
    // The next block: nothing of the last one is served, and its ticket puts nothing.
    m.begin(7);
    CHECK(m.get_account(addr(1), out) == MH::kMiss);
    CHECK(m.get_storage(addr(1), word(1), v) == MH::kMiss);
    CHECK_FALSE(m.put_account(t1, addr(1), row(1)));
    m.add_puts(t1, 9);  // a closed block's count is not this one's
    CHECK(m.puts() == 0);
    CHECK(m.get_account(addr(1), out) == MH::kMiss);
    const uint64_t t2 = m.ticket(7);
    REQUIRE(t2 > t1);
    m.put_account(t2, addr(1), row(2));
    REQUIRE(m.get_account(addr(1), out) == MH::kPresent);
    CHECK(out == row(2));
    // Closed (a re-run, an overlay block): no tickets, no answers.
    m.end();
    CHECK(m.ticket(7) == 0);
    CHECK(m.get_account(addr(1), out) == MH::kMiss);
    m.put_account(t2, addr(5), row(5));
    m.begin(7);
    CHECK(m.get_account(addr(5), out) == MH::kMiss);
}

TEST_CASE("BlockReadMemo: concurrent putters and a reader see only whole entries", "[node][flatcache][read-memo]") {
    using MH = BlockReadMemo::Hit;
    BlockReadMemo m{10, 10};
    for (uint64_t round = 0; round < 3; ++round) {
        m.begin(100 + round);
        const uint64_t t = m.ticket(100 + round);
        REQUIRE(t != 0);
        std::atomic<bool> go{false};
        std::vector<std::thread> th;
        for (unsigned w = 0; w < 6; ++w) {
            th.emplace_back([&, w] {
                while (!go.load()) std::this_thread::yield();
                for (uint64_t i = 0; i < 600; ++i) {
                    const uint64_t k = (i * 7 + w * 13) % 600;  // overlapping keys, each worker in its own order
                    m.put_account(t, addr(k), row(k + round));
                    m.put_storage(t, addr(k % 50), word(k), word(k * 3 + round));
                }
            });
        }
        std::atomic<size_t> wrong{0};
        th.emplace_back([&] {  // the engine: reads while they put
            while (!go.load()) std::this_thread::yield();
            for (int pass = 0; pass < 4; ++pass) {
                for (uint64_t k = 0; k < 600; ++k) {
                    AccountRow r;
                    evmc::bytes32 v{};
                    const auto h = m.get_account(addr(k), r);
                    if (h == MH::kAbsent || (h == MH::kPresent && !(r == row(k + round)))) ++wrong;
                    const auto hs = m.get_storage(addr(k % 50), word(k), v);
                    if (hs == MH::kAbsent || (hs == MH::kPresent && v != word(k * 3 + round))) ++wrong;
                }
            }
        });
        go.store(true);
        for (auto& x : th) x.join();
        CHECK(wrong.load() == 0);
        size_t acc = 0, slot = 0;
        for (uint64_t k = 0; k < 600; ++k) {
            AccountRow r;
            evmc::bytes32 v{};
            if (m.get_account(addr(k), r) == MH::kPresent && r == row(k + round)) ++acc;
            if (m.get_storage(addr(k % 50), word(k), v) == MH::kPresent && v == word(k * 3 + round)) ++slot;
        }
        CHECK(acc > 550);  // a few keys may find their probe window full
        CHECK(slot > 550);
    }
}

TEST_CASE("DbHostBackend --read-memo: the engine reads the workers' answers, and only at their snapshot",
          "[node][flatcache][hostdb][read-memo]") {
    TempDb tmp{"memo_backend"};
    Universe u;
    auto db = backend_db(tmp, u);
    Answers plain;
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        plain = ask(be, u);
    }
    const bool flat = GENERATE(false, true);
    CAPTURE(flat);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    BlockReadMemo m;
    auto w = db->begin_read();  // the engine's snapshot
    REQUIRE(w.has_value());
    REQUIRE(w->id() != 0);
    m.begin(w->id());
    // A worker: its own thread and read txn (one per thread); no commit since, so the engine's snapshot.
    auto worker = [&](bool expect_put, Answers& got, uint64_t& id, size_t& memo_hits) {
        std::thread([&] {
            auto rt = db->begin_read();
            if (!rt) return;
            id = rt->id();
            DbHostBackend be{*db, *rt};
            if (flat) be.set_flat_cache(c.reader());
            if (be.set_memo_putter(&m) != expect_put) return;
            got = ask(be, u);
            memo_hits = be.read_stats().memo_hits;
        }).join();
    };
    {
        Answers got;
        uint64_t id = 0;
        size_t hits = 1;
        worker(true, got, id, hits);
        CHECK(id == w->id());
        CHECK(got == plain);
        CHECK(hits == 0);  // a putter never reads it
    }
    const size_t keys = u.accounts.size() * (1 + u.slots.size());
    CHECK(m.puts() == keys);
    DbHostBackend eng{*db, *w};
    if (flat) eng.set_flat_cache(c.reader());
    eng.set_memo_reader(&m);
    CHECK(ask(eng, u) == plain);
    const auto& rs = eng.read_stats();
    CHECK(rs.memo_hits == keys);
    CHECK(rs.accounts == 0);  // nothing reached mdbx but the codes, which the memo does not hold
    CHECK(rs.slots == 0);
    CHECK(rs.account_hits + rs.slot_hits == keys);

    // A worker whose snapshot is past a commit does not put: its rows are not the engine's.
    auto ws = make_ws(2, h32(2), h32(1));
    ws.accounts.emplace_back(addr(1), row(77));
    ws.storage.emplace_back(addr(2), word(1), word(66));
    std::thread([&] { commit(*db, ws); }).join();  // the engine's read txn stays open on this thread
    c.apply(ws);  // as the pipeline's commit does
    m.begin(w->id());
    {
        Answers got;
        uint64_t id = 0;
        size_t hits = 1;
        worker(false, got, id, hits);
        CHECK(id != 0);
        CHECK(id != w->id());
        CHECK_FALSE(got.lines.empty());
        CHECK(got != plain);  // block 2's rows
    }
    CHECK(m.puts() == 0);
    DbHostBackend eng2{*db, *w};
    eng2.set_memo_reader(&m);
    CHECK(ask(eng2, u) == plain);  // the old snapshot's rows, from mdbx
    CHECK(eng2.read_stats().memo_hits == 0);
}

TEST_CASE("the per-kind database waits cover the reads their counts count",
          "[node][flatcache][hostdb]") {
    // The VALID line prints a pair per kind: the reads that reached mdbx
    // (`db.accounts` and friends) and the time they waited
    // (`us.parts.db_account`/`db_slot`/`db_code`), and docs/host-exec/valid-line.md
    // glosses the second as "the time they took". A reader divides one by the
    // other, so the window has to be the same set of reads the count is. With the
    // flat cache on the two came apart: the window opened before the hit/miss
    // switch, so hits' time was charged to the misses.
    TempDb tmp{"waits"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    DbHostBackend::ReadStats cold{}, warm{};
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        ask(be, u);  // nothing held yet: everything goes to mdbx and fills the cache
        cold = be.read_stats();
    }
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        ask(be, u);  // the cache answers every account and slot, and one of two bodies
        warm = be.read_stats();
    }
    REQUIRE(cold.accounts == 4);
    REQUIRE(cold.account_hits == 0);
    REQUIRE(warm.accounts == 0);
    REQUIRE(warm.slots == 0);
    REQUIRE(warm.account_hits == 4);
    REQUIRE(warm.slot_hits == 12);

    // No read of that kind reached the database, so no database wait belongs to it.
    CHECK(warm.account_ns == 0);
    CHECK(warm.slot_ns == 0);
    // The one body the database had to give is not lost with them.
    CHECK(warm.codes == 1);
    CHECK(warm.code_ns > 0);
    // Cold: every read was a database read, so the whole wait is theirs there.
    CHECK(cold.account_ns > 0);
    CHECK(cold.slot_ns > 0);
    // And the time the cache's answers took is kept, under the hits' own names: a
    // wait is not allowed to vanish just because it was not the database's.
    CHECK(cold.account_hit_ns == 0);
    CHECK(cold.slot_hit_ns == 0);
    CHECK(cold.code_hit_ns == 0);
    CHECK(warm.account_hit_ns > 0);
    CHECK(warm.slot_hit_ns > 0);
    CHECK(warm.code_hit_ns > 0);  // one of the two bodies came from the cache
}

TEST_CASE("a DirectState first-touch run records the same pre-state with the flat cache, cold or warm",
          "[node][flatcache][hostdb]") {
    TempDb tmp{"recorder"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    const evmc::address eoa = addr(1), contract = addr(2), empty = addr(3), nobody = addr(9);

    // What execution does: first touches through the state, which the recorder sees.
    auto run = [&](const FlatCache::Reader& reader) {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(st.sanitize());
        WitnessRecorder rec;
        st.attach_host(be, rec);
        (void)st.get_balance(eoa);
        (void)st.read_storage(contract, word(1));
        (void)st.read_storage(contract, word(2));  // an absent slot: still recorded
        (void)st.read_storage(eoa, word(2));
        (void)st.read_code(contract);
        (void)st.get_balance(empty);
        (void)st.get_balance(nobody);  // an absent account: recorded for the undo journal
        (void)st.read_storage(nobody, word(1));
        Answers out;
        std::map<std::string, std::string> accounts;
        for (const auto& [a, ar] : rec.accounts()) {
            std::string s = ar.present ? describe(ar.pre) : "absent";
            for (const auto& [k, v] : ar.slots) s += " " + hexs(k.bytes, 32) + "=" + hexs(v.bytes, 32);
            accounts[hexs(a.bytes, 20)] = s;
        }
        for (const auto& [k, s] : accounts) out.lines.push_back(k + " " + s);
        std::map<std::string, std::string> codes;
        for (const auto& [h, b] : rec.codes()) codes[hexs(h.bytes, 32)] = hexs(b->data(), b->size());
        for (const auto& [k, s] : codes) out.lines.push_back("code " + k + " " + s);
        return out;
    };
    const Answers plain = run(FlatCache::Reader{});
    const Answers cold = run(c.reader());
    const Answers warm = run(c.reader());
    REQUIRE(plain.lines.size() >= 5);
    CHECK(cold == plain);
    CHECK(warm == plain);
    CHECK(c.stats().hits() > 0);
}

// --------------------------------------------------------------- the engine's hooks

TEST_CASE("an unwind through the engine drops the flat cache and tags it with the head it leaves",
          "[node][flatcache][hostdb][reorg]") {
    TempDb tmp{"engine"};
    auto db = tmp.open();
    // A chain of three blocks, each with the pre-image an unwind restores from.
    const evmc::address a = addr(1);
    for (uint64_t n = 1; n <= 3; ++n) {
        auto ws = make_ws(n, h32(n), n == 1 ? evmc::bytes32{} : h32(n - 1));
        ws.header.state_root = ws.state_root = h32(n + 100);
        ws.accounts.emplace_back(a, row(n));
        ws.undo.accounts.emplace_back(a, n == 1 ? std::nullopt : std::optional<AccountRow>{row(n - 1)});
        commit(*db, ws);
    }
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    pc.emit_witness = false;
    pc.flat_cache_bytes = kAmple;
    BlockPipeline pipe{*db, pc};
    pipe.refresh_head();
    EngineApi engine{pipe, *db, silkworm::kMainnetConfig};

    FlatCache& cache = pipe.flat_cache();
    REQUIRE(cache.enabled());
    REQUIRE(cache.reader().active());  // refresh_head() tagged it with the head
    cache.reader().fill_account(a, row(3));
    REQUIRE(cache.entries() == 1);

    // One that fails (above the head) is not an unwind, yet the cache is gone before it can matter: it stays
    // untagged until refresh_head() says which head the database is at.
    CHECK_FALSE(engine.unwind_locked(7).has_value());
    CHECK(cache.entries() == 0);
    CHECK_FALSE(cache.reader().active());
    pipe.refresh_head();
    CHECK(cache.reader().active());
    cache.reader().fill_account(a, row(3));
    CHECK(cache.entries() == 1);

    // The CL reorgs to a branch from block 1.
    REQUIRE(engine.unwind_locked(1).has_value());
    CHECK(cache.entries() == 0);
    REQUIRE(cache.reader().active());  // tagged with block 1, the head the database is at
    AccountRow out;
    cache.reader().fill_account(a, db->get_account(*db->begin_read(), a));
    CHECK(cache.reader().account(a, out) == Hit::kPresent);
    CHECK(out == row(1));
    const uint64_t epoch = cache.epoch();
    pipe.refresh_head();  // nothing moved: the same head, so the same cache
    CHECK(cache.epoch() == epoch);
    CHECK(cache.entries() == 1);
}

TEST_CASE("a diff applied through the engine drops the flat cache and tags it with the head the database is at",
          "[node][flatcache][hostdb][reorg]") {
    TempDb tmp{"engine_diff"};
    auto db = tmp.open();
    const evmc::address a = addr(1);
    auto ws = make_ws(1, h32(1), evmc::bytes32{});
    ws.state_root = ws.header.state_root = h32(101);
    ws.accounts.emplace_back(a, row(1));
    commit(*db, ws);
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    pc.emit_witness = false;
    pc.flat_cache_bytes = kAmple;
    BlockPipeline pipe{*db, pc};
    pipe.refresh_head();
    EngineApi engine{pipe, *db, silkworm::kMainnetConfig};

    FlatCache& cache = pipe.flat_cache();
    REQUIRE(cache.reader().active());
    cache.reader().fill_account(a, row(1));
    REQUIRE(cache.entries() == 1);
    const uint64_t clears = cache.stats().clears;

    // A diff that cannot be read is not applied; the rows are gone all the same, because apply_diff may have
    // rewritten any of them by the time it fails. refresh_head() tags the cache with the head the database is at
    // (and, tagged, a cache that was not dropped would keep its row).
    const auto r = engine.apply_diff_locked("/nonexistent/z6m_flat_cache_test_no_such_diff");
    CHECK_FALSE(r.has_value());
    CHECK(cache.entries() == 0);
    CHECK(cache.stats().clears > clears);
    CHECK(cache.reader().active());
}

// ------------------------------------------- the pipeline, end to end, with and without it

namespace {

//! A chain in which every rule of the merge is in force from the first block, so that a block needs no
//! proof of work and no transactions: a list of withdrawals is enough to change the state.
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

//! A database holding only the header of block 1, and a pipeline over it.
struct Rig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    BlockPipeline::TestHooks hooks;  // the pipeline points at this: it must outlive the pipeline
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> engine;

    Rig(const char* tag, size_t flat_bytes, uint32_t fallback_every = 0,
        const std::function<void(BlockPipeline::Config&)>& tune = {}) : tmp{tag} {
        db = tmp.open();
        auto ws = make_ws(1, evmc::bytes32{}, evmc::bytes32{});
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        commit(*db, ws);
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.test_hooks = &hooks;
        pc.network = "Mainnet";  // a name the bundle knows; nothing is verified against it
        pc.emit_witness = true;
        pc.keep_witness = 0;      // the witness rides the write set into the database
        pc.async_commit = false;  // the commit lands before execute() returns
        pc.prefetch_threads = 4;
        pc.prewarm_threads = 2;
        pc.flat_cache_bytes = flat_bytes;
        hooks.reuse_fallback_every = fallback_every;
        if (tune) tune(pc);
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        engine = std::make_unique<EngineApi>(*pipe, *db, chain);
    }

    silkworm::BlockHeader header(uint64_t n) {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rlp = db->get_header_rlp(*rt, n);
        REQUIRE(rlp.has_value());
        silkworm::BlockHeader h;
        ByteView v{*rlp};
        REQUIRE(silkworm::rlp::decode(v, h));
        return h;
    }
    Bytes witness(uint64_t n) {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto w = db->get_witness(*rt, n);
        return w ? *w : Bytes{};
    }
    //! The flat rows of the universe, as the database holds them.
    std::string state(const Universe& u) {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        std::string s;
        for (const auto& a : u.accounts) {
            const auto row = db->get_account(*rt, a);
            s += row ? std::to_string(row->nonce) + ":" + intx::to_string(row->balance) + ":" +
                           silkworm::to_hex(row->storage_root)
                     : "none";
            s += ";";
        }
        return s;
    }
};

//! A block of withdrawals to these accounts, in this order.
std::vector<silkworm::Withdrawal> withdrawals(std::mt19937_64& rng, const Universe& u, uint64_t& next_index) {
    std::vector<silkworm::Withdrawal> w;
    for (size_t i = 0, n = 3 + rng() % 6; i < n; ++i) {
        silkworm::Withdrawal x;
        x.index = next_index++;
        x.validator_index = 1000 + rng() % 50;
        x.address = u.accounts[rng() % u.accounts.size()];
        x.amount = 1 + rng() % 1'000'000;
        w.push_back(x);
    }
    return w;
}

struct Ran {
    BlockPipeline::Outcome out;
    evmc::bytes32 root{};
};

//! The block as the chain has it: its root is found by running it once with a wrong one (the pipeline answers
//! INVALID, leaves the database as it was, and says what it computed), then it is run for real.
Ran run_block(Rig& rig, const silkworm::BlockHeader& parent, const std::vector<silkworm::Withdrawal>& w) {
    Ran r;
    auto probe = rig.pipe->execute(make_block(parent, w, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    REQUIRE(probe.validation_error == "state root mismatch");
    r.root = probe.state_root;
    r.out = rig.pipe->execute(make_block(parent, w, r.root));
    return r;
}

}  // namespace

TEST_CASE("BlockPipeline with the flat cache runs a chain as it runs without it, across a reorg",
          "[node][flatcache][pipeline]") {
    Universe u;
    for (uint64_t i = 0; i < 12; ++i) u.accounts.push_back(addr(200 + i));
    constexpr uint64_t kBlocks = 14;
    const size_t flat = GENERATE(as<size_t>{}, kAmple, kTight);
    const uint32_t fallback_every = GENERATE(as<uint32_t>{}, 0u, 1u);
    CAPTURE(flat, fallback_every);

    Rig plain{"pipe_plain", 0};
    Rig cached{"pipe_cached", flat, fallback_every};
    REQUIRE(cached.pipe->flat_cache().enabled());
    REQUIRE_FALSE(plain.pipe->flat_cache().enabled());

    std::mt19937_64 rng{99};
    uint64_t next_index = 0;
    size_t hits = 0, serial_hits = 0;
    auto step = [&](uint64_t n, const std::vector<silkworm::Withdrawal>& w, bool warm) {
        const auto parent_a = plain.header(n - 1);
        const auto parent_b = cached.header(n - 1);
        REQUIRE(parent_a == parent_b);
        const Ran a = run_block(plain, parent_a, w);
        REQUIRE(a.out.status == BlockPipeline::Outcome::Status::kValid);
        // The cached pipeline is given the block with the root the plain one found: it must reach the same.
        const auto b_out = cached.pipe->execute(make_block(parent_b, w, a.root));
        INFO("block " << n);
        REQUIRE(b_out.status == BlockPipeline::Outcome::Status::kValid);
        CHECK(b_out.state_root == a.root);
        CHECK(b_out.witness_bytes == a.out.witness_bytes);
        CHECK(cached.witness(n) == plain.witness(n));
        CHECK_FALSE(cached.witness(n).empty());
        CHECK(cached.state(u) == plain.state(u));
        CHECK(cached.header(n) == plain.header(n));
        // A stale row would be caught by the re-run before a verdict, and look like a VALID block: it must not
        // have happened (unless it was asked for).
        CHECK(b_out.reuse_fallback == (fallback_every != 0));
        hits += b_out.flat_acc_hits;
        serial_hits += b_out.flat_main_acc_hits;
        // With a forced fallback the cache is dropped and a block runs from the database, so nothing is
        // answered; unforced, a cache that has been filled by a block answers the next one.
        if (fallback_every == 0 && warm) CHECK(b_out.flat_main_acc_hits > 0);
    };

    for (uint64_t n = 2; n <= kBlocks; ++n) step(n, withdrawals(rng, u, next_index), /*warm=*/n >= 4);
    if (fallback_every == 0) {
        CHECK(hits > 0);
        CHECK(serial_hits > 0);
        CHECK(cached.pipe->flat_cache().entries() > 0);
    }
    const auto before_reorg = cached.pipe->flat_cache().stats();

    // A reorg: the CL moves to a branch from block kBlocks-3; the engine unwinds, and the new branch is executed.
    REQUIRE(plain.engine->unwind_locked(kBlocks - 3).has_value());
    REQUIRE(cached.engine->unwind_locked(kBlocks - 3).has_value());
    CHECK(cached.pipe->flat_cache().entries() == 0);
    CHECK(cached.pipe->flat_cache().stats().clears > before_reorg.clears);
    CHECK(cached.pipe->flat_cache().reader().active());  // re-tagged with the head the database is at
    CHECK(cached.state(u) == plain.state(u));
    for (uint64_t n = kBlocks - 2; n <= kBlocks + 1; ++n) {
        // The first block after the reorg starts from an empty cache.
        step(n, withdrawals(rng, u, next_index), /*warm=*/n > kBlocks - 2);
    }
    if (fallback_every == 0) CHECK(cached.pipe->flat_cache().entries() > 0);
}

TEST_CASE("BlockPipeline: a row the flat cache holds wrongly is never a verdict", "[node][flatcache][pipeline]") {
    Universe u;
    for (uint64_t i = 0; i < 4; ++i) u.accounts.push_back(addr(300 + i));
    u.accounts.push_back(addr(777));
    Rig plain{"poison_plain", 0};
    Rig cached{"poison_cached", kAmple};

    // The block the chain has: a withdrawal to an account that does not exist yet.
    const std::vector<silkworm::Withdrawal> w{{0, 1, addr(777), 5}, {1, 2, addr(300), 7}};
    const Ran good = run_block(plain, plain.header(1), w);
    REQUIRE(good.out.status == BlockPipeline::Outcome::Status::kValid);

    // The cache is made to hold a row the database does not: a balance for the account that is not there.
    cached.pipe->flat_cache().reader().fill_account(addr(777), row(999));
    REQUIRE(cached.pipe->flat_cache().entries() == 1);

    const auto out = cached.pipe->execute(make_block(cached.header(1), w, good.root));
    // The root the wrong row produces differs from the header's; the pipeline takes that for the cache's doing,
    // drops the cache and runs the block again from the database: VALID, and the same as the plain run's.
    REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(out.reuse_fallback);
    CHECK(out.state_root == good.root);
    CHECK(cached.witness(2) == plain.witness(2));
    CHECK(cached.state(u) == plain.state(u));
    CHECK(cached.pipe->flat_cache().stats().clears >= 2);
    // What it holds now was read from the database (and updated by the block's commit).
    AccountRow held;
    REQUIRE(cached.pipe->flat_cache().reader().account(addr(777), held) == Hit::kPresent);
    CHECK(held.balance == intx::uint256{5} * 1'000'000'000);
}

TEST_CASE("BlockPipeline with the flat cache still answers INVALID for a block that is",
          "[node][flatcache][pipeline]") {
    Universe u;
    for (uint64_t i = 0; i < 4; ++i) u.accounts.push_back(addr(300 + i));
    Rig plain{"invalid_plain", 0};
    Rig cached{"invalid_cached", kAmple};
    std::mt19937_64 rng{5};
    uint64_t next_index = 0;
    const auto w1 = withdrawals(rng, u, next_index);
    const Ran first = run_block(plain, plain.header(1), w1);
    REQUIRE(cached.pipe->execute(make_block(cached.header(1), w1, first.root)).status ==
            BlockPipeline::Outcome::Status::kValid);

    // The next block withdraws to the same accounts, so the cache answers, and carries a root that is wrong:
    // after the cache is blamed and cleared and the block is run again from the database, it is INVALID all
    // the same, and nothing was written.
    const auto w2 = withdrawals(rng, u, next_index);
    const auto head_before = cached.pipe->head();
    const auto out = cached.pipe->execute(make_block(cached.header(2), w2, word(0xBAD)));
    CHECK(out.status == BlockPipeline::Outcome::Status::kInvalid);
    CHECK(out.validation_error == "state root mismatch");
    CHECK(out.reuse_fallback);  // run twice: once with the cache, once without
    const auto head_after = cached.pipe->head();
    CHECK(head_after.number == head_before.number);
    CHECK(head_after.hash == head_before.hash);
    CHECK(cached.state(u) == plain.state(u));
    // And the chain goes on from where it was.
    const Ran second = run_block(plain, plain.header(2), w2);
    const auto ok = cached.pipe->execute(make_block(cached.header(2), w2, second.root));
    CHECK(ok.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(ok.state_root == second.root);
    CHECK(cached.witness(3) == plain.witness(3));
}

// ------------------------------------------- the flat cache across a restart, through the pipeline

namespace {
//! A directory that cleans up after itself (the flat dump's, not the database's).
struct TempDumpDir {
    std::filesystem::path path;
    TempDumpDir() {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m-flat-dump-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
        REQUIRE_FALSE(ec);
    }
    ~TempDumpDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};
}  // namespace

TEST_CASE("the flat cache dumps and loads through the pipeline: the commit window, and what is refused",
          "[node][flatcache][pipeline][flatpersist]") {
    Universe u;
    for (uint64_t i = 0; i < 4; ++i) u.accounts.push_back(addr(300 + i));
    u.accounts.push_back(addr(777));
    // The commit runs in the background: a shutdown dump can arrive while it is
    // still landing, which is the window the dump must survive.
    Rig cached{"flatpersist_pipe", kAmple, 0, [](BlockPipeline::Config& pc) { pc.async_commit = true; }};

    // Blocks 2 and 3 land; the commit runs in the background, so each block is
    // joined before the next one's parent header is read.
    const std::vector<silkworm::Withdrawal> w1{{0, 1, addr(777), 5}, {1, 2, addr(300), 7}};
    const Ran two = run_block(cached, cached.header(1), w1);
    REQUIRE(two.out.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(cached.pipe->sync().has_value());
    const std::vector<silkworm::Withdrawal> w2{{2, 3, addr(301), 9}};
    const Ran three = run_block(cached, cached.header(2), w2);
    REQUIRE(three.out.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(cached.pipe->sync().has_value());

    // Block 4 lands, and VALID is back while its commit is still running. The
    // shutdown dump now -- before anything else joins that thread.
    const std::vector<silkworm::Withdrawal> w3{{3, 4, addr(302), 4}};
    auto probe = cached.pipe->execute(make_block(cached.header(3), w3, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const auto four = cached.pipe->execute(make_block(cached.header(3), w3, probe.state_root));
    REQUIRE(four.status == BlockPipeline::Outcome::Status::kValid);

    TempDumpDir dir;
    const auto dumped = cached.pipe->dump_flat_cache(dir.path);
    INFO("dump: " << dumped.why);
    REQUIRE(dumped.ok);
    CHECK(dumped.entries > 0);
    // The dump's sync() has joined block 4's commit: the head it left is the
    // head the file was labelled with.
    const auto rt = cached.db->begin_read();
    REQUIRE(rt.has_value());
    const Meta m = cached.db->get_meta(*rt);
    // The file says head 4, and the rows are head 4's: block 4 credited addr(302),
    // which nothing before it held, so rows of head 3 would not do.
    FlatCache back{kAmple};
    back.bind(m.head, m.head_hash);
    const auto load = zilkworm::host::cache_persist::load_flat(back, dir.path, m.head, m.head_hash,
                                                              m.state_root);
    INFO("load: " << load.why);
    REQUIRE(load.ok);
    const FlatCache::Reader br = back.reader();
    AccountRow held;
    REQUIRE(br.account(addr(302), held) == Hit::kPresent);
    CHECK(held.balance == intx::uint256{4} * 1'000'000'000);
    // What the older blocks wrote is in the database, not necessarily in this
    // dump: without --cache-write-through an async commit's tag moves at the
    // commit, so the next block's refresh_head() re-tags a cold cache and the
    // dump carries the last block's reads only. A miss here reads the
    // database, which is the truth either way.
    CHECK(br.account(addr(777), held) == Hit::kMiss);

    // An untagged cache holds nothing: refused, not an empty file.
    cached.pipe->invalidate_flat_cache();
    const auto none = cached.pipe->dump_flat_cache(dir.path);
    CHECK_FALSE(none.ok);
    CHECK(none.why == "the cache holds nothing");
    // A tag off the head names a file no load could trust: refused too.
    cached.pipe->flat_cache().bind(999, h32(999));
    const auto stray = cached.pipe->dump_flat_cache(dir.path);
    CHECK_FALSE(stray.ok);
    CHECK(stray.why.find("the cache is at head 999") != std::string::npos);
    // The refused dump left the earlier file standing.
    FlatCache again{kAmple};
    again.bind(m.head, m.head_hash);
    const auto reload = zilkworm::host::cache_persist::load_flat(again, dir.path, m.head, m.head_hash,
                                                                m.state_root);
    REQUIRE(reload.ok);
    CHECK(again.entries() == back.entries());
}

// ------------------------------------------- randomized, against the real HostDb::commit_block

TEST_CASE("FlatCache follows HostDb::commit_block for random write sets (differential, real mdbx)",
          "[node][flatcache][hostdb]") {
    // A universe small enough that deletions, re-creations, zero puts, repeated accounts in one write set and
    // evictions collide all the time. After every commit the cache's every answer is compared with mdbx's.
    const uint64_t seed = GENERATE(as<uint64_t>{}, 1, 2, 3);
    const size_t budget = GENERATE(as<size_t>{}, kAmple, kTight);
    CAPTURE(seed, budget);
    TempDb tmp{"diff"};
    auto db = tmp.open();
    std::mt19937_64 rng{seed * 7919};
    Universe u;
    for (uint64_t i = 1; i <= 5; ++i) u.accounts.push_back(addr(i));
    for (uint64_t i = 1; i <= 5; ++i) u.slots.push_back(word(i));
    u.slots.push_back(h32(77));  // high bytes set: a different trimmed encoding
    for (uint64_t i = 0; i < 3; ++i) u.codes.push_back(h32(500 + i));

    FlatCache c{budget};
    c.bind(0, evmc::bytes32{});
    uint64_t number = 0;
    evmc::bytes32 head{};
    size_t wrong = 0, answers = 0;
    auto rand_row = [&] {
        AccountRow r;
        r.nonce = rng() % 4;
        r.balance = intx::uint256{rng() % 3};
        if (rng() % 3 == 0) r.code_hash = h32(500 + rng() % 3);
        if (rng() % 3 == 0) r.storage_root = h32(900 + rng() % 5);
        return r;
    };
    auto rand_val = [&] {
        switch (rng() % 4) {
            case 0: return evmc::bytes32{};
            case 1: return word(1 + rng() % 5);
            case 2: return h32(rng() % 1000);
            default: return word(rng());
        }
    };
    for (uint64_t step = 0; step < 80; ++step) {
        {
            // What readers do between commits: note the reader, begin the snapshot, offer what mdbx answers.
            const auto r = c.reader();
            auto rt = db->begin_read();
            REQUIRE(rt.has_value());
            for (size_t i = 0, n = rng() % 40; i < n; ++i) {
                const auto& a = u.accounts[rng() % u.accounts.size()];
                switch (rng() % 3) {
                    case 0: {
                        AccountRow held;
                        if (r.account(a, held) == Hit::kMiss) r.fill_account(a, db->get_account(*rt, a));
                        break;
                    }
                    case 1: {
                        const auto& sl = u.slots[rng() % u.slots.size()];
                        evmc::bytes32 v{};
                        if (r.storage(a, sl, v) == Hit::kMiss) r.fill_storage(a, sl, db->get_storage(*rt, a, sl));
                        break;
                    }
                    default: {
                        const auto& h = u.codes[rng() % u.codes.size()];
                        if (!r.code(h)) {
                            if (const auto b = db->get_code(*rt, h)) r.fill_code(h, *b);
                        }
                    }
                }
            }
        }
        auto ws = make_ws(number + 1, h32(10000 + number + 1), head);
        ws.state_root = ws.header.state_root = h32(number + 1);
        for (size_t i = 0, n = rng() % 7; i < n; ++i) {
            const auto& a = u.accounts[rng() % u.accounts.size()];
            if (rng() % 3 == 0) {
                ws.accounts.emplace_back(a, std::nullopt);
            } else {
                ws.accounts.emplace_back(a, rand_row());
            }
        }
        for (size_t i = 0, n = rng() % 12; i < n; ++i) {
            ws.storage.emplace_back(u.accounts[rng() % u.accounts.size()], u.slots[rng() % u.slots.size()], rand_val());
        }
        for (size_t i = 0, n = rng() % 3; i < n; ++i) {
            const size_t k = rng() % u.codes.size();
            ws.code.emplace_back(u.codes[k], Bytes(10 + k, static_cast<uint8_t>(0x60 + k)));
        }
        commit(*db, ws);
        c.apply(ws);
        ++number;
        head = ws.block_hash;
        if (rng() % 23 == 0) {  // a reorg's invalidate, then the head the database is at
            c.invalidate();
            c.bind(number, head);
        }
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto r = c.reader();
        for (const auto& a : u.accounts) {
            AccountRow held;
            if (const Hit h = r.account(a, held); h != Hit::kMiss) {
                ++answers;
                const auto want = db->get_account(*rt, a);
                wrong += want.has_value() != (h == Hit::kPresent) || (want && !(*want == held));
            }
            for (const auto& sl : u.slots) {
                evmc::bytes32 v{};
                const Hit h = r.storage(a, sl, v);
                if (h == Hit::kMiss) continue;
                ++answers;
                const auto want = db->get_storage(*rt, a, sl);
                wrong += want.has_value() != (h == Hit::kPresent) || (want && !(*want == v));
            }
        }
        for (const auto& h : u.codes) {
            const auto held = r.code(h);
            if (!held) continue;
            ++answers;
            const auto want = db->get_code(*rt, h);
            wrong += !want || Bytes{want->begin(), want->end()} != *held;
        }
        if (wrong != 0) break;
    }
    CHECK(wrong == 0);
    CHECK(answers > 0);
}

// ------------------------------------------- the pipeline with transactions

namespace {

using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

const evmone::crypto::secp256k1::AffinePoint& generator() {
    using namespace intx::literals;
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

//! A sender with a real secp256k1 key (a deterministic nonce), so that the pipeline recovers it as it would on the wire.
struct Signer {
    intx::uint256 d;
    evmc::address address;

    explicit Signer(uint64_t seed) {
        const std::string tag = "z6m flat cache test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes) % (Curve::ORDER - 1) + 1;
        address = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), d)));
    }

    void sign(silkworm::Transaction& tx) const {
        constexpr const auto& n = Curve::ORDER;
        Bytes preimage;
        tx.encode_for_signing(preimage);
        const auto h = silkworm::keccak256(preimage);
        const intx::uint256 z = intx::be::load<intx::uint256>(h.bytes) % n;
        for (uint64_t attempt = 0;; ++attempt) {
            uint8_t seed[72];
            intx::be::unsafe::store(seed, d);
            intx::be::unsafe::store(seed + 32, z);
            std::memcpy(seed + 64, &attempt, 8);
            const auto kh = silkworm::keccak256(ByteView{seed, sizeof seed});
            const intx::uint256 k = intx::be::load<intx::uint256>(kh.bytes) % (n - 1) + 1;
            const auto R = evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), k));
            const intx::uint256 rx = R.x.value();
            if (rx == 0 || rx >= n) continue;
            const Fr s = Fr{k}.inv() * (Fr{z} + Fr{rx} * Fr{d});
            intx::uint256 sv = s.value();
            if (sv == 0) continue;
            bool odd = (R.y.value() & 1) != 0;
            if (sv > n / 2) {  // EIP-2: the low half; the other root flips the parity
                sv = n - sv;
                odd = !odd;
            }
            tx.r = rx;
            tx.s = sv;
            tx.odd_y_parity = odd;
            tx.reset();
            return;
        }
    }
};

//! A 21,000-gas transfer of `value` wei.
silkworm::Transaction transfer(const Signer& from, uint64_t nonce, const evmc::address& to, uint64_t value,
                               uint64_t gas_limit = 21000) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = gas_limit;
    tx.to = to;
    tx.value = value;
    from.sign(tx);
    return tx;
}

//! A block of `txs` (plain transfers: 21,000 gas each, no logs) and `withdrawals`.
silkworm::Block make_tx_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                              std::vector<silkworm::Transaction> txs, const evmc::bytes32& state_root) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    b.transactions = std::move(txs);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = addr(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (const auto& tx : b.transactions) {
        cumulative += 21000;
        silkworm::Receipt r;
        r.type = tx.type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    h.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    h.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    h.number = parent.number + 1;
    h.gas_limit = parent.gas_limit;
    h.timestamp = parent.timestamp + 12;
    h.prev_randao = word(h.number);
    h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
    h.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    return b;
}

//! The test contract's create code: its runtime writes storage[calldata] = 1 (spec_chains_test's rule).
const Bytes kInit{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3,
                  0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
constexpr uint64_t kCreateGas = 55'332;  // a create of it, Shanghai rules
constexpr uint64_t kSetGas = 43'256;     // a set of a fresh slot

//! A dynamic-fee transaction on chain 1337 with the tests' fee caps.
silkworm::Transaction tx_base(uint64_t nonce, uint64_t gas) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = gas;
    return tx;
}

//! `from`'s create of `code` (zilkworm #178: `data` is a view, so set_data copies).
silkworm::Transaction create_tx(const Signer& from, uint64_t nonce, const Bytes& code) {
    auto tx = tx_base(nonce, 100'000);
    tx.set_data(code);
    from.sign(tx);
    return tx;
}

//! A call that sets `to`'s storage[slot] to 1.
silkworm::Transaction call_tx(const Signer& from, uint64_t nonce, const evmc::address& to, uint8_t slot) {
    auto tx = tx_base(nonce, 60'000);
    tx.to = to;
    Bytes d(32, 0);
    d[31] = slot;
    tx.set_data(std::move(d));
    from.sign(tx);
    return tx;
}

//! make_tx_block with each tx's own gas (`used`, per tx) instead of the flat 21,000: gas_used and the receipts root follow it.
silkworm::Block make_gas_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> w,
                               std::vector<silkworm::Transaction> txs, const std::vector<uint64_t>& used,
                               const evmc::bytes32& state_root) {
    silkworm::Block b = make_tx_block(parent, std::move(w), std::move(txs), state_root);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        cumulative += used[i];
        silkworm::Receipt r;
        r.type = b.transactions[i].type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    b.header.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    b.header.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    return b;
}

//! What a block's serial-pass meter (Outcome::Micros::Serial) must say whatever the speculative workers did: nothing, if the
//! meter is off or the block had no table of captures; else figures that agree with the block's reuse statistics, with
//! each other (the laps cannot add up to more than the loop, which is inside the block, which is inside "exec") and with
//! the database reads of the serial state (the laps' reads are some of them, and their time some of theirs). For a block that
//! did not fall back: after a fallback the figures are the first run's and the rest of the outcome is the re-run's.
void check_serial_meter(const BlockPipeline::Outcome& o, bool metered, size_t txs) {
    const auto& s = o.us.ser;
    INFO("serial meter " << (metered ? "on" : "off") << ", " << txs << " transactions, " << o.reuse_ready << " captures");
    if (!metered || !o.reuse_used) {
        CHECK(s.block == 0);
        CHECK(s.loop == 0);
        CHECK(s.marks == 0);
        CHECK(s.mark_ns == 0);
        CHECK(s.acc_keys == 0);
        CHECK(s.reexec_n == 0);
        CHECK(s.nocap_n == 0);
        return;
    }
    CHECK(s.marks >= 2 * txs);  // a validate lap and a wait lap for every transaction
    CHECK(s.mark_ns > 0);       // what a mark costs here, measured when the pipeline was made
    CHECK(s.nocap_n + o.reuse_ready == txs);
    CHECK(s.reexec_n == o.reuse_conflict);
    if (o.reuse_ready > 0) CHECK(s.acc_keys > 0);
    const uint64_t laps = uint64_t{s.validate} + s.wait + s.acc + s.slot + s.code + s.rebase + s.receipt + s.apply + s.drop +
                          s.reexec + s.shadow + s.nocap;
    CHECK(laps <= s.loop);
    CHECK(s.loop <= s.block);
    CHECK(s.block <= o.us.exec);
    // Reads that reached the backend, and the time they took: the serial state's own counters hold all of them.
    const uint64_t first = uint64_t{s.validate_first} + s.acc_first + s.slot_first + s.code_first + s.reexec_first + s.nocap_first;
    const uint64_t mdbx = uint64_t{s.validate_mdbx} + s.acc_mdbx + s.slot_mdbx + s.code_mdbx + s.reexec_mdbx + s.nocap_mdbx;
    const uint64_t db_reads = uint64_t{o.db_accounts} + o.db_slots + o.db_codes;
    const uint64_t cache_reads = uint64_t{o.flat_main_acc_hits} + o.flat_main_slot_hits + o.flat_main_code_hits;
    CHECK(mdbx <= first);
    CHECK(mdbx <= db_reads);
    CHECK(first <= db_reads + cache_reads);
    // A loop of the check reads one kind of key, so its reads are bounded by that kind's: the database's reads of it for the
    // whole block, and with the flat cache's hits for those that reached the backend.
    CHECK(s.acc_mdbx <= o.db_accounts);
    CHECK(s.slot_mdbx <= o.db_slots);
    CHECK(s.code_mdbx <= o.db_codes);
    CHECK(s.acc_first <= uint64_t{o.db_accounts} + o.flat_main_acc_hits);
    CHECK(s.slot_first <= uint64_t{o.db_slots} + o.flat_main_slot_hits);
    CHECK(s.code_first <= uint64_t{o.db_codes} + o.flat_main_code_hits);
    const uint64_t waited = uint64_t{s.validate_db} + s.acc_db + s.slot_db + s.code_db + s.reexec_db + s.nocap_db;
    // The laps' backend time is every read that reached the backend, hits included, so it
    // fits the block's whole backend window: the database's waits (us.db_*, the mdbx calls
    // alone -- the read meter's own cost leaves them) plus the cache's answers
    // (flat_main_*_hit_us). The meter runs on the misses only, and its cost rides in the
    // laps' deltas (each metered read samples RUSAGE_THREAD): 10 us a miss bounds it here.
    const uint64_t window = uint64_t{o.us.db_account} + o.us.db_slot + o.us.db_code + o.flat_main_acc_hit_us +
                            o.flat_main_slot_hit_us + o.flat_main_code_hit_us;
    CHECK(waited <= window + 6 + 10 * db_reads);  // each figure on the right is cut to whole microseconds
}

//! A pipeline as the node runs it: speculative workers with reuse (and deltas), the witness,
//! and optionally a pool whose pre-warm rounds run between blocks.
struct TxRig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<TxPool> pool;  // before the pipeline: the pipeline's pool thread uses it
    BlockPipeline::TestHooks hooks;  // the pipeline points at this: it must outlive the pipeline
    std::unique_ptr<BlockPipeline> pipe;
    bool async{false};  //!< Config::async_commit: the block lands (and a deferred witness is staged) once sync() has run

    //! `respec`: Config::respec; `reuse_mode`: 2 apply, 1 shadow.
    //! `acct_fold`: Config::parallel_account_fold; the account
    //! fold is split whatever the block's size, and needs parallel_folds_setting() above 0 to run at all.
    TxRig(const char* tag, size_t flat_bytes, bool with_pool, bool node_cache, bool serial_meter = true,
          uint32_t fallback_every = 0, bool respec = false, uint8_t reuse_mode = 2,
          uint32_t respec_delay_us = 0,
          bool acct_fold = BlockPipeline::Config{}.parallel_account_fold,
          uint8_t respec_rounds = 2, uint8_t witness_defer = 0, bool root_writes_only = false,
          bool log_detail = true,
          const std::function<void(BlockPipeline::Config&)>& tune = {})
        : tmp{tag}, async{witness_defer == 2} {
        db = tmp.open();
        auto ws = make_ws(1, evmc::bytes32{}, evmc::bytes32{});
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        commit(*db, ws);
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = true;
        pc.keep_witness = 0;
        pc.async_commit = false;
        pc.prefetch_threads = 4;
        pc.prewarm_threads = 4;
        pc.reuse_mode = reuse_mode;
        pc.respec = respec;
        pc.respec_rounds = respec_rounds;
        pc.respec_threads = 3;
        pc.test_hooks = &hooks;
        // A test's own probe before each transaction a speculative worker runs (the engine thread's sweep sees the
        // captures of the transactions before it, and stops at the first one that is not published yet).
        hooks.spec_run_probe_for_test = [this](size_t tx) {
            if (spec_run_probe) spec_run_probe(static_cast<uint32_t>(tx));
        };
        // A block of a dozen transfers is over in less time than a thread needs to wake: the serial pass waits for a second
        // capture that is queued or being made, so that what the tests say of them does not depend on how quickly it does.
        pc.respec_wait_limit_us = 200'000;
        pc.respec_wait_budget_us = 2'000'000;
        if (respec_delay_us != 0) {
            // A thread that is slow to begin a transaction, or slow to run it: the serial pass is at it first, or waits.
            hooks.respec_probe_for_test = [respec_delay_us](uint32_t) { std::this_thread::sleep_for(std::chrono::microseconds(respec_delay_us)); };
            pc.respec_wait_limit_us = 1'000;
            pc.respec_wait_budget_us = 3'000;
        }
        pc.serial_meter = serial_meter;
        pc.parallel_account_fold = acct_fold;
        pc.account_fold_min_updates = 0;
        // --witness-defer: 1 with the commit on the engine thread, 2 with the node's own background commit.
        pc.witness_defer = witness_defer != 0;
        if (witness_defer == 2) pc.async_commit = true;
        pc.root_writes_only = root_writes_only;
        hooks.reuse_fallback_every = fallback_every;
        pc.flat_cache_bytes = flat_bytes;
        pc.log_detail = log_detail;
        // The node runs with both caches: they share the unwind and diff hooks and the re-run branches.
        pc.shared_node_cache_bytes = node_cache ? size_t{64} << 20 : 0;
        if (tune) tune(pc);
        pool = std::make_unique<TxPool>(*db, TxPool::Config{.chain_id = 1337});
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        if (with_pool) pipe->set_txpool(pool.get());
    }

    //! Test only: called before each transaction a speculative worker runs, with its index. A test makes the last
    //! transactions late, so that the plan's early sweep is left standing at an unpublished capture when the barrier opens.
    std::function<void(uint32_t)> spec_run_probe;

    silkworm::BlockHeader header(uint64_t n) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rlp = db->get_header_rlp(*rt, n);
        REQUIRE(rlp.has_value());
        silkworm::BlockHeader h;
        ByteView v{*rlp};
        REQUIRE(silkworm::rlp::decode(v, h));
        return h;
    }
    Bytes witness(uint64_t n) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto w = db->get_witness(*rt, n);
        return w ? *w : Bytes{};
    }
    std::string state(const std::vector<evmc::address>& accounts) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        std::string s;
        for (const auto& a : accounts) {
            const auto r = db->get_account(*rt, a);
            s += r ? std::to_string(r->nonce) + ":" + intx::to_string(r->balance) : "none";
            s += ";";
        }
        return s;
    }
};

//! Two pipelines over the same chain, fed the same blocks: one with no cache at all (and the serial pass's meter off), one
//! with the flat cache and the trie-node cache both on, as the node runs (the meter on): everything they produce must be
//! the same, so the meter changes nothing either.
struct TxPair {
    std::vector<Signer> signers;
    std::vector<evmc::address> recipients, universe;
    std::vector<uint64_t> nonces;
    TxRig plain, cached;
    uint64_t number{1};
    size_t acc_hits{0}, serial_acc_hits{0}, applied{0}, node_hits{0};

    //! `cached_fallback_every`: TestHooks::reuse_fallback_every of the cached pipeline (test only; 0 = never). `respec` and
    //! `reuse_mode`: those of the cached pipeline, the plain one having neither the re-speculation nor the reuse's shadow mode.
//! `acct_fold`: that of the cached pipeline, the plain one having none.
    TxPair(size_t flat_bytes, bool with_pool, uint32_t cached_fallback_every = 0, bool respec = false,
           uint8_t reuse_mode = 2, uint32_t respec_delay_us = 0,
           bool acct_fold = BlockPipeline::Config{}.parallel_account_fold,
           uint8_t respec_rounds = 2, uint8_t witness_defer = 0,
           bool log_detail = true,
           const std::function<void(BlockPipeline::Config&)>& tune_cached = {})
        : plain{"tx_plain", 0, with_pool, /*node_cache=*/false, /*serial_meter=*/false, 0, /*respec=*/false, 2, 0,
                 BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false,
                 log_detail},
          cached{"tx_cached", flat_bytes, with_pool, /*node_cache=*/true, /*serial_meter=*/true, cached_fallback_every,
                 respec, reuse_mode, respec_delay_us, acct_fold, respec_rounds, witness_defer,
                 /*root_writes_only=*/false, log_detail, tune_cached} {
        for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
        for (const auto& s : signers) universe.push_back(s.address);
        for (uint64_t i = 0; i < 12; ++i) {
            recipients.push_back(addr(500 + i));
            universe.push_back(recipients.back());
        }
        universe.push_back(addr(7));  // the beneficiary
        nonces.assign(signers.size(), 0);
    }

    //! `n` transfers from random senders, in nonce order per sender, to random recipients.
    std::vector<silkworm::Transaction> random_txs(std::mt19937_64& rng, size_t n) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            txs.push_back(transfer(signers[s], nonces[s]++, recipients[rng() % recipients.size()], 1 + rng() % 1000));
        }
        return txs;
    }

    //! chained_txs declaring `gas` each (they still use 21,000).
    std::vector<silkworm::Transaction> chained_txs_gas(std::mt19937_64& rng, size_t n, uint64_t gas) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            const bool to_signer = rng() % 4 != 0;
            const evmc::address to = to_signer ? signers[(s + 1 + rng() % (signers.size() - 1)) % signers.size()].address
                                               : recipients[rng() % recipients.size()];
            txs.push_back(transfer(signers[s], nonces[s]++, to, 1 + rng() % 1000, gas));
        }
        return txs;
    }

    //! `n` transfers whose recipients are, for the most part, the senders themselves: a sender that has just been paid spends from
    //! a balance that its speculative worker saw before the payment (the sender's balance is compared exactly), so the captures of
    //! these blocks conflict, and the conflicts are the kind that a second capture resolves.
    std::vector<silkworm::Transaction> chained_txs(std::mt19937_64& rng, size_t n) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            const bool to_signer = rng() % 4 != 0;
            const evmc::address to = to_signer ? signers[(s + 1 + rng() % (signers.size() - 1)) % signers.size()].address
                                               : recipients[rng() % recipients.size()];
            txs.push_back(transfer(signers[s], nonces[s]++, to, 1 + rng() % 1000));
        }
        return txs;
    }

    //! The block as the chain has it (its root is found by running it once with a wrong one on the plain pipeline),
    //! run on both: everything they produce must be the same.
    void run(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
        const auto parent = plain.header(number);
        REQUIRE(parent == cached.header(number));
        const auto probe = plain.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto a = plain.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        const auto b = cached.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        if (cached.async) REQUIRE(cached.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        if (b.us.wit_defer == 0) CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(cached.witness(number) == plain.witness(number));
        CHECK_FALSE(cached.witness(number).empty());
        CHECK(cached.state(universe) == plain.state(universe));
        CHECK(cached.header(number) == plain.header(number));
        // A stale row would be caught by the re-run before a verdict, and would look like a VALID block.
        CHECK_FALSE(a.reuse_fallback);
        CHECK_FALSE(b.reuse_fallback);
        check_serial_meter(a, /*metered=*/false, txs.size());
        check_serial_meter(b, /*metered=*/true, txs.size());
        acc_hits += b.flat_acc_hits;
        serial_acc_hits += b.flat_main_acc_hits;
        applied += b.reuse_applied;
        node_hits += b.shared_node_hits;
        last = b;
        respec_blocks += b.us.respec.mode == 1 ? 1 : 0;
        respec_skipped += b.us.respec.mode == 2 ? 1 : 0;
        predicted += b.us.respec.predicted;
        respec_run += b.us.respec.run;
        respec_held += b.us.respec.held;
        gas_in += b.us.respec.gas_in;
        gas_out += b.us.respec.gas_out;
        respec_failed += b.us.respec.failed;
        respec_stolen += b.us.respec.stolen;
        respec_late += b.us.respec.late;
        respec_fed += b.us.respec.fed;
        r3_blocks += b.us.respec.r3;
        r3_predicted += b.us.respec.r3_predicted;
        r3_clean += b.us.respec.r3_clean;
        r3_queued += b.us.respec.r3_queued;
        r3_run += b.us.respec.r3_run;
        r3_held += b.us.respec.r3_held;
        r3_applied += b.us.respec.r3_applied;
        r3_failed += b.us.respec.r3_failed;
        r3_missed += b.us.respec.r3_missed;
        r3_stolen += b.us.respec.r3_stolen;
        r3_skipped += b.us.respec.r3_skipped;
        mismatches += b.reuse_mismatch;
        conflicts += b.reuse_conflict;
    }
    //! What the cached pipeline's last block, and all of them, said of the re-speculation and of the shadow comparison.
    BlockPipeline::Outcome last;
    size_t respec_blocks{0}, respec_skipped{0}, predicted{0}, respec_run{0}, respec_held{0}, respec_failed{0}, mismatches{0},
        conflicts{0}, respec_stolen{0}, respec_late{0}, respec_fed{0}, gas_in{0}, gas_out{0};
    //! And of its third round (--respec-rounds 3), when it ran one: the blocks, the candidates asked and what became
    //! of them, and what the serial pass did with the third captures.
    size_t r3_blocks{0}, r3_predicted{0}, r3_clean{0}, r3_queued{0}, r3_run{0}, r3_held{0}, r3_applied{0}, r3_failed{0},
        r3_missed{0}, r3_stolen{0}, r3_skipped{0};
};

}  // namespace

TEST_CASE("BlockPipeline with transactions: speculative workers and reuse read through the flat cache "
          "and change nothing",
          "[node][flatcache][pipeline]") {
    const size_t flat = GENERATE(as<size_t>{}, kAmple, kTight);
    CAPTURE(flat);
    TxPair pair{flat, /*with_pool=*/false, /*cached_fallback_every=*/0};
    std::mt19937_64 rng{42};

    // Block 2 funds the senders (a withdrawal is paid in gwei).
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    for (int blk = 0; blk < 8; ++blk) pair.run({}, pair.random_txs(rng, 5 + rng() % 8));

    INFO("account hits " << pair.acc_hits << " of them the serial pass's " << pair.serial_acc_hits << ", captures applied "
                         << pair.applied);
    CHECK(pair.applied > 0);  // the workers ran, and what they captured was used
    CHECK(pair.node_hits > 0);  // the trie-node cache was on beside it and answered
    if (flat == kAmple) {
        CHECK(pair.serial_acc_hits > 0);
        // The workers' reads are the rest: a pipeline whose workers did not ask the cache would show none.
        CHECK(pair.acc_hits > pair.serial_acc_hits);
    }
}

TEST_CASE("BlockPipeline with a pool: pre-warm rounds between blocks read and fill the flat cache and change nothing",
          "[node][flatcache][pipeline][pool]") {
    const size_t flat = GENERATE(as<size_t>{}, kAmple, kTight);
    CAPTURE(flat);
    TxPair pair{flat, /*with_pool=*/true, /*cached_fallback_every=*/0};
    std::mt19937_64 rng{7};

    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});

    for (uint64_t blk = 1; blk <= 5; ++blk) {
        const auto txs = pair.random_txs(rng, 5 + rng() % 8);
        for (TxRig* r : {&pair.plain, &pair.cached}) {
            std::vector<TxPool::Submission> subs;
            for (const auto& tx : txs) {
                Bytes raw;
                silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
                subs.push_back(TxPool::Submission{std::move(raw), std::nullopt, 0});
            }
            REQUIRE(r->pool->add(subs) == txs.size());
        }
        if (flat == kAmple && blk == 1) {
            // The pool thread polls every 100 ms while the window after a commit is open, and pre-executes the pooled
            // transactions on the head: it reads the recipients, which nothing else has read yet. They are in the cache
            // before the block that carries the transactions arrives (waited for, up to 20 s, on the row itself: a round
            // that ran on the previous block's leftovers is not this one).
            bool held_all = false;
            for (int i = 0; i < 400 && !held_all; ++i) {
                const auto r = pair.cached.pipe->flat_cache().reader();
                held_all = true;
                for (const auto& tx : txs) {
                    AccountRow held;
                    if (r.account(*tx.to, held) == Hit::kMiss) held_all = false;
                }
                if (!held_all) std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            CHECK(held_all);
        }
        // From here on a round may be running while the block executes (it stops at its next transaction), and the
        // commit lands under it: nothing it does may change what the block produces.
        pair.run({}, txs);
        silkworm::Block included = make_tx_block(pair.plain.header(pair.number - 1), {}, txs, evmc::bytes32{});
        pair.plain.pool->on_block(included);
        pair.cached.pool->on_block(included);
    }
    if (flat == kAmple) CHECK(pair.cached.pipe->pool_prewarm_stats().rounds >= 1);
}

TEST_CASE("BlockPipeline with a pool: --pool-warm-dump prints the selection when the budget runs out, and what left by the next head",
          "[node][pool][dump]") {
    auto lines = std::make_shared<std::vector<std::string>>();
    auto mu = std::make_shared<std::mutex>();
    TxPair pair{kAmple, /*with_pool=*/true, 0, false, 2, 0, BlockPipeline::Config{}.parallel_account_fold, 2, 0, true,
                [=](BlockPipeline::Config& pc) {
                    pc.pool_prewarm_budget = 4;
                    pc.pool_warm_dump = 1;
                    pc.pool_warm_dump_sink = [=](const std::string& s) {
                        std::lock_guard lk{*mu};
                        lines->push_back(s);
                    };
                }};
    std::mt19937_64 rng{11};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    const auto count = [&](const char* key) {
        std::lock_guard lk{*mu};
        size_t n = 0;
        for (const auto& l : *lines) n += l.find(key) != std::string::npos;
        return n;
    };
    for (uint64_t blk = 1; blk <= 3; ++blk) {
        const auto txs = pair.random_txs(rng, 10);
        for (TxRig* r : {&pair.plain, &pair.cached}) {
            std::vector<TxPool::Submission> subs;
            for (const auto& tx : txs) {
                Bytes raw;
                silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
                subs.push_back(TxPool::Submission{std::move(raw), std::nullopt, 0});
            }
            REQUIRE(r->pool->add(subs) == txs.size());
        }
        // the pool thread polls every 100 ms while the window is open
        for (int i = 0; i < 200 && count("pool_warm_dump") < blk; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        pair.run({}, txs);
        silkworm::Block included = make_tx_block(pair.plain.header(pair.number - 1), {}, txs, evmc::bytes32{});
        pair.plain.pool->on_block(included);
        pair.cached.pool->on_block(included);
        for (int i = 0; i < 200 && count("pool_warm_landed") < blk; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::lock_guard lk{*mu};
    size_t dumps = 0, landed = 0;
    for (const auto& l : *lines) {
        const auto j = nlohmann::json::parse(l);
        if (j.contains("pool_warm_dump")) {
            ++dumps;
            const auto& d = j["pool_warm_dump"];
            CHECK(d["n"].get<size_t>() >= 4);  // the budget of 4 ran out
            CHECK(d["e"].size() == d["n"].get<size_t>());
            CHECK(d["e"][0].size() == 5);
        } else {
            ++landed;
            CHECK(j["pool_warm_landed"]["n"].get<size_t>() >= 4);
            CHECK(j["pool_warm_landed"]["idx"].size() == j["pool_warm_landed"]["gone"].get<size_t>());
        }
    }
    CHECK(dumps >= 1);
    CHECK(landed >= 1);
    CHECK(landed <= dumps);
}

// --root-writes-only: two pipelines over the same chain, identical but for the flag
// (both --witness-defer with the node's own background commit, as the replay rig runs),
// fed the same blocks. The root, the header, the witness the block commits, its access
// list, the post-state and the reply figures must be the same byte for byte; what the
// flag changes is where the work ran (rwo 1, the prefetch on the written keys' paths,
// the write set collected after the reply), and the second check -- the full fold the
// commit thread runs for the witness's notes -- must never disagree with the root the
// reply gave (rwo_root_bad 0).
TEST_CASE("BlockPipeline with --root-writes-only: the same blocks end as they do with the flag off",
          "[node][flatcache][pipeline][root-writes-only]") {
    // The witness deferred on the engine thread (1) and on the node's own background
    // commit (2), as the replay rig runs it: the after-reply work lands on whichever
    // thread commits the block.
    const uint8_t defer_mode = GENERATE(uint8_t{1}, uint8_t{2});
    CAPTURE(defer_mode);
    struct RigPair {
        TxRig on, off;
        int runs{0};
        std::vector<evmc::address> universe;
        uint64_t number{1};
        std::vector<uint64_t> nonces;
        std::vector<Signer> signers;
        std::vector<evmc::address> recipients;

        RigPair(uint8_t defer_mode)
            : on{"rwo_on", kAmple, /*with_pool=*/false, /*node_cache=*/true,
                 /*serial_meter=*/true, 0, /*respec=*/true, 2, 0,
                 /*acct_fold=*/true, /*respec_rounds=*/2, defer_mode, /*root_writes_only=*/true},
              off{"rwo_off", kAmple, /*with_pool=*/false, /*node_cache=*/true,
                  /*serial_meter=*/true, 0, /*respec=*/true, 2, 0,
                  /*acct_fold=*/true, /*respec_rounds=*/2, defer_mode, /*root_writes_only=*/false} {
            for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
            for (const auto& sg : signers) universe.push_back(sg.address);
            for (uint64_t i = 0; i < 12; ++i) {
                recipients.push_back(addr(500 + i));
                universe.push_back(recipients.back());
            }
            universe.push_back(addr(7));
            nonces.assign(signers.size(), 0);
        }

        std::vector<silkworm::Transaction> random_txs(std::mt19937_64& rng, size_t n) {
            std::vector<silkworm::Transaction> txs;
            for (size_t i = 0; i < n; ++i) {
                const size_t sg = rng() % signers.size();
                txs.push_back(transfer(signers[sg], nonces[sg]++, recipients[rng() % recipients.size()],
                                       1 + rng() % 1000));
            }
            return txs;
        }

        void run(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
            const auto parent = off.header(number);
            REQUIRE(parent == on.header(number));
            const auto probe = off.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
            INFO("probe: " << probe.validation_error);
            REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
            const auto a = off.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
            REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
            const auto b = on.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
            INFO("block " << number + 1 << ": " << b.validation_error);
            REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
            REQUIRE(on.pipe->sync());  // the background commit (and the witness it builds)
            ++number;
            CHECK(b.state_root == a.state_root);
            CHECK(on.header(number) == off.header(number));
            CHECK(on.witness(number) == off.witness(number));
            CHECK_FALSE(on.witness(number).empty());
            CHECK(on.state(universe) == off.state(universe));
            // The access list, the way the block stores it.
            {
                auto rt = on.db->begin_read();
                REQUIRE(rt.has_value());
                auto rt2 = off.db->begin_read();
                REQUIRE(rt2.has_value());
                const auto bal_on = on.db->get_bal(*rt, number);
                const auto bal_off = off.db->get_bal(*rt2, number);
                REQUIRE(bal_on.has_value());
                REQUIRE(bal_off.has_value());
                CHECK(*bal_on == *bal_off);
            }
            // The flag's own figures: the witness deferred, and the pre-reply fold on
            // the written keys only. (The fund block's trie is empty and its fold reads
            // no node at all; the checks of the figures are the tail block's below.)
            CHECK(b.us.wit_defer == 1);
            CHECK(b.us.rwo == 1);
            // The previous block's after-reply check agreed with the root its reply gave
            // (the first block's line has no predecessor's figures to read).
            CHECK(b.us.rwo_root_bad == 0);
            if (runs > 1) CHECK(b.us.rwo_late_us > 0);
            ++runs;
        }
    } rig{defer_mode};

    std::mt19937_64 rng{11};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < rig.signers.size(); ++i)
        fund.push_back({i, 1000 + i, rig.signers[i].address, 1'000'000'000});
    rig.run(fund, {});
    for (int blk = 0; blk < 8; ++blk) rig.run({}, rig.random_txs(rng, 5 + rng() % 8));

    // The last block's after-reply work is read by the next block's line: run one more
    // and hold its figures.
    rig.run({}, rig.random_txs(rng, 6));
    const auto tail_parent = rig.off.header(rig.number);
    const auto tail_txs = rig.random_txs(rng, 4);
    const auto tail = rig.on.pipe->execute(make_tx_block(tail_parent, {}, tail_txs, evmc::bytes32{}));
    REQUIRE(tail.status == BlockPipeline::Outcome::Status::kInvalid);  // the probe names no root
    const auto done = rig.on.pipe->execute(make_tx_block(tail_parent, {}, tail_txs, tail.state_root));
    REQUIRE(done.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(rig.on.pipe->sync());
    CHECK(done.us.rwo == 1);
    CHECK(done.us.rwo_nodes_before > 0);     // the pre-reply fold read the written paths' nodes
    CHECK(done.us.rwo_late_us > 0);          // the after-reply check ran and was timed
    CHECK(done.us.rwo_nodes_after > 0);      // it read the witness's nodes
    CHECK(done.us.rwo_wit_nodes > 0);        // the witness carries them
    CHECK(done.us.rwo_root_bad == 0);        // its root was the reply's
    CHECK(done.us.rwo_ws_us > 0);            // the write set was collected there
    CHECK(done.us.rwo_ws_put > 0);
}

// No-commit mode takes test1's late path: the reply after the root, the witness and the late check on the commit thread,
// the write set into the overlay. Same blocks as a per-block-commit pipeline: same roots, same witness bytes.
TEST_CASE("BlockPipeline in no-commit mode defers the witness and runs root-writes-only like per-block commits",
          "[node][flatcache][pipeline][root-writes-only][nocommit]") {
    const uint8_t defer_mode = GENERATE(uint8_t{1}, uint8_t{2});
    CAPTURE(defer_mode);
    TxRig ref{"nc_ref", kAmple, false, true, true, 0, true, 2, 0, true, 2, defer_mode, true};
    // With the pool: its prewarm rounds read the overlay while the commit thread appends to it.
    TxRig nc{"nc_nc", kAmple, true, true, true, 0, true, 2, 0, true, 2, defer_mode, true, true,
             [](BlockPipeline::Config& c) {
                 c.catchup_commit_batch = 0;
                 c.keep_witness = 32;
             }};
    REQUIRE(nc.pipe->batch_never_commit());
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::vector<evmc::address> recipients;
    for (uint64_t i = 0; i < 12; ++i) recipients.push_back(addr(500 + i));
    std::mt19937_64 rng{23};
    uint64_t number = 1;
    uint64_t unchecked = 0;  // a block whose late work has not been joined yet
    const auto base_head = [&] {
        auto rt = nc.db->begin_read();
        REQUIRE(rt.has_value());
        return nc.db->get_meta(*rt).head;
    };
    const auto check_witness = [&](uint64_t n) {
        const auto got = nc.pipe->witness(n);
        REQUIRE(got.has_value());
        CHECK_FALSE(got->empty());
        CHECK(*got == ref.witness(n));
        CHECK(nc.witness(n).empty());  // nothing reached the database
        CHECK(base_head() == 1);
    };
    int runs = 0;
    const auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
        const auto parent = ref.header(number);
        if (!txs.empty()) {
            std::vector<TxPool::Submission> subs;
            for (const auto& tx : txs) {
                Bytes raw;
                silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
                subs.push_back(TxPool::Submission{std::move(raw), std::nullopt, 0});
            }
            (void)nc.pool->add(subs);  // the pool reads the frozen database: later nonces may be refused
        }
        const auto probe = ref.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = ref.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        const auto b = nc.pipe->execute(make_tx_block(parent, w, txs, probe.state_root), nullptr, /*catchup=*/true);
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(ref.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(b.us.wit_defer == 1);
        CHECK(b.us.rwo == 1);
        CHECK(b.us.rwo_root_bad == 0);
        CHECK(a.us.root_us.tail_rlp <= 50);  // Stamp::none_reread under rwo: no leaf RLP in the reply's check
        CHECK(b.us.root_us.tail_rlp <= 50);
        // This execute() joined the previous block's late work; sync() only on some blocks, so that join is exercised.
        if (unchecked != 0) check_witness(unchecked);
        unchecked = number;
        if (++runs % 3 == 0) {
            REQUIRE(nc.pipe->sync());
            check_witness(unchecked);
            unchecked = 0;
        }
        if (!txs.empty()) nc.pool->on_block(make_tx_block(parent, w, txs, probe.state_root));
    };
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    run(fund, {});
    for (int blk = 0; blk < 9; ++blk) {
        std::vector<silkworm::Transaction> txs;
        const size_t n = 5 + rng() % 8;
        for (size_t i = 0; i < n; ++i) {
            const size_t sg = rng() % signers.size();
            txs.push_back(transfer(signers[sg], nonces[sg]++, recipients[rng() % recipients.size()], 1 + rng() % 1000));
        }
        run({}, txs);
    }
    REQUIRE(nc.pipe->sync());
    if (unchecked != 0) check_witness(unchecked);
}

TEST_CASE("BlockPipeline with the re-speculation: blocks whose senders pay each other end as they do without it",
          "[node][respec][pipeline]") {
    // Senders that are paid and then spend what they were paid have first captures that cannot hold: the balance they spend
    // from is compared exactly, and the payment came from another worker. The version map knows the payment, the second
    // capture reads the balance as it will be, and the block ends in the plain run's state, receipts and witness either way:
    // TxPair::run holds every block to that, in apply mode and in shadow mode (where a second capture is also compared with a
    // real execution: reuse_mismatch).
    const uint8_t reuse_mode = GENERATE(uint8_t{2}, uint8_t{1});  // apply, shadow
    CAPTURE(reuse_mode);
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, reuse_mode};
    std::mt19937_64 rng{5};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    for (int blk = 0; blk < 12; ++blk) pair.run({}, pair.chained_txs(rng, 8 + rng() % 8));
    INFO(pair.respec_blocks << " blocks with the re-speculation (" << pair.respec_skipped << " not started), predicted " << pair.predicted
                            << ", second captures made " << pair.respec_run << ", applied or verified " << pair.respec_held << ", failed "
                            << pair.respec_failed << "; first-capture conflicts " << pair.conflicts);
    CHECK(pair.respec_blocks >= 12u);
    CHECK(pair.respec_skipped == 0);
    CHECK(pair.predicted > 0);
    CHECK(pair.respec_run > 0);
    CHECK(pair.respec_held > 0);
    CHECK(pair.mismatches == 0);
}

TEST_CASE("BlockPipeline with --respec-job-gas used: transactions that declare 5 M gas and use 21,000 are run again, and the blocks are the same",
          "[node][respec][pipeline][jobgas]") {
    const std::function<void(BlockPipeline::Config&)> by_used = [](BlockPipeline::Config& c) { c.respec_job_gas_used = true; };
    TxPair off{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true};
    TxPair on{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, 2, 0, BlockPipeline::Config{}.parallel_account_fold,
              2, 0, true, by_used};
    std::mt19937_64 rng_off{5}, rng_on{5};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < off.signers.size(); ++i) fund.push_back({i, 1000 + i, off.signers[i].address, 1'000'000'000});
    off.run(fund, {});
    on.run(fund, {});
    for (int blk = 0; blk < 12; ++blk) {
        const size_t n = 8 + rng_off() % 8;
        REQUIRE(8 + rng_on() % 8 == n);
        off.run({}, off.chained_txs_gas(rng_off, n, 5'000'000));
        on.run({}, on.chained_txs_gas(rng_on, n, 5'000'000));
    }
    INFO("off: predicted " << off.predicted << " gas_out " << off.gas_out << " gas_in " << off.gas_in << "; on: predicted " << on.predicted
                           << " gas_out " << on.gas_out << " gas_in " << on.gas_in << " run " << on.respec_run << " held " << on.respec_held);
    CHECK(off.predicted > 0);
    CHECK(off.gas_out > 0);
    CHECK(off.gas_in == 0);
    CHECK(off.respec_run == 0);
    CHECK(on.gas_in > 0);
    CHECK(on.gas_out == 0);
    CHECK(on.respec_run > 0);
    CHECK(on.respec_held > 0);
    CHECK(on.mismatches == 0);
    CHECK(on.number == off.number);
    CHECK(on.cached.header(on.number) == off.cached.header(off.number));
    for (uint64_t b = 1; b <= on.number; ++b) CHECK(on.cached.witness(b) == off.cached.witness(b));
    CHECK(on.cached.state(on.universe) == off.cached.state(off.universe));
}

// --respec-plan-begin-early: the plan's set-up runs in the spec barrier's wait, and the
// sweep follows the barrier; what is applied is the state the flag-off run leaves, and the
// line names the arm with the set-up's wall inside the plan's own. The race makes every
// launched plan start (the plan does not wait for the workers), so mode 1 is certain.
TEST_CASE("BlockPipeline with --respec-plan-begin-early on applies the state the flag-off run leaves",
          "[node][respec][pipeline]") {
    auto tune = [](bool on) {
        return [on](BlockPipeline::Config& pc) {
            pc.spec_race = true;
            pc.respec_plan_begin_early = on;
        };
    };
    TxRig off{"psbe_off", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/false, 0, /*respec=*/true, 2, 0,
               BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false, /*log_detail=*/true,
               tune(false)};
    TxRig on{"psbe_on", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/false, 0, /*respec=*/true, 2, 0,
              BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false, /*log_detail=*/true,
              tune(true)};

    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<evmc::address> recipients;
    for (uint64_t i = 0; i < 12; ++i) recipients.push_back(addr(500 + i));
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});

    uint64_t number = 1;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        auto a = off.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        auto b = on.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        ++number;
        INFO("block " << number << ": off respec " << a.us.respec.mode << " on respec " << b.us.respec.mode);
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        CHECK(a.state_root == b.state_root);
        CHECK(off.witness(number) == on.witness(number));
        CHECK_FALSE(off.witness(number).empty());
        return b;
    };
    std::mt19937_64 rng{17};
    auto chained = [&](size_t n) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            const evmc::address to = rng() % 4 != 0
                                         ? signers[(s + 1 + rng() % (signers.size() - 1)) % signers.size()].address
                                         : recipients[rng() % recipients.size()];
            txs.push_back(transfer(signers[s], nonces[s]++, to, 1 + rng() % 1000));
        }
        return txs;
    };

    run(fund, {});
    const auto b1 = run({}, chained(14));
    const auto b2 = run({}, chained(14));
    CHECK(b1.plan_begin_early_arm == true);
    CHECK(b2.plan_begin_early_arm == true);
    CHECK(b1.us.respec.mode == 1);
    CHECK(b2.us.respec.mode == 1);
    CHECK(b1.us.respec.begin_us > 0);
    CHECK(b1.us.respec.map_us >= b1.us.respec.begin_us);  // the plan's whole wall either way
}

// --sweep-in-wait: the barrier's wait prepares the captures that published, and the plan's sweep applies them; the
// block, its plan (predicted and queued) and its state are the flag-off run's. Without the race every capture is
// published when the barrier releases, so the plan is the same whatever the wait prepared (with the race the
// sweep's set follows the publications, and any wait-side work moves them -- --respec-plan-begin-early's caveat).
TEST_CASE("BlockPipeline with --sweep-in-wait on plans and applies what the flag-off run does", "[node][respec][pipeline]") {
    auto tune = [](bool on) {
        return [on](BlockPipeline::Config& pc) {
            pc.sweep_in_wait = on;
            pc.sweep_meter = on;  // --sweep-meter: the wait's own count, to see the preparing ran
        };
    };
    // A speculative worker that is slow to begin each transaction (100 us): the barrier holds while captures publish,
    // so the wait's preparing runs on the block's captures whatever the machine's speed.
    const auto slow = [](uint32_t) { std::this_thread::sleep_for(std::chrono::microseconds(100)); };
    TxRig off{"sww_off", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/false, 0, /*respec=*/true, 2, 0,
              BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false, /*log_detail=*/true,
              tune(false)};
    TxRig on{"sww_on", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/false, 0, /*respec=*/true, 2, 0,
             BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false, /*log_detail=*/true,
             tune(true)};
    off.spec_run_probe = slow;
    on.spec_run_probe = slow;

    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<evmc::address> recipients;
    for (uint64_t i = 0; i < 12; ++i) recipients.push_back(addr(500 + i));
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});

    uint64_t number = 1;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        auto a = off.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        auto b = on.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        ++number;
        INFO("block " << number << ": off respec " << a.us.respec.mode << " on " << b.us.respec.mode << ", predicted "
                     << a.us.respec.predicted << " vs " << b.us.respec.predicted << ", queued " << a.us.respec.queued
                     << " vs " << b.us.respec.queued << ", prepared in the wait " << b.us.respec.sw_wait_txs);
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        CHECK(a.state_root == b.state_root);
        CHECK(a.us.respec.mode == b.us.respec.mode);
        CHECK(a.us.respec.predicted == b.us.respec.predicted);  // the plan is the flag-off one
        CHECK(a.us.respec.queued == b.us.respec.queued);
        CHECK(off.witness(number) == on.witness(number));
        CHECK_FALSE(off.witness(number).empty());
        CHECK_FALSE(a.sweep_in_wait_arm.has_value());  // the flag-off line has no arm
        if (!txs.empty()) {  // a launch with nothing to speculate returns before the arm
            REQUIRE(b.sweep_in_wait_arm.has_value());
            CHECK(*b.sweep_in_wait_arm == true);
            // The workers are held 100 us a transaction, so the wait prepares before the barrier releases.
            CHECK(b.us.respec.sw_wait_txs > 0);
            CHECK(b.us.respec.sw_wait_txs <= txs.size());
        }
        return b;
    };
    std::mt19937_64 rng{17};
    auto chained = [&](size_t n) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            const evmc::address to = rng() % 4 != 0
                                         ? signers[(s + 1 + rng() % (signers.size() - 1)) % signers.size()].address
                                         : recipients[rng() % recipients.size()];
            txs.push_back(transfer(signers[s], nonces[s]++, to, 1 + rng() % 1000));
        }
        return txs;
    };

    run(fund, {});
    for (int blk = 0; blk < 6; ++blk) run({}, chained(30 + rng() % 12));
}

// --sweep-in-wait with node A's live flags (--spec-race + --respec-late-sweep): the plan's steps apply the captures
// the barrier's wait prepared through predict_add, under the map's lock, beside the workers and the late sweep. The
// race lets the plan's set follow the publications, so predicted/queued may differ; the state is the flag-off run's,
// and the wait's preparing ran.
TEST_CASE("BlockPipeline with --sweep-in-wait on, the race and the late sweep applies the state the flag-off run leaves",
          "[node][respec][pipeline]") {
    auto tune = [](bool on) {
        return [on](BlockPipeline::Config& pc) {
            pc.spec_race = true;          // the plan starts with captures still to come (node A)
            pc.respec_late_sweep = true;  // and fills a map the rounds' threads read: predict_add, under the lock
            pc.sweep_in_wait = on;
            pc.sweep_meter = on;
        };
    };
    const auto slow = [](uint32_t) { std::this_thread::sleep_for(std::chrono::microseconds(100)); };
    TxRig off{"swl_off", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/false, 0, /*respec=*/true, 2, 0,
              BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false, /*log_detail=*/true,
              tune(false)};
    TxRig on{"swl_on", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/false, 0, /*respec=*/true, 2, 0,
             BlockPipeline::Config{}.parallel_account_fold, 2, 0, /*root_writes_only=*/false, /*log_detail=*/true,
             tune(true)};
    off.spec_run_probe = slow;
    on.spec_run_probe = slow;

    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<evmc::address> recipients;
    for (uint64_t i = 0; i < 12; ++i) recipients.push_back(addr(500 + i));
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});

    uint64_t number = 1, prepared = 0;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        auto a = off.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        auto b = on.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        ++number;
        INFO("block " << number << ": off respec " << a.us.respec.mode << " on " << b.us.respec.mode << ", predicted "
                     << a.us.respec.predicted << " vs " << b.us.respec.predicted << ", prepared in the wait " << b.us.respec.sw_wait_txs);
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        CHECK(a.state_root == b.state_root);
        CHECK(off.witness(number) == on.witness(number));
        CHECK_FALSE(off.witness(number).empty());
        CHECK_FALSE(a.sweep_in_wait_arm.has_value());
        if (!txs.empty()) {  // a launch with nothing to speculate returns before the plan
            CHECK(a.us.respec.mode == 1);  // the race launches every plan
            CHECK(b.us.respec.mode == 1);
            REQUIRE(b.sweep_in_wait_arm.has_value());
            CHECK(*b.sweep_in_wait_arm == true);
            prepared += b.us.respec.sw_wait_txs;
        }
        return b;
    };
    std::mt19937_64 rng{19};
    auto chained = [&](size_t n) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            const evmc::address to = rng() % 4 != 0
                                         ? signers[(s + 1 + rng() % (signers.size() - 1)) % signers.size()].address
                                         : recipients[rng() % recipients.size()];
            txs.push_back(transfer(signers[s], nonces[s]++, to, 1 + rng() % 1000));
        }
        return txs;
    };

    run(fund, {});
    for (int blk = 0; blk < 6; ++blk) run({}, chained(30 + rng() % 12));
    CHECK(prepared > 0);  // the wait prepared under the live flags (the barrier's own length decides how many)
}

TEST_CASE("BlockPipeline with the re-speculation: threads that are slow, or never run, change nothing", "[node][respec][pipeline]") {
    // The second captures are an offer: a thread that has not begun a transaction when the serial pass reaches it loses it (the
    // pass executes it, and tells whoever waits for it what it did), one that is still at it after a millisecond is left behind.
    // Either way the block is the plain run's, in apply mode and in shadow mode.
    const uint8_t reuse_mode = GENERATE(uint8_t{2}, uint8_t{1});
    const uint32_t delay_us = GENERATE(uint32_t{300}, uint32_t{3'000});
    CAPTURE(reuse_mode, delay_us);
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, reuse_mode, delay_us};
    std::mt19937_64 rng{23};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    for (int blk = 0; blk < 8; ++blk) pair.run({}, pair.chained_txs(rng, 8 + rng() % 8));
    INFO(pair.respec_blocks << " blocks with the re-speculation, predicted " << pair.predicted << ", second captures made " << pair.respec_run
                            << ", applied or verified " << pair.respec_held << ", failed " << pair.respec_failed << ", taken from the queue "
                            << pair.respec_stolen << ", waited for in vain " << pair.respec_late << ", reported " << pair.respec_fed);
    CHECK(pair.respec_blocks == 8);
    CHECK(pair.predicted > 0);
    CHECK(pair.mismatches == 0);
    // Threads that take longer than the serial pass is willing to wait (a millisecond) lose transactions to it: it gave up
    // waiting for them, or took them off the queue before a thread began, and it says what it did to the transactions
    // that wait for them. One that takes less is waited for, and loses nothing.
    if (delay_us > 1'000) {
        CHECK(pair.respec_stolen + pair.respec_late > 0);
        CHECK(pair.respec_fed > 0);
    }
}

TEST_CASE("BlockPipeline with the re-speculation's third round: the second round's failures run again, and the blocks end as they do without it",
          "[node][respec][pipeline][round3]") {
    // --respec-rounds 3: the third round runs on the second round's own threads once they have drained them, the serial
    // pass tries a third capture exactly where the second one failed its check, and every block ends in the plain run's
    // state, receipts and witness whatever the third round made of it -- in apply mode and in shadow mode, where nothing
    // is applied at all. The figures ride the VALID line's us.parts (the respec_r3* members), and what they say of
    // themselves holds: the pass checked a third capture only where a second one failed, and what it applied, it applied
    // in apply mode alone. The pipeline runs the third round beside the serial pass, so how many candidates it gets to
    // ask, and how many third captures it makes, is the machine's to decide; what the counts say of each other is not.
    const uint8_t reuse_mode = GENERATE(uint8_t{2}, uint8_t{1});  // apply, shadow
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, reuse_mode,
                /*delay=*/0,
                BlockPipeline::Config{}.parallel_account_fold, /*respec_rounds=*/3};
    std::mt19937_64 rng{7};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    for (int blk = 0; blk < 12; ++blk) pair.run({}, pair.chained_txs(rng, 8 + rng() % 8));
    INFO(pair.r3_blocks << " blocks with a third round; candidates predicted " << pair.r3_predicted << ", cleaned " << pair.r3_clean
                        << ", queued " << pair.r3_queued << ", third captures made " << pair.r3_run << ", held " << pair.r3_held
                        << " (applied " << pair.r3_applied << "), failed " << pair.r3_failed << ", missed " << pair.r3_missed
                        << ", stolen " << pair.r3_stolen << ", skipped " << pair.r3_skipped);
    CHECK(pair.mismatches == 0);
    CHECK(pair.r3_blocks > 0);
    CHECK(pair.r3_predicted + pair.r3_clean > 0);
    CHECK(pair.r3_held >= pair.r3_applied);  // what was applied was held first; in shadow mode nothing is
    CHECK(pair.r3_run <= pair.r3_queued);
    if (reuse_mode == 1) CHECK(pair.r3_applied == 0);  // shadow mode applies nothing, third captures included
}

TEST_CASE("BlockPipeline: a witness whose code entry does not hash to its key is re-run without reuse", "[node][witness][pipeline]") {
    // The assembler checks every code entry's identity before the witness is served, and the
    // pipeline answers a failure by running the block again without reuse and without the
    // re-speculation: the witness that is served is one a plain execution produced. The
    // corrupted witness itself is what bundle_assembler_test.cpp drives into the check; this
    // is the pipeline's way out of it, with the test-only fault standing in for the failure.
    TxPair pair{kAmple, /*with_pool=*/false};
    std::mt19937_64 rng{4242};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    REQUIRE(pair.number >= 1);

    // The next block: the cached pipeline is told to fail its witness once.
    pair.cached.pipe->witness_code_fault_for_test = true;
    const auto txs = pair.random_txs(rng, 6);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const auto a = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, probe.state_root));
    REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
    const auto b = pair.cached.pipe->execute(make_tx_block(parent, {}, txs, probe.state_root));
    INFO("block " << b.validation_error);
    REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(b.witness_code_fallbacks == 1);
    CHECK(b.reuse_fallback);  // the same fallback rerun_without_reuse reports
    CHECK_FALSE(pair.cached.pipe->witness_code_fault_for_test);  // consumed by the one block
    // And what is served is the re-run's witness, the same the plain pipeline made.
    ++pair.number;
    CHECK(pair.cached.witness(pair.number) == pair.plain.witness(pair.number));
    CHECK_FALSE(pair.cached.witness(pair.number).empty());
    CHECK(pair.cached.state(pair.universe) == pair.plain.state(pair.universe));

    // The fault was a one-off: the block after it runs clean, no fallback counted.
    const auto txs2 = pair.random_txs(rng, 6);
    const auto parent2 = pair.plain.header(pair.number);
    const auto probe2 = pair.plain.pipe->execute(make_tx_block(parent2, {}, txs2, evmc::bytes32{}));
    REQUIRE(probe2.status == BlockPipeline::Outcome::Status::kInvalid);
    const auto a2 = pair.plain.pipe->execute(make_tx_block(parent2, {}, txs2, probe2.state_root));
    REQUIRE(a2.status == BlockPipeline::Outcome::Status::kValid);
    const auto b2 = pair.cached.pipe->execute(make_tx_block(parent2, {}, txs2, probe2.state_root));
    REQUIRE(b2.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(b2.witness_code_fallbacks == 0);
    CHECK_FALSE(b2.reuse_fallback);
    CHECK(pair.cached.witness(pair.number) == pair.plain.witness(pair.number));
}

TEST_CASE("BlockPipeline: the re-speculation is off unless asked for, and a block it cannot serve runs as if it were", "[node][respec][pipeline]") {
    SECTION("off") {
        TxPair pair{kAmple, false};
        std::mt19937_64 rng{6};
        std::vector<silkworm::Withdrawal> fund;
        for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
        pair.run(fund, {});
        for (int blk = 0; blk < 4; ++blk) pair.run({}, pair.chained_txs(rng, 10));
        CHECK(pair.respec_blocks == 0);
        CHECK(pair.respec_skipped == 0);
        CHECK(pair.predicted == 0);
        CHECK(pair.last.us.respec.mode == 0);
        CHECK(pair.last.us.respec.run == 0);
        CHECK(pair.last.us.respec.map_us == 0);
        CHECK(pair.last.us.respec.wait_us == 0);
        CHECK_FALSE(BlockPipeline::Config{}.respec);
    }
    SECTION("on, with the first block of the run too small to speculate") {
        TxPair pair{kAmple, false, 0, /*respec=*/true};
        std::mt19937_64 rng{9};
        std::vector<silkworm::Withdrawal> fund;
        for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
        pair.run(fund, {});                          // no transactions: no speculation, no table
        CHECK(pair.last.us.respec.mode == 0);
        pair.run({}, pair.chained_txs(rng, 3));      // under 4 transactions: none either
        CHECK(pair.last.us.respec.mode == 0);
        pair.run({}, pair.chained_txs(rng, 6));
        CHECK(pair.last.us.respec.mode == 1);
    }
}

namespace {

//! The engine_newPayloadV2 request that carries `block` (a block of
//! make_tx_block: withdrawals, no blobs, no beacon root -- a Shanghai payload,
//! which is the version its window names; V3 would answer -38005 for it).
nlohmann::json new_payload_request(const silkworm::Block& block) {
    using nlohmann::json;
    auto quantity = [](uint64_t v) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
        return std::string{buf};
    };
    auto data = [](ByteView v) { return "0x" + silkworm::to_hex(v); };
    const auto& h = block.header;
    json txs = json::array();
    for (const auto& tx : block.transactions) {
        Bytes raw;
        silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
        txs.push_back(data(raw));
    }
    json ws = json::array();
    for (const auto& w : *block.withdrawals) {
        ws.push_back({{"index", quantity(w.index)},
                      {"validatorIndex", quantity(w.validator_index)},
                      {"address", data(ByteView{w.address.bytes, sizeof w.address.bytes})},
                      {"amount", quantity(w.amount)}});
    }
    std::string base_fee = intx::hex(*h.base_fee_per_gas);
    if (base_fee.size() % 2 != 0) base_fee.insert(0, "0");
    json payload{{"parentHash", data(ByteView{h.parent_hash.bytes, 32})},
                 {"feeRecipient", data(ByteView{h.beneficiary.bytes, 20})},
                 {"stateRoot", data(ByteView{h.state_root.bytes, 32})},
                 {"receiptsRoot", data(ByteView{h.receipts_root.bytes, 32})},
                 {"logsBloom", data(ByteView{h.logs_bloom.data(), h.logs_bloom.size()})},
                 {"prevRandao", data(ByteView{h.prev_randao.bytes, 32})},
                 {"blockNumber", quantity(h.number)},
                 {"gasLimit", quantity(h.gas_limit)},
                 {"gasUsed", quantity(h.gas_used)},
                 {"timestamp", quantity(h.timestamp)},
                 {"extraData", "0x"},
                 {"baseFeePerGas", "0x" + base_fee},
                 {"blockHash", data(ByteView{h.hash().bytes, 32})},
                 {"transactions", std::move(txs)},
                 {"withdrawals", std::move(ws)}};
    return json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV2"},
                {"params", json::array({std::move(payload)})}};
}

//! Whatever is written to std::cout while it lives (the node's log lines).
class CoutCapture {
  public:
    CoutCapture() : old_{std::cout.rdbuf(buf_.rdbuf())} {}
    ~CoutCapture() { std::cout.rdbuf(old_); }
    CoutCapture(const CoutCapture&) = delete;
    CoutCapture& operator=(const CoutCapture&) = delete;
    std::string text() const { return buf_.str(); }

  private:
    std::ostringstream buf_;
    std::streambuf* old_;
};

}  // namespace

TEST_CASE("The VALID line of engine_newPayload carries the serial pass's meter at the end of its parts",
          "[node][flatcache][pipeline][engine][meter]") {
    // Nothing else covers the line: a missing comma or brace in it would only show in the node's log. A block with
    // transactions goes through the Engine API over a pipeline as the node runs it (workers, reuse, the meter on),
    // and the line it logs is parsed, in the order it was written. Once with the block run as it is, once with the
    // pipeline made to fall back (TestHooks::reuse_fallback_every, which falls back the blocks whose number it divides: the
    // funding block is 2 and the block under test 3): the block is run again without its table, and the figures are
    // those of the first run.
    const uint32_t fallback_every = GENERATE(0u, 3u);
    CAPTURE(fallback_every);
    TxPair pair{kAmple, /*with_pool=*/false, fallback_every};
    std::mt19937_64 rng{99};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});

    const auto txs = pair.random_txs(rng, 8);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    CHECK(probe.io.ok);  // closed by the exit guard
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);

    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply;
    std::string log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    const auto answer = nlohmann::json::parse(reply);
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(answer.contains("result"));
    REQUIRE(answer["result"]["status"] == "VALID");

    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));  // keeps the order of the members

    auto keys_of = [](const nlohmann::ordered_json& o) {
        std::vector<std::string> keys;
        for (auto it = o.begin(); it != o.end(); ++it) keys.push_back(it.key());
        return keys;
    };
    // "us", "majflt", "io" end the line, "parts" the last of "us".
    const auto top = keys_of(j);
    REQUIRE(top.size() >= 3);
    CHECK(top[top.size() - 3] == "us");
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");
    REQUIRE(j["io"]["rbytes"].is_number_unsigned());
    CHECK(j["io"]["rbytes"].get<int64_t>() >= 0);
    REQUIRE(j["us"].is_object());
    CHECK(keys_of(j["us"]).back() == "parts");
    // The meter's members follow the last of the parts that were there before (the speculative warming's, which come
    // after "commit": warm_queue_test.cpp), in the order serial_parts_json writes them.
    const auto parts = keys_of(j["us"]["parts"]);
    const auto commit = std::find(parts.begin(), parts.end(), "commit");
    REQUIRE(commit != parts.end());
    const auto first_ser =
        std::find_if(parts.begin(), parts.end(), [](const std::string& k) { return k.starts_with("ser_"); });
    REQUIRE(first_ser != parts.end());
    REQUIRE(first_ser > commit);
    CHECK(*first_ser == "ser_block");
    CHECK(parts.back() == "ser_nocap_top");  // plan 6 idea 0's top-nocap rows close the meter
    for (auto it = first_ser; it != parts.end(); ++it) CHECK(it->starts_with("ser_"));
    for (auto it = std::next(commit); it != first_ser; ++it) CHECK_FALSE(it->starts_with("ser_"));
    for (const auto& k : parts) CHECK(std::count(parts.begin(), parts.end(), k) == 1);
    // ...and say what the block did.
    const auto& p = j["us"]["parts"];
    for (const auto& k : parts) {
        if (k == "ser_nocap_top") continue;  // the one array
        if (k == "crit_inflight") {  // the device inflight histogram: a comma string
            CHECK(p[k].is_string());
            continue;
        }
        CHECK(p[k].is_number_unsigned());
    }
    REQUIRE(j.contains("reuse"));
    CHECK(j["reuse"].contains("fallback") == (fallback_every != 0));
    CHECK(p["ser_marks"].get<uint64_t>() >= 2 * txs.size());
    CHECK(p["ser_mark_ns"].get<uint64_t>() > 0);  // measured when the pipeline was made
    CHECK(p["ser_nocap_n"].get<uint64_t>() + j["reuse"]["ready"].get<uint64_t>() == txs.size());
    CHECK(p["ser_reexec_n"] == j["reuse"]["conflict"]);
    if (j["reuse"]["ready"].get<uint64_t>() > 0) CHECK(p["ser_acc_keys"].get<uint64_t>() > 0);
    CHECK(p["ser_loop"].get<uint64_t>() <= p["ser_block"].get<uint64_t>());
    // The serial pass is inside "exec" of its own run. After a fallback the figures are the first run's and "exec" is the
    // re-run's (no speculation, warm caches: it can be the shorter), so the two are not comparable then.
    if (fallback_every == 0) CHECK(p["ser_block"].get<uint64_t>() <= j["us"]["exec"].get<uint64_t>());
    // Plan 4's clocks sit right before "commit"; the classes tile the re-execs (first run's figures after a fallback).
    const std::vector<std::string> p4{"xt_pre_us",    "xt_insert_us", "xt_respec_us",  "xt_rest_us",
                                      "fin_defer_us", "ent_pin_us",   "ent_fault_us",  "exit_stats_us",
                                      "exit_pin_us",  "dbl_n",        "dbl_first_us",  "dbl_second_us",
                                      "certain_n",    "certain_hit",  "certain_us",    "scout_runs",
                                      "scout_keys",   "scout_hit",    "scout_discard", "scout_budget",
                                      "scout_budget_reads", "scout_us", "scout_ewma_us", "code_ra_n",
                                      "code_ra_pages", "ext_lookups", "ext_willneed_kib"};
    const auto xt = std::find(parts.begin(), parts.end(), "xt_pre_us");
    REQUIRE(xt != parts.end());
    REQUIRE(parts.end() - xt > static_cast<std::ptrdiff_t>(p4.size()));
    CHECK(std::vector<std::string>(xt, xt + static_cast<std::ptrdiff_t>(p4.size())) == p4);
    CHECK(*(xt + static_cast<std::ptrdiff_t>(p4.size())) == "commit");
    CHECK(*(xt - 1) == "warm_late_us");  // --warm-reads' after-reply figures follow rwo_ws_unlink
    for (const auto& k : p4) CHECK(p[k].is_number_unsigned());
    CHECK(p["dbl_n"] == 0);  // --p4-double-read off
    uint64_t rx_n = 0;
    for (const auto* c : {"missed", "failed2", "notqueued", "stolen"}) {
        for (const auto* f : {"_n", "_us", "_gas", "_evm_us"}) {
            const std::string k = std::string{"ser_reexec_"} + c + f;
            INFO(k);
            REQUIRE(p.contains(k));
            CHECK(p[k].is_number_unsigned());
        }
        rx_n += p[std::string{"ser_reexec_"} + c + "_n"].get<uint64_t>();
        CHECK(p[std::string{"ser_reexec_"} + c + "_evm_us"].get<uint64_t>() <=
              p[std::string{"ser_reexec_"} + c + "_us"].get<uint64_t>());
    }
    CHECK(rx_n == p["ser_reexec_n"].get<uint64_t>());
    REQUIRE(j.contains("coldmiss_static"));
    for (const auto* k : {"acc", "of_acc", "code", "of_code"}) CHECK(j["coldmiss_static"][k].is_number_unsigned());
    CHECK(j["coldmiss_static"]["of_acc"] == j["coldmiss"]["acc"]["n"]);
    CHECK(j["coldmiss_static"]["of_code"] == j["coldmiss"]["code"]["n"]);
    CHECK(j["coldmiss_static"]["acc"].get<uint64_t>() <= j["coldmiss_static"]["of_acc"].get<uint64_t>());
    CHECK(j["coldmiss_static"]["code"].get<uint64_t>() <= j["coldmiss_static"]["of_code"].get<uint64_t>());
    if (j.contains("refault")) {
        for (const auto* k : {"rios", "rbytes", "run_delay_us", "mem_some_us", "mem_full_us", "io_full_us"}) {
            INFO(k);
            REQUIRE(j["refault"].contains(k));
            CHECK(j["refault"][k].get<int64_t>() >= 0);
        }
    }
}

TEST_CASE("--engine-pin-first-byte: execute() takes no pin and no unpin when the server pinned the worker",
          "[node][flatcache][pipeline][engine][pin]") {
#ifndef __linux__
    SUCCEED("no CPU affinity off Linux");
#else
    cpu_set_t startup;
    REQUIRE(sched_getaffinity(0, sizeof(startup), &startup) == 0);
    if (CPU_COUNT(&startup) < 2) {
        SUCCEED("one CPU: nothing to pin away from");
        return;
    }
    int engine_cpu = -1;
    for (int c = 0; c < CPU_SETSIZE && engine_cpu < 0; ++c) {
        if (CPU_ISSET(static_cast<size_t>(c), &startup)) engine_cpu = c;
    }
    TxPair pair{kAmple, /*with_pool=*/false, /*cached_fallback_every=*/0, /*respec=*/false, /*reuse_mode=*/2,
                 /*respec_delay_us=*/0, /*acct_fold=*/BlockPipeline::Config{}.parallel_account_fold,
                 /*respec_rounds=*/2, /*witness_defer=*/0, /*log_detail=*/true,
                 [engine_cpu](BlockPipeline::Config& pc) { pc.engine_cpu = engine_cpu; }};  // the pipeline would pin
    std::mt19937_64 rng{99};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) {
        fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    }
    pair.run(fund, {});
    const auto txs = pair.random_txs(rng, 8);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);

    // The HTTP server's pin of the worker, by hand, to a CPU that is NOT the engine's: from the
    // engine CPU a re-pin would leave the same mask the check reads, and could not be seen.
    int worker_cpu = -1;
    for (int c = 0; c < CPU_SETSIZE && worker_cpu < 0; ++c) {
        if (c != engine_cpu && CPU_ISSET(static_cast<size_t>(c), &startup)) worker_cpu = c;
    }
    REQUIRE(worker_cpu >= 0);
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(static_cast<size_t>(worker_cpu), &one);
    cpu_set_t before;
    REQUIRE(sched_getaffinity(0, sizeof(before), &before) == 0);
    if (sched_setaffinity(0, sizeof(one), &one) != 0) {
        SUCCEED("this process cannot be pinned");
        return;
    }

    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    cl_stamps.pin_on = 1;
    cl_stamps.pin_us = 4242;
    std::string reply;
    std::string log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    cl_stamps.pin_on = 0;
    cl_stamps.pin_us = 0;

    cpu_set_t after;
    REQUIRE(sched_getaffinity(0, sizeof(after), &after) == 0);
    (void)sched_setaffinity(0, sizeof(before), &before);  // the server's restore, here by hand
    CHECK(CPU_COUNT(&after) == 1);  // execute() neither re-pinned nor gave the server's pin back
    CHECK(CPU_ISSET(static_cast<size_t>(worker_cpu), &after));

    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto answer = nlohmann::json::parse(reply);
    CHECK(answer["result"]["status"] == "VALID");
    const auto j = nlohmann::json::parse(line.substr(line.find('{')));
    // The server's pin is the request's; the pipeline took none of its own, and gave none back.
    CHECK(j["us"]["parts"]["ent_pin_us"] == 0);
    CHECK(j["us"]["parts"]["exit_pin_us"] <= 50);  // the guards only: no unpin
#endif
}

TEST_CASE("Plan 4 meters over a pipeline: double read, re-exec classes, static cold misses, exec tail clocks",
          "[node][flatcache][pipeline][meter][p4]") {
    TxPair pair{kAmple, /*with_pool=*/false, 0, /*respec=*/true, 2, 0, BlockPipeline::Config{}.parallel_account_fold, 2, 0,
                /*log_detail=*/true, [](BlockPipeline::Config& c) { c.p4_double_read = true; }};
    std::mt19937_64 rng{4242};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    uint64_t dbl_n = 0, dbl_first = 0, dbl_second = 0, rx_n = 0, reexec_n = 0, st_acc = 0, of_acc = 0, plans = 0;
    for (int b = 0; b < 6; ++b) {
        pair.run({}, pair.random_txs(rng, 12));
        const auto& o = pair.last;
        dbl_n += o.us.dbl_n;
        dbl_first += o.us.dbl_first_us;
        dbl_second += o.us.dbl_second_us;
        for (const auto& c : o.us.ser.rx) {
            rx_n += c.n;
            CHECK(c.evm_us <= c.us);
            CHECK((c.n == 0) == (c.gas == 0));  // a transfer burns 21000
        }
        // The notqueued split tiles its class, and the rows tile every re-execution.
        CHECK(o.us.ser.reexec_nq_never + o.us.ser.reexec_nq_skipped + o.us.ser.reexec_nq_late == o.us.ser.rx[2].n);
        CHECK(o.reexec_tx.size() == o.us.ser.reexec_n);
        for (const auto& r : o.reexec_tx) {
            CHECK(r.cls < 4);
            CHECK(r.i < 12);
            CHECK(r.arr_us <= o.us.exec + 2);  // both count from the barrier release (t_run)
            CHECK((r.cls == 2) == (r.nq != 0));
            CHECK(r.nq <= 3);
        }
        // The race meter's rows tile the no-capture runs and the waits that got a capture (no serial race here).
        CHECK(o.race_rows.size() == o.us.ser.nocap_n + o.race_tx.n);
        for (const auto& r : o.race_rows) {
            CHECK(r.i < 12);
            CHECK(r.cls <= 1);
            CHECK(r.pool <= 1);
            CHECK((r.cls == 1) == (r.waited == 1));
            CHECK(r.start_us >= -1);
        }
        // The chain meter: engaged iff the plan ran; its rows are the re-exec rows, in_ <= uin_ <= all.
        CHECK(o.chain_plan.has_value() == (o.us.respec.mode == 1));
        if (o.chain_plan) {
            const auto& c = *o.chain_plan;
            plans += 1;
            CHECK(c.rx_n == o.reexec_tx.size());
            CHECK(c.in_n <= c.uin_n);
            CHECK(c.uin_n <= c.rx_n);
            CHECK(c.members <= c.umembers);
            CHECK(c.max <= c.members);
            CHECK(c.comp.size() == 12);
            CHECK(c.ucomp.size() == 12);
            for (unsigned k = 0; k < 4; ++k) {
                CHECK(c.in_us[k] <= c.uin_us[k]);
                CHECK(c.uin_us[k] <= c.rx_us[k]);
            }
            for (size_t t = 0; t < c.comp.size(); ++t) {
                CHECK(c.comp[t] <= c.comps);
                if (c.comp[t] != 0) CHECK(c.ucomp[t] != 0);  // a component's edges are in the ucomp graph too
            }
        }
        reexec_n += o.us.ser.reexec_n;
        st_acc += o.coldmiss_static.acc;
        of_acc += o.coldmiss_static.of_acc;
        CHECK(o.coldmiss_static.of_acc == o.coldmiss.acc.n);
        CHECK(o.coldmiss_static.acc <= o.coldmiss_static.of_acc);
        CHECK(o.coldmiss_static.code <= o.coldmiss_static.of_code);
        CHECK(o.us.xt_insert_us + 1 >= o.us.ser.block);  // insert_block holds execute_block
        CHECK(o.us.xt_pre_us + o.us.xt_insert_us + o.us.xt_respec_us <= o.us.exec + 2);
        CHECK(o.us.ent_pin_us < 1'000'000);
        CHECK(o.us.ent_fault_us < 1'000'000);
        CHECK(o.us.exit_stats_us < 1'000'000);
        CHECK(o.us.exit_pin_us < 1'000'000);
        CHECK(o.us.fin_defer_us <= o.us.root + 1);
        CHECK(o.us.xt_rest_us <= o.us.exec);
    }
    CHECK(rx_n == reexec_n);
    CHECK(plans > 0);
    CHECK(dbl_n > 0);  // the cached pipeline's flat cache hits in later blocks
    CHECK(dbl_first > 0);
    CHECK(st_acc <= of_acc);
}

TEST_CASE("The VALID line's short shape (--log-detail off) keeps the headline figures and drops the meters",
          "[node][pipeline][engine][meter]") {
    // --log-detail off: the short line is the full line minus the detail members -- us.parts
    // (with its ser_*, respec_* and commit_* meters), coalesce, shared_load, db, pool_hits,
    // pool_warmed and the other per-mechanism figures. What stays: the verdict's headline
    // figures, the cache hit/miss and reuse totals, the us stretches and majflt. On (the
    // default) the line is byte for byte the full one, which the tests above parse.
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, 2, 0,
                /*acct_fold=*/false, /*respec_rounds=*/2, /*witness_defer=*/0,
                /*log_detail=*/false};
    std::mt19937_64 rng{23};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines

    const auto txs = pair.chained_txs(rng, 10);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");

    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    auto keys_of = [](const nlohmann::ordered_json& o) {
        std::vector<std::string> keys;
        for (auto it = o.begin(); it != o.end(); ++it) keys.push_back(it.key());
        return keys;
    };
    // The skeleton, in the full line's order: verdict, block, arrival/exec, gas, witness bytes,
    // the node cache's and the shared cache's hit/miss totals, txs, us, majflt last.
    const auto top = keys_of(j);
    REQUIRE(top.size() >= 11);
    CHECK(top.front() == "newPayload");
    CHECK(top[1] == "block");
    CHECK(top[2] == "arrival_lag_ms");
    CHECK(top[3] == "exec_ms");
    CHECK(top[4] == "gas");
    CHECK(top[5] == "witness_bytes");
    CHECK(top[top.size() - 3] == "us");
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");
    for (const auto& k : {"cache_hits", "cache_misses", "shared_hits", "shared_misses", "txs"}) {
        CAPTURE(k);
        CHECK(std::count(top.begin(), top.end(), k) == 1);
    }
    // ...and nothing of the detail: the per-mechanism figures, the state figures and the
    // meters are all gone, and "us" ends at its stretches.
    for (const auto& k : {"io_stall", "io_stall_prefetch", "io_stall_prewarm", "io_stall_commit", "prefetched",
                          "prewarm_keys", "spec_left", "witness_code_fallback", "node_cache", "shared_entries",
                          "shared_bytes", "shared_load", "pool_hits", "pool_warmed", "db", "coalesce",
                          "cp_cold_us", "flat_miss_absent",
                          "poolsplit", "poolfill"}) {
        CAPTURE(k);
        CHECK(std::count(top.begin(), top.end(), k) == 0);
    }
    REQUIRE(j["us"].is_object());
    const auto us = keys_of(j["us"]);
    CHECK(us.back() == "reap_inline");
    for (const auto& k : us) {
        CAPTURE(k);
        CHECK_FALSE(k == "parts");
    }
    // The account fold's split rides us.parts: none of its members is on the short line.
    for (const auto& k : {"root_acct_hash_us", "root_acct_walk_us", "root_acct_nodes", "root_acct_db_reads",
                          "root_acct_paths", "root_acct_early",
                          "root_stor_fold_hash_us", "root_stor_fold_walk_us", "root_stor_fold_nodes",
                          "root_stor_fold_db_reads", "root_stor_fold_accounts", "root_stor_fold_early"}) {
        CAPTURE(k);
        CHECK(line.find(k) == std::string::npos);
    }
    // The reuse totals stay (this block had captures to apply); the code cache's do when it saw traffic.
    CHECK(j.contains("reuse"));
    CHECK(j["reuse"].contains("ready"));
    // The stretches that are there are numbers, as on the full line.
    for (const auto& k : us) CHECK(j["us"][k].is_number_unsigned());
}

TEST_CASE("The --log-detail attribution: tclass, the awaited capture, the cold reads, the cgroup",
          "[node][pipeline][engine][meter]") {
    // --log-detail on (the default): the line carries the four attribution members
    // (redesign-r2-io.md §1.7.1-4) before "us", and none of them with the flag off. The
    // classes run beside each other, so each class's own sums are bounded by the block's
    // wall (a class's tasks are its threads' disjoint slices, and a thread's slice is
    // inside the block); the small block's warm class can have more threads than work,
    // so its bound takes the factor. The cold-read histogram's buckets are exact: every
    // metered read took one fault count and one bucket.
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true};
    std::mt19937_64 rng{29};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines

    const auto txs = pair.chained_txs(rng, 10);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    const auto keys_of = [](const nlohmann::ordered_json& o) {
        std::vector<std::string> keys;
        for (auto it = o.begin(); it != o.end(); ++it) keys.push_back(it.key());
        return keys;
    };
    const auto top = keys_of(j);
    // The attribution members are there; "us", "majflt", "io" end the line.
    for (const auto& k : {"tclass", "race_tx_n", "coldmiss", "cp_cold_us", "flat_miss_absent"}) {
        CAPTURE(k);
        CHECK(j.contains(k));
    }
    CHECK_FALSE(j.contains("poolsplit"));  // this block had no pool to take the marks from
    CHECK(top[top.size() - 3] == "us");
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");

    // The thread classes: non-negative, and each within the block's wall (with a
    // millisecond of slack for the engine's sample, which sits a hair outside the
    // pipeline's clock, and a factor of eight for a class that had idle workers).
    const uint64_t wall = j["us"]["pipeline"].get<uint64_t>();
    REQUIRE(wall > 0);
    const auto& tc = j["tclass"];
    for (const auto& k : {"spec_mf", "spec_off", "respec_mf", "respec_off", "race_mf", "race_off", "warm_mf",
                          "warm_off", "fold_mf", "fold_off", "engine_off"}) {
        CAPTURE(k);
        CHECK(tc[k].is_number_unsigned());
    }
    for (const auto& k : {"spec_off", "respec_off", "race_off", "warm_off", "fold_off"})
        CHECK(tc[k].get<uint64_t>() <= 8 * wall + 1'000);
    CHECK(tc["engine_off"].get<uint64_t>() <= wall + 1'000);

    // Where the cgroup is readable the line carries the mem object with every member.
    if (j.contains("mem")) {
        for (const auto& k : {"max_mib", "cur_mib", "anon_mib", "file_mib", "file_mapped_mib", "pagetables_mib",
                              "flat_mib", "high_ev", "max_ev", "oom_kill"}) {
            CAPTURE(k);
            CHECK(j["mem"][k].is_number_integer());
        }
    }

    // The awaited capture: the sums over the waits cannot outgrow the waits' own runs,
    // each of which is inside the block's wall; with no waits, nothing was read.
    const auto n_waits = j["race_tx_n"].get<uint64_t>();
    CHECK(n_waits <= txs.size());
    CHECK(j["race_tx_stamped"].get<uint64_t>() <= n_waits);
    if (n_waits == 0) {
        for (const auto& k : {"race_tx_wall_us", "race_tx_wall_max_us", "race_tx_cpu_us", "race_tx_majflt",
                              "race_tx_db_n", "race_tx_db_us", "race_tx_start_us", "race_tx_gas",
                              "race_tx_gas_used"})
            CHECK(j[k].get<uint64_t>() == 0);
    } else {
        CHECK(j["race_tx_wall_us"].get<uint64_t>() <= (n_waits + 1) * wall + 1'000);
        CHECK(j["race_tx_wall_max_us"].get<uint64_t>() <= wall + 1'000);
        CHECK(j["race_tx_cpu_us"].get<uint64_t>() <= j["race_tx_wall_us"].get<uint64_t>());
        CHECK(j["race_tx_db_us"].get<uint64_t>() <= j["race_tx_wall_us"].get<uint64_t>());
        CHECK(j["race_tx_start_us"].get<uint64_t>() <= wall + 1'000);  // the run began inside the block
        CHECK(j["race_tx_gas"].get<uint64_t>() > 0);  // the awaited tx had a gas limit
        CHECK(j["race_tx_gas_used"].get<uint64_t>() <= j["race_tx_gas"].get<uint64_t>());
    }

    // cp_cold_us (M2): the engine's db waits plus the awaited runs' db share -- at least the
    // db_* sum it is made of, and no more than the block's wall allows.
    const uint64_t db_sum = j["us"]["parts"]["db_account"].get<uint64_t>() +
                            j["us"]["parts"]["db_slot"].get<uint64_t>() + j["us"]["parts"]["db_code"].get<uint64_t>();
    CHECK(j["cp_cold_us"].get<uint64_t>() >= db_sum);
    CHECK(j["cp_cold_us"].get<uint64_t>() <= db_sum + (n_waits + 1) * wall + 1'000);

    // flat_miss_absent (M2): the parts tile the total, per table, and the engine share
    // cannot outgrow the serial pass's own misses.
    REQUIRE(j["flat_miss_absent"].is_object());
    for (const auto& t : {"acc", "slot"}) {
        CAPTURE(t);
        REQUIRE(j["flat_miss_absent"][t].is_object());
        const auto& a = j["flat_miss_absent"][t];
        CHECK(a["engine"].get<uint64_t>() + a["awaited"].get<uint64_t>() + a["other"].get<uint64_t>() ==
              a["total"].get<uint64_t>());
        CHECK(a["engine"].get<uint64_t>() <= j["db"]["accounts"].get<uint64_t>() + 1);  // the check's reads beside exec's
    }

    // The cold reads: every metered read is in exactly one fault bucket, so the buckets
    // sum to the count, per table.
    REQUIRE(j["coldmiss"].is_object());
    for (const auto& t : {"acc", "slot", "code", "node"}) {
        CAPTURE(t);
        REQUIRE(j["coldmiss"][t].is_object());
        const auto n = j["coldmiss"][t]["n"].get<uint64_t>();
        const auto& h = j["coldmiss"][t]["h"];
        REQUIRE(h.size() == 4);
        CHECK(h[0].get<uint64_t>() + h[1].get<uint64_t>() + h[2].get<uint64_t>() + h[3].get<uint64_t>() == n);
    }

    // The cgroup deltas: the first reading of a pipeline has no baseline, the second
    // does -- where the files can be read at all (a container without them reports
    // nothing, which is the flag's own answer). The plain pipeline never went through
    // the engine API, so its first reading is the test's.
    auto& p = *pair.plain.pipe;
    const auto r0 = p.take_refault();
    const auto r1 = p.take_refault();
    if (r0.valid || r1.valid) {
        CHECK_FALSE(r0.valid);  // the first is never valid: no previous reading
        CHECK(r1.workingset_refault_file >= 0);
        CHECK(r1.pgmajfault >= 0);
        CHECK(r1.io_some_us >= 0);
        CHECK(r1.io_full_us >= 0);  // the pressure files' remaining sums, the same deltas
        CHECK(r1.mem_some_us >= 0);
        CHECK(r1.mem_full_us >= 0);
        CHECK(r1.rios >= 0);
        CHECK(r1.rbytes >= 0);
        CHECK(r1.run_delay_us >= 0);
    }
    // The mem levels are absolute, so the first reading carries them too.
    if (r0.valid || r1.valid) {
        BlockPipeline::Outcome::Mem m;
        (void)p.take_refault(&m);
        CHECK(m.valid);
        CHECK(m.cur_mib >= 0);
        CHECK(m.oom_kill >= 0);
    }
}

TEST_CASE("/proc/<pid>/io parsing takes read_bytes, not cancelled_write_bytes", "[node][pipeline][meter]") {
    using zilkworm::host::parse_read_bytes;
    constexpr std::string_view kIo =
        "rchar: 4000\nwchar: 20\nsyscr: 7\nsyscw: 2\nread_bytes: 1234567\nwrite_bytes: 8192\n"
        "cancelled_write_bytes: 99\n";
    CHECK(parse_read_bytes(kIo) == 1234567u);
    CHECK(parse_read_bytes("read_bytes: 0\n") == 0u);
    CHECK(parse_read_bytes("cancelled_write_bytes: 5\nread_bytes: 6") == 6u);
    CHECK_FALSE(parse_read_bytes("cancelled_write_bytes: 5\n").has_value());
    CHECK_FALSE(parse_read_bytes("read_bytes: x\n").has_value());
    CHECK_FALSE(parse_read_bytes("").has_value());
#ifdef __linux__
    const auto a = zilkworm::host::proc_read_bytes();
    REQUIRE(a.has_value());
    constexpr int kN = 2000;
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < kN; ++i) (void)zilkworm::host::proc_read_bytes();
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count();
    std::fprintf(stderr, "proc_read_bytes: %lld ns/sample\n", static_cast<long long>(ns / kN));
    CHECK(*zilkworm::host::proc_read_bytes() >= *a);
#endif
}

TEST_CASE("cgroup reading parses a fixture directory: levels, events, unlimited max",
          "[node][pipeline][meter]") {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / "z6m_cg_fixture";
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{dir / name} << body; };
    put("memory.stat",
        "anon 1048576\nfile 2097152\nfile_mapped 3145728\nfile_mapped_x 9\npagetables 4194304\n"
        "workingset_refault_file 7\npgsteal 8\npgmajfault 9\n");
    put("memory.max", "58720256\n");
    put("memory.current", "52428800\n");
    put("memory.events", "low 0\nhigh 3\nmax 5\noom 1\noom_kill 2\n");
    put("io.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=123456\nfull avg10=0 avg60=0 avg300=0 total=1\n");
    put("memory.pressure",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=777\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=55\n");
    put("io.stat", "259:0 rbytes=4096 wbytes=1 rios=3 wios=1 dbytes=0 dios=0\n8:0 rbytes=100 wbytes=0 rios=2 wios=0\n");

    auto s = zilkworm::host::read_cgroup_counters_at(dir.string());
    REQUIRE(s.ok);
    CHECK(s.anon == 1048576);
    CHECK(s.file == 2097152);
    CHECK(s.file_mapped == 3145728);
    CHECK(s.pagetables == 4194304);
    CHECK(s.workingset_refault_file == 7);
    CHECK(s.pgsteal == 8);
    CHECK(s.pgmajfault == 9);
    CHECK(s.io_some_us == 123456);
    CHECK(s.io_full_us == 1);
    CHECK(s.mem_some_us == 777);
    CHECK(s.mem_full_us == 55);
    CHECK(s.max_b == 58720256);
    CHECK(s.cur_b == 52428800);
    CHECK(s.ev_high == 3);
    CHECK(s.ev_max == 5);
    CHECK(s.ev_oom_kill == 2);
    CHECK(s.rbytes == 4196);
    CHECK(s.rios == 5);

    // A v1 memory.stat (cache/mapped_file/total_*) has no v2 key: !ok, not ok-with-zeros.
    put("memory.stat", "cache 1048576\nrss 4096\nmapped_file 3145728\npgmajfault 9\ntotal_cache 1048576\n");
    const auto v1 = zilkworm::host::read_cgroup_counters_at(dir.string());
    CHECK_FALSE(v1.ok);
    CHECK(v1.pgmajfault == 9);  // the one key v1 shares must not turn ok on
    put("memory.stat",
        "anon 1048576\nfile 2097152\nfile_mapped 3145728\nfile_mapped_x 9\npagetables 4194304\n"
        "workingset_refault_file 7\npgsteal 8\npgmajfault 9\n");

    put("memory.max", "max\n");
    CHECK(zilkworm::host::read_cgroup_counters_at(dir.string()).max_b == UINT64_MAX);
    fs::remove(dir / "memory.events");
    CHECK(zilkworm::host::read_cgroup_counters_at(dir.string()).ev_max == 0);
    fs::remove(dir / "memory.stat");
    CHECK_FALSE(zilkworm::host::read_cgroup_counters_at(dir.string()).ok);
    fs::remove_all(dir);
}

TEST_CASE("refault_delta: every cgroup figure is b - a, the pressure sums and io.stat included",
          "[node][pipeline][meter][p4]") {
    zilkworm::host::CgroupSample a, b;
    a.workingset_refault_file = 1, a.pgsteal = 2, a.file = 30, a.pgmajfault = 4, a.io_some_us = 5, a.io_full_us = 6;
    a.mem_some_us = 7, a.mem_full_us = 8, a.rios = 9, a.rbytes = 10;
    b.workingset_refault_file = 11, b.pgsteal = 22, b.file = 3, b.pgmajfault = 44, b.io_some_us = 55, b.io_full_us = 66;
    b.mem_some_us = 777, b.mem_full_us = 88, b.rios = 99, b.rbytes = 1010;
    const auto r = BlockPipeline::refault_delta(a, b);
    CHECK(r.valid);
    CHECK(r.workingset_refault_file == 10);
    CHECK(r.pgsteal == 20);
    CHECK(r.file == -27);
    CHECK(r.pgmajfault == 40);
    CHECK(r.io_some_us == 50);
    CHECK(r.io_full_us == 60);
    CHECK(r.mem_some_us == 770);  // was never assigned before plan 4: always 0 on the line
    CHECK(r.mem_full_us == 80);
    CHECK(r.rios == 90);
    CHECK(r.rbytes == 1000);
    CHECK(r.run_delay_us == 0);
}

TEST_CASE("run_delay_ns reads a live thread's schedstat; ThreadPool knows its workers' tids",
          "[node][pipeline][meter][p4]") {
    const int me = zilkworm::host::this_tid();
    CHECK(me > 0);
    CHECK(me == zilkworm::host::this_tid());
    (void)zilkworm::host::run_delay_ns(me);  // any value: a fresh thread may have waited 0
    CHECK(zilkworm::host::run_delay_ns(-1) == 0);
    {
        zilkworm::host::RunDelayReader rdr;
        const uint64_t a1 = rdr.read(me), a2 = rdr.read(me);  // the kept fd re-reads fresh values
        CHECK(a2 >= a1);
        CHECK(rdr.read(-1) == 0);
    }
    ThreadPool pool{3};
    std::atomic<unsigned> ran{0};
    pool.parallel_for(3, [&](unsigned) { ran.fetch_add(1); });
    CHECK(ran.load() == 3);
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<int> tids = pool.tids();
    while (std::count(tids.begin(), tids.end(), 0) > 0 && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5)) {
        std::this_thread::yield();
        tids = pool.tids();
    }
    REQUIRE(tids.size() == 3);
    for (const int t : tids) {
        CHECK(t > 0);
        CHECK(t != me);
    }
}

TEST_CASE("fa parsers: io.stat's devices, memory.stat's reclaim, memory.pressure's some, schedstat's field 2",
          "[node][pipeline][meter][fa]") {
    uint64_t rios = 99, rbytes = 99;
    zilkworm::host::parse_io_stat("259:0 rbytes=4096 wbytes=1 rios=3 wios=1 dbytes=7 dios=8\n"
                                   "8:0 rbytes=100 wbytes=0 rios=2 wios=0\n", rios, rbytes);
    CHECK(rios == 5);       // both devices
    CHECK(rbytes == 4196);  // wbytes/dbytes are not reads
    zilkworm::host::parse_io_stat("", rios, rbytes);
    CHECK(rios == 0);
    CHECK(rbytes == 0);

    uint64_t steal = 99, scan = 99;
    zilkworm::host::parse_memory_reclaim("pgscan 100\npgscan_kswapd 7\npgscan_direct 9\npgsteal 60\n"
                                           "pgsteal_direct 3\npgsteal_kswapd 2\n", steal, scan);
    CHECK(steal == 60);  // the total, not a _direct/_kswapd split
    CHECK(scan == 100);
    zilkworm::host::parse_memory_reclaim("", steal, scan);
    CHECK(steal == 0);
    CHECK(scan == 0);

    CHECK(zilkworm::host::parse_pressure_some_us(
              "some avg10=1.00 avg60=0.50 avg300=0.20 total=777\n"
              "full avg10=0.00 avg60=0.00 avg300=0.00 total=55\n") == 777);
    CHECK(zilkworm::host::parse_pressure_some_us("full avg10=0.00 avg60=0.00 avg300=0.00 total=55\n") == 0);
    CHECK(zilkworm::host::parse_pressure_some_us("") == 0);

    CHECK(zilkworm::host::parse_schedstat_run_ns("123456 789 3\n") == 789);
    CHECK(zilkworm::host::parse_schedstat_run_ns("123456\n") == 0);  // no second field
    CHECK(zilkworm::host::parse_schedstat_run_ns("x 9 1\n") == 0);   // not a reading
    CHECK(zilkworm::host::parse_schedstat_run_ns("") == 0);

    // A device stat's 17 counters: reads, sectors read, ms reading, writes, sectors written, flush requests, ms flushing.
    const auto dev = zilkworm::host::parse_dev_stat("10 0 5000 400 2 0 2048 0 0 0 0 0 0 0 0 3 9\n");
    CHECK(dev.reads == 10);
    CHECK(dev.read_ms == 400);
    CHECK(dev.sectors_written == 2048);
    CHECK(dev.flush_n == 3);
    CHECK(dev.flush_ms == 9);
    const auto part = zilkworm::host::parse_dev_stat("12 0 5");  // a missing field reads 0
    CHECK(part.reads == 12);
    CHECK((part.read_ms == 0 && part.sectors_written == 0 && part.flush_n == 0 && part.flush_ms == 0));
    const auto empty_dev = zilkworm::host::parse_dev_stat("");
    CHECK((empty_dev.reads == 0 && empty_dev.read_ms == 0));
}

TEST_CASE("fa resolvers over fake sysfs trees: cgroup path, no root fallback, partition->disk, whole disk, absent",
          "[node][pipeline][meter][fa]") {
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() / ("z6m_sys_" + std::to_string(::getpid()));
    fs::remove_all(root);
    fs::create_directories(root);
    const auto put = [](const fs::path& p, const std::string& body) {
        fs::create_directories(p.parent_path());
        std::ofstream{p} << body;
    };

    // cgroup: the v2 path's dir under the root when it resolves; the root itself is never a fallback.
    put(root / "cg" / "unit" / "z6m" / "memory.stat", "pgsteal 1\n");
    CHECK(zilkworm::host::resolve_cgroup_dir_at("0::/unit/z6m\n", (root / "cg").string()) ==
          (root / "cg" / "unit" / "z6m").string());
    put(root / "cg" / "memory.stat", "pgsteal 1\n");
    CHECK(zilkworm::host::resolve_cgroup_dir_at("0::/unit/absent\n", (root / "cg").string()).empty());
    // v1: the memory controller line's path.
    put(root / "cg" / "memory" / "docker" / "abc" / "memory.stat", "pgsteal 1\n");
    CHECK(zilkworm::host::resolve_cgroup_dir_at("4:memory:/docker/abc\n", (root / "cg").string()) ==
          (root / "cg" / "memory" / "docker" / "abc").string());
    CHECK(zilkworm::host::resolve_cgroup_dir_at("", (root / "cg").string()).empty());

    // The device: the store's st_dev names the fake node; a partition's node sits in its disk's
    // directory, whose stat is the disk's: the flush counters live there, not on the partition.
    const fs::path store = root / "store.mdbx";
    put(store, "x");
    struct stat st{};
    REQUIRE(::stat(store.c_str(), &st) == 0);
    const std::string dev = std::to_string(major(st.st_dev)) + ":" + std::to_string(minor(st.st_dev));
    const fs::path block = root / "sys" / "dev" / "block";
    fs::create_directories(block);
    put(root / "sys" / "devices" / "disk" / "disk1" / "stat", "0 0 0 0 0 0 0 0 0 0 0 0 0 1 1\n");
    put(root / "sys" / "devices" / "disk" / "disk1" / "disk1p1" / "stat", "0 0 0 0\n");
    fs::create_symlink(root / "sys" / "devices" / "disk" / "disk1" / "disk1p1", block / dev);
    CHECK(zilkworm::host::store_dev_stat_path_at(store.string(), (root / "sys").string()) ==
          (root / "sys" / "devices" / "disk" / "disk1" / "stat").string());

    // A whole disk: no device directory around it, its own stat is used.
    fs::remove(block / dev);
    put(root / "sys" / "devices" / "disk2" / "stat", "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
    fs::create_symlink(root / "sys" / "devices" / "disk2", block / dev);
    CHECK(zilkworm::host::store_dev_stat_path_at(store.string(), (root / "sys").string()) ==
          (root / "sys" / "devices" / "disk2" / "stat").string());

    // No node for the device, or no sysfs root at all: absent, never an error.
    fs::remove(block / dev);
    CHECK(zilkworm::host::store_dev_stat_path_at(store.string(), (root / "sys").string()).empty());
    CHECK(zilkworm::host::store_dev_stat_path_at(store.string(), (root / "absent").string()).empty());
    CHECK(zilkworm::host::store_dev_stat_path_at((root / "absent.mdbx").string(), (root / "sys").string()).empty());
    fs::remove_all(root);
}

TEST_CASE("fa cgroup reader: kept fds read each file fresh; the meter deltas two readings",
          "[node][pipeline][meter][fa]") {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("z6m_fa_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{dir / name} << body; };
    put("memory.stat", "anon 1\npgsteal 10\npgscan 20\npgsteal_direct 9\n");
    put("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=100\n"
                           "full avg10=0.00 avg60=0.00 avg300=0.00 total=3\n");
    put("io.stat", "259:0 rbytes=4096 wbytes=1 rios=3 wios=1 dbytes=0 dios=0\n8:0 rbytes=100 wbytes=0 rios=2 wios=0\n");
    zilkworm::host::FaCgroupReader r{dir.string()};
    REQUIRE(r.open_());
    const auto a = r.read();
    CHECK(a.rios == 5);
    CHECK(a.rbytes == 4196);
    CHECK(a.pgsteal == 10);
    CHECK(a.pgscan == 20);
    CHECK(a.psi_some_us == 100);

    zilkworm::host::FaMeter m;
    m.open(dir.string());
    m.start();
    (void)m.finish({});  // the first reading: nothing to delta against
    // In-place rewrites, every counter above the first reading's: the deltas are b - a.
    put("memory.stat", "pgsteal 110\npgscan 220\n");
    put("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=350\n"
                           "full avg10=0.00 avg60=0.00 avg300=0.00 total=4\n");
    put("io.stat", "259:0 rbytes=9096 wbytes=1 rios=9 wios=1\n");
    // Make this thread wait in the run queue before the set changes. Pin this thread and a few
    // spinners to one CPU: the thread that wakes from sleep must then queue for that CPU, whatever
    // the machine's core count -- a load-independent premise for the check below. (An unpinned
    // version capped below the box's core count never contended on windserver's 128.)
    cpu_set_t saved;
    const bool pinned = sched_getaffinity(0, sizeof saved, &saved) == 0;
    cpu_set_t one;
    CPU_ZERO(&one);
    for (size_t c = 0; pinned && c < static_cast<size_t>(CPU_SETSIZE); ++c)
        if (CPU_ISSET(c, &saved)) { CPU_SET(c, &one); break; }
    if (pinned) (void)sched_setaffinity(0, sizeof one, &one);
    {
        const unsigned hw = std::max(2u, std::thread::hardware_concurrency());
        const unsigned n = pinned ? std::min(8u, hw) : hw + 2;  // unpinned: oversubscribe every core
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(60);
        std::vector<std::thread> busy;
        for (unsigned i = 0; i < n; ++i)
            busy.emplace_back([until, one, pinned] {
                if (pinned) (void)sched_setaffinity(0, sizeof one, &one);  // the spinner's own affinity
                while (std::chrono::steady_clock::now() < until) {}
            });
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        for (auto& t : busy) t.join();
    }
    if (pinned) (void)sched_setaffinity(0, sizeof saved, &saved);
    const int me = zilkworm::host::this_tid();
    const uint64_t waited_us = zilkworm::host::run_delay_ns(me) / 1000;
    REQUIRE(waited_us >= 10);  // the contention above was real: a failed premise here, not a meter failure
    const auto d = m.finish({me});
    CHECK(d.rios == 4);        // 9 - 5
    CHECK(d.rbytes == 4900);   // 9096 - 4196
    CHECK(d.steal == 100);
    CHECK(d.scan == 200);
    CHECK(d.psi_some_us == 250);
    CHECK(d.rq_us == 0);  // the first schedstat reading of a tid has nothing to delta against
    // The next block deltas from the new set's reading, not from zero: a zero seed would
    // report this thread's run-queue wait since it started, which the contention above made
    // far larger than one block's.
    const auto d3 = m.finish({me});
    CHECK(d3.rq_us < waited_us);
    fs::remove_all(dir);
}

TEST_CASE("fa dev reader: kept fd reads the device stat fresh; the meter deltas and the r=0 guard",
          "[node][pipeline][meter][fa]") {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("z6m_dev_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{dir / name} << body; };
    put("dev_stat", "10 0 5000 400 2 0 2048 0 0 0 0 0 0 0 0 1 2\n");
    zilkworm::host::FaMeter dm;
    dm.open_dev_stat((dir / "dev_stat").string());
    REQUIRE(dm.dev_open_());
    dm.start();
    // 10 more reads (300 ms), 1 MiB more written, two flushes taking 10 ms together.
    put("dev_stat", "20 0 9000 700 3 0 4096 0 0 0 0 0 0 0 0 3 12\n");
    const auto dd = dm.finish({});
    CHECK(dd.dev_r == 10);
    CHECK(dd.dev_r_us == 30'000);   // 300 ms x 1000 / 10 reads
    CHECK(dd.dev_w_mib == 1);       // 2048 sectors x 512 bytes
    CHECK(dd.dev_flush == 5);       // (12 - 2) ms / (3 - 1) flushes
    dm.start();
    put("dev_stat", "20 0 9000 700 4 0 6144 0 0 0 0 0 0 0 0 3 12\n");
    const auto quiet = dm.finish({});
    CHECK(quiet.dev_r == 0);
    CHECK(quiet.dev_r_us == 0);     // no reads in the window: no await, not a division by zero
    CHECK(quiet.dev_w_mib == 1);
    CHECK(quiet.dev_flush == 0);    // no flush either

    // An absent stat file opens nothing and reads zeros.
    zilkworm::host::FaDevReader none_dev{(dir / "absent_stat").string()};
    CHECK_FALSE(none_dev.open_());
    const auto nd = none_dev.read();
    CHECK((nd.reads == 0 && nd.read_ms == 0 && nd.sectors_written == 0 && nd.flush_n == 0 && nd.flush_ms == 0));
    fs::remove_all(dir);
}

TEST_CASE("StaticBloom: every added address is found, few others are",
          "[node][meter][p4]") {
    StaticBloom b;
    for (uint64_t i = 1; i <= 600; ++i) b.add(addr(i * 7919));
    for (uint64_t i = 1; i <= 600; ++i) CHECK(b.has(addr(i * 7919)));
    size_t fp = 0;
    for (uint64_t i = 1; i <= 10000; ++i) fp += b.has(addr(1'000'000 + i * 104729)) ? size_t{1} : size_t{0};
    CHECK(fp < 1000);  // ~2% expected for random addresses
    b.clear();
    CHECK_FALSE(b.has(addr(7919)));
}

TEST_CASE("plan 4 meters' own cost (prints; no assertion on time)", "[.][p4-cost]") {
    using clk = std::chrono::steady_clock;
    auto ns_per = [](clk::time_point a, clk::time_point b, double n) {
        return static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count()) / n;
    };
    // The bloom over a 300-tx block: senders + tos, as execute() builds it.
    std::vector<silkworm::Transaction> txs(300);
    for (size_t i = 0; i < txs.size(); ++i) {
        txs[i].set_sender(addr(0xABCDEF00 + i * 7));
        txs[i].to = addr(0x1234500 + i * 13);
    }
    constexpr int kReps = 2000;
    uint64_t sink = 0;
    auto t0 = clk::now();
    for (int r = 0; r < kReps; ++r) {
        StaticBloom b;
        for (const auto& tx : txs) {
            if (tx.to) b.add(*tx.to);
            if (const auto s = tx.sender()) b.add(*s);
        }
        sink += b.w[r % 128];
    }
    auto t1 = clk::now();
    const double bloom_ns = ns_per(t0, t1, kReps);
    // One clock read (the re-exec classes take 4 per re-exec, the tail/entry/exit clocks ~12 per block).
    constexpr int kClk = 1'000'000;
    t0 = clk::now();
    for (int i = 0; i < kClk; ++i) sink += static_cast<uint64_t>(clk::now().time_since_epoch().count());
    t1 = clk::now();
    const double clock_ns = ns_per(t0, t1, kClk);
    // The after-reply probe's additions: 33 schedstat reads and one io.stat-sized read.
    ThreadPool pool{32};
    pool.parallel_for(32, [](unsigned) {});
    auto tids = pool.tids();
    tids.push_back(zilkworm::host::this_tid());
    constexpr int kRd = 200;
    t0 = clk::now();
    for (int r = 0; r < kRd; ++r) {
        for (const int t : tids) sink += zilkworm::host::run_delay_ns(t);
    }
    t1 = clk::now();
    const double rd_ns = ns_per(t0, t1, kRd);
    zilkworm::host::RunDelayReader rdr;
    t0 = clk::now();
    for (int r = 0; r < kRd; ++r) {
        for (const int t : tids) sink += rdr.read(t);
    }
    t1 = clk::now();
    const double rdr_ns = ns_per(t0, t1, kRd);
    // The fa meter's window: three cgroup preads at the start and three at the end,
    // one schedstat pread per worker thread at the end. 64 distinct workers, as the
    // node's --prewarm-threads runs them. The least of three rounds: a shared box's
    // nice-19 bursts otherwise dominate a single round.
    namespace fs = std::filesystem;
    const fs::path fdir = fs::temp_directory_path() / ("z6m_fa_cost_" + std::to_string(::getpid()));
    fs::remove_all(fdir);
    fs::create_directories(fdir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{fdir / name} << body; };
    put("memory.stat", "pgsteal 10\npgscan 20\n");
    put("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=30\n");
    put("io.stat", "259:0 rbytes=4096 wbytes=1 rios=3 wios=1\n");
    ThreadPool second{32};
    second.parallel_for(32, [](unsigned) {});
    std::vector<int> fa_tids = pool.tids();
    for (const int t : second.tids()) fa_tids.push_back(t);
    zilkworm::host::FaMeter fm;
    fm.open(fdir.string());
    constexpr int kFa = 100;
    double fa_ns = 1e18;
    for (int round = 0; round < 3; ++round) {
        t0 = clk::now();
        for (int r = 0; r < kFa; ++r) {
            fm.start();
            const auto fd = fm.finish(fa_tids);
            sink += fd.rq_us + fd.rios + fd.rbytes + fd.steal + fd.scan + fd.psi_some_us;
        }
        t1 = clk::now();
        fa_ns = std::min(fa_ns, ns_per(t0, t1, kFa));
    }
    fs::remove_all(fdir);
    std::printf("p4-cost: bloom(300 tx) %.0f ns/block, clock read %.1f ns, run_delay x%zu open %.0f / kept fd %.0f ns/block, "
                "fa window x%zu %.0f ns/block (sink %llu)\n",
                bloom_ns, clock_ns, tids.size(), rd_ns, rdr_ns, fa_tids.size(), fa_ns,
                static_cast<unsigned long long>(sink & 1));
    SUCCEED();
}

TEST_CASE("--p4-double-read: a hit is looked up twice and counted; misses are not",
          "[node][flatcache][hostdb][p4]") {
    TempDb tmp{"dblread"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    DoubleRead cold, warm;
    Answers a_cold, a_warm, a_plain;
    for (int pass = 0; pass < 2; ++pass) {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        be.set_double_read(pass == 0 ? &cold : &warm);
        (pass == 0 ? a_cold : a_warm) = ask(be, u);
    }
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        a_plain = ask(be, u);
    }
    CHECK(a_cold == a_plain);
    CHECK(a_warm == a_plain);
    CHECK(cold.n == 0);  // every first read missed
    CHECK(warm.n == 4 + 12 + 1);  // the hits (the body the database lacks is a miss again)
    CHECK(warm.first_ns > 0);
    CHECK(warm.second_ns > 0);
}

TEST_CASE("pressure detector: event rate, refaults against the container's own baseline, only under a numeric memory.max",
          "[node][pipeline][meter][pressure]") {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("z6m_cg_pressure_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{dir / name} << body; };
    const auto sample = [&](uint64_t max_ev, uint64_t high_ev, uint64_t refault, const char* max) {
        put("memory.stat", "anon 1\nfile 2\nworkingset_refault_file " + std::to_string(refault) + "\npgsteal 0\n");
        put("memory.max", max);
        put("memory.current", "52428800\n");
        put("memory.events", "low 0\nhigh " + std::to_string(high_ev) + "\nmax " + std::to_string(max_ev) +
                                 "\noom 0\noom_kill 0\n");
        put("io.pressure", "some avg10=0 avg60=0 avg300=0 total=0\n");
        const auto s = zilkworm::host::read_cgroup_counters_at(dir.string());
        REQUIRE(s.ok);
        return s;
    };
    zilkworm::host::MemPressure mp{zilkworm::host::MemPressure::Config{
        .window = 4, .ev_per_block = 1.0, .refault_ratio = 3.0, .refault_floor = 100.0, .baseline_blocks = 10.0}};
    auto prev = sample(0, 0, 0, "58720256\n");
    uint64_t max_ev = 0, high_ev = 0, refault = 0;
    const auto step = [&](uint64_t dmax, uint64_t dhigh, uint64_t dref, const char* max = "58720256\n") {
        max_ev += dmax;
        high_ev += dhigh;
        refault += dref;
        const auto cur = sample(max_ev, high_ev, refault, max);
        mp.note(prev, cur);
        prev = cur;
        return mp.active();
    };

    CHECK_FALSE(step(0, 0, 0));
    CHECK_FALSE(step(0, 0, 100));          // 25 refaults a block over the window: under the floor
    CHECK(step(8, 0, 0));                  // memory.max hit at 2 events a block
    CHECK(mp.entered() == 1);
    CHECK(step(0, 0, 0));
    CHECK(step(0, 0, 0));
    CHECK(step(0, 0, 0));
    CHECK_FALSE(step(0, 0, 0));            // the burst left the window
    CHECK_FALSE(step(0, 3, 0));            // memory.high, below the rate
    CHECK(step(0, 2, 0));                  // at it
    for (int i = 0; i < 12; ++i) step(0, 0, 0);
    CHECK_FALSE(mp.active());
    CHECK(step(0, 0, 600));                // 150 a block over the window, the baseline near 0
    // a container that lives at 600 a block stops being "under pressure" once that is its own level
    for (int i = 0; i < 80; ++i) step(0, 0, 600);
    CHECK_FALSE(mp.active());
    CHECK(mp.baseline() > 300.0);
    for (int i = 0; i < 4; ++i) step(0, 0, 5000);  // a spike far above it
    CHECK(mp.active());
    for (int i = 0; i < 4; ++i) step(0, 0, 0);
    CHECK_FALSE(step(7, 7, 5000, "max\n"));  // no limit: never pressure
    CHECK_FALSE(step(7, 7, 5000, "0\n"));    // cgroup v1 / no memory.max leaves 0: not a cap either
    CHECK(mp.blocks_on() < mp.blocks());
    fs::remove_all(dir);
}

namespace {

//! The meter's own cost, stood up by a test: a spin in meter_slow_hook_for_test, which
//! the read meter calls between the read's bracket close and the fault sample's own
//! wall reading -- exactly where the meter's own cost sits. Cleared on every way out,
//! so a failing test cannot leave it spinning under the rest of the suite.
struct SlowMeterForTest {
    explicit SlowMeterForTest(void (*spin)()) { meter_slow_hook_for_test = spin; }
    ~SlowMeterForTest() { meter_slow_hook_for_test = nullptr; }
    SlowMeterForTest(const SlowMeterForTest&) = delete;
    SlowMeterForTest& operator=(const SlowMeterForTest&) = delete;
};

void slow_meter_spin_2ms() {
    const uint64_t t = steady_wall_ns();
    while (steady_wall_ns() - t < 2'000'000) {}
}

void slow_probe_spin_4ms() {
    const uint64_t t = steady_wall_ns();
    while (steady_wall_ns() - t < 4'000'000) {}
}

//! The probe's own cost, stood up by a test: a spin in probe_slow_hook_for_test, which the
//! backend calls where the flat cache's probe runs. Cleared on every way out.
struct SlowProbeForTest {
    explicit SlowProbeForTest(void (*spin)()) { probe_slow_hook_for_test = spin; }
    ~SlowProbeForTest() { probe_slow_hook_for_test = nullptr; }
    SlowProbeForTest(const SlowProbeForTest&) = delete;
    SlowProbeForTest& operator=(const SlowProbeForTest&) = delete;
};

}  // namespace

TEST_CASE("The db waits carry no meter: a slow meter does not inflate the meter's own brackets",
          "[node][meter]") {
    // The awaited capture's db_n/db_us are the run's meter brackets (MissHist) -- and the
    // ReadStats miss window is the mdbx call alone, so a spin of two milliseconds in the
    // meter's own seat lands in neither: both stay read-sized (the rows warm fast; a read
    // here is microseconds). own_ns measures the spin: that is what the run's wall and CPU
    // lose.
    TempDb tmp{"backend"};
    Universe u;
    auto db = backend_db(tmp, u);
    SlowMeterForTest slow{&slow_meter_spin_2ms};
    DbHostBackend::MissRun ms0{}, ms1{};
    DbHostBackend::ReadStats rs{};
    DbHostBackend::MissOwn own{};
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_detail(true);
        for (const auto& a : u.accounts) {  // a first pass: the rows warm, the spins only in the windows
            ::zilkworm::Account acc{};
            be.get_account(a, acc);
        }
        ms0 = be.miss_run();
        for (const auto& a : u.accounts) {
            ::zilkworm::Account acc{};
            be.get_account(a, acc);  // the measured pass: a cold read each, the fake meter spinning in each
        }
        ms1 = be.miss_run();
        rs = be.read_stats();
        own = be.miss_own_ns();
        MissHistTotals totals;
        be.join_miss_hist(totals);  // the same sums the run's db figures take, by the meter's brackets
        CHECK(totals.acc.n == ms1.n);
        CHECK(totals.acc.ns == ms1.ns);
    }
    CAPTURE(rs.account_ns, ms1.ns - ms0.ns, own.acc, ms1.n - ms0.n);
    CHECK(ms1.n - ms0.n == u.accounts.size());
    CHECK(rs.account_ns > 4'000'000);            // the meter's seat -- the spin -- is inside the miss window
    CHECK((ms1.ns - ms0.ns) * 10 < 2'000'000);   // the brackets are the reads, not the spins
    const uint64_t ser_rep = rs.account_ns >= own.acc ? rs.account_ns - own.acc : 0;
    CHECK(ser_rep < 2'000'000);  // own leaves it: what the db_* figure reports is the reads
    CHECK(own.acc > 4'000'000);  // eight samples, each sat in a two-millisecond spin: the meter measured them
}

TEST_CASE("the database waits time the misses alone: the probe is the hit half's, the meter's seat is own's",
          "[node][meter]") {
    // us.parts.db_* pairs with the db_* counts (the misses), so us/count is the drive's
    // latency: the miss half opens past the cache's probe and closes after the read meter,
    // whose own cost (miss_own_ns) leaves it at the db_* subtraction. The same misses run
    // twice -- once unmetered, once with a two-millisecond spin in the meter's seat -- and
    // the two reported figures must be the same reads.
    TempDb tmp{"waits-mixed"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    DbHostBackend::ReadStats off{}, on{};
    DbHostBackend::MissOwn own{};
    const auto miss_half = [&](DbHostBackend& be) {
        for (size_t i = u.accounts.size() / 2; i < u.accounts.size(); ++i) {
            ::zilkworm::Account acc{};
            be.get_account(u.accounts[i], acc);
            for (const auto& s : u.slots) {
                evmc::bytes32 v;
                be.get_storage(u.accounts[i], s, v);
            }
        }
    };
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        miss_half(be);  // the misses, unmetered: the window is the reads (and fills the cache)
        off = be.read_stats();
    }
    c.invalidate();
    c.bind(1, h32(1));
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        be.set_detail(true);
        for (size_t i = 0; i < u.accounts.size() / 2; ++i) {  // the other half warm: their reads are hits below
            ::zilkworm::Account acc{};
            be.get_account(u.accounts[i], acc);
            for (const auto& s : u.slots) {
                evmc::bytes32 v;
                be.get_storage(u.accounts[i], s, v);
            }
        }
        const DbHostBackend::ReadStats warm = be.read_stats();     // the warm misses', no spin yet
        const DbHostBackend::MissOwn own0 = be.miss_own_ns();      // the warm samples' own cost
        SlowMeterForTest slow{&slow_meter_spin_2ms};
        miss_half(be);  // the same misses the off run made, the fake meter spinning in each read's seat
        for (const auto& a : u.accounts) {  // the hits: the cache answers, the probe is the whole work
            ::zilkworm::Account acc{};
            be.get_account(a, acc);
        }
        on = be.read_stats();
        const DbHostBackend::MissOwn own1 = be.miss_own_ns();
        on.accounts -= warm.accounts;
        on.slots -= warm.slots;
        on.account_ns -= warm.account_ns;
        on.slot_ns -= warm.slot_ns;
        own.acc = own1.acc >= own0.acc ? own1.acc - own0.acc : 0;    // the spins' seat, the warm's cost out
        own.slot = own1.slot >= own0.slot ? own1.slot - own0.slot : 0;
    }
    CAPTURE(off.account_ns, on.account_ns, own.acc, on.account_hit_ns);
    CHECK(off.accounts == on.accounts);
    CHECK(off.slots == on.slots);
    // The spin ran inside the on-window, own measured it, and what remains is the reads --
    // the same ones the unmetered run reported (a read of this fixture is microseconds).
    CHECK(on.account_ns > 2'000'000);
    CHECK(own.acc > 2'000'000);
    const uint64_t on_rep = on.account_ns >= own.acc ? on.account_ns - own.acc : 0;
    const uint64_t on_slot_rep = on.slot_ns >= own.slot ? on.slot_ns - own.slot : 0;
    // The reported figures are the reads: the calls are there, and no spin is (the two
    // runs' call costs differ at this scale -- the off run warmed the pages -- so no ratio
    // is asserted between them).
    CHECK(on_rep > 0);
    CHECK(on_rep < 2'000'000);
    CHECK(on_slot_rep > 0);
    CHECK(on_slot_rep < 2'000'000);
    // The hit half carries the probes: no spin ran on a hit, so it stays read-sized.
    CHECK(on.account_hit_ns > 0);
    CHECK(on.account_hit_ns < 2'000'000);
}

TEST_CASE("the db_* miss figure leaves the flat probe out", "[node][meter]") {
    // The probe's seat is before the hit/miss switch: a slow probe must not land in the
    // misses' figure (it pairs with the miss counts, so us/count is the drive's latency),
    // whatever it costs the hits' half. The meter's own seat is spun too, so that own is
    // measured and the subtraction is the real one the db_* figure takes.
    TempDb tmp{"waits-probe"};
    Universe u;
    auto db = backend_db(tmp, u);
    FlatCache c{kAmple};
    c.bind(1, h32(1));
    DbHostBackend::ReadStats rs{};
    DbHostBackend::MissOwn own{};
    {
        const auto reader = c.reader();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend be{*db, *rt};
        be.set_flat_cache(reader);
        be.set_detail(true);
        SlowMeterForTest slow{&slow_meter_spin_2ms};
        SlowProbeForTest probe{&slow_probe_spin_4ms};
        for (const auto& a : u.accounts) {  // a miss each, the probe spinning in its seat before every read
            ::zilkworm::Account acc{};
            be.get_account(a, acc);
        }
        rs = be.read_stats();
        own = be.miss_own_ns();
    }
    CAPTURE(rs.account_ns, own.acc);
    CHECK(rs.accounts == u.accounts.size());
    CHECK(rs.account_ns > 4'000'000);            // the probe's spin ran in the probe's seat
    CHECK(rs.account_ns > own.acc);
    CHECK(rs.account_ns - own.acc < 2'000'000);  // the misses' figure is the reads, not the probes
}


TEST_CASE("The awaited capture's db wait stays read-sized under a slow meter",
          "[node][pipeline][engine][meter]") {
    // The same shape as the attribution test's block, with a two-millisecond spin in the
    // meter's own seat: race_tx_db_us is the waited-for runs' meter brackets, so it stays
    // read-sized (a read here is microseconds) where a ReadStats-sourced figure would
    // have grown by the spin a read. The runs' wall and CPU have the meter's measured own
    // cost subtracted, so they stay the runs' too.
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/false, 2, 0,
                /*acct_fold=*/false, /*respec_rounds=*/2, /*witness_defer=*/0,
                /*log_detail=*/true,
                [](BlockPipeline::Config& pc) {
                    pc.spec_race = true;
                    pc.spec_race_reexec_max_gas = 1;  // any transaction's capture may be waited for
                    pc.spec_race_wait_us = 200'000;   // the spin makes captures late; wait for them anyway
                    pc.spec_race_budget_us = 2'000'000;
                }};
    std::mt19937_64 rng{73};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines

    // Transfers to accounts the chain has never seen: every one of them a cold read. The
    // last one is slow to run (the test's probe sleeps in it), so that the serial pass,
    // released at the race's cap, still finds it being made and waits for it -- and the
    // runs that published before it are being made at the pass's arrival too (the spin is
    // in every one of their reads), so the pass reads more than one capture.
    std::vector<silkworm::Transaction> txs;
    for (size_t i = 0; i < 6; ++i) {
        const size_t s = i % pair.signers.size();
        txs.push_back(transfer(pair.signers[s], pair.nonces[s]++, addr(600 + i), 1 + i));
    }
    pair.cached.spec_run_probe = [](uint32_t tx) {
        if (tx == 5) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    };

    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        SlowMeterForTest slow{&slow_meter_spin_2ms};
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    const auto n_waits = j["race_tx_n"].get<uint64_t>();
    const auto db_n = j["race_tx_db_n"].get<uint64_t>();
    const auto db_us = j["race_tx_db_us"].get<uint64_t>();
    CAPTURE(n_waits, db_n, db_us, j["race_tx_wall_us"].get<uint64_t>(), j["race_tx_cpu_us"].get<uint64_t>());
    REQUIRE(n_waits >= 1);  // the pass waited, and the capture it got carries the figures
    REQUIRE(db_n >= 1);     // the awaited run read cold rows, each with the spin in its meter
    // A read here is microseconds; the spin is two milliseconds a read: a db_us that
    // carried the meter would be db_n x 2000 us and more.
    CHECK(db_us < db_n * 1000);
    CHECK(j["race_tx_cpu_us"].get<uint64_t>() <= j["race_tx_wall_us"].get<uint64_t>());
    CHECK(db_us <= j["race_tx_wall_us"].get<uint64_t>());
    // The race meter's rows: every waited-for capture is a row of class 1, and their cold reads are the
    // awaited runs' cold reads; the no-capture runs are the rest.
    const auto& rows = j["race_tx"];
    CHECK(rows.size() == j["us"]["parts"]["ser_nocap_n"].get<uint64_t>() + n_waits);
    uint64_t awaited_rows = 0, awaited_cold = 0;
    for (const auto& r : rows) {
        CHECK(r["c"].get<unsigned>() <= 1);
        CHECK(r["ps"].get<unsigned>() <= 1);
        CHECK(r["st"].get<int64_t>() >= -1);
        if (r["c"].get<unsigned>() != 1) continue;
        ++awaited_rows;
        awaited_cold += r["cr"].get<uint64_t>();
        CHECK(r["aw"].get<unsigned>() == 1);
    }
    CHECK(awaited_rows == n_waits);
    CHECK(awaited_cold == db_n);
    // The awaited tx's own gas (M2): the last waited-for capture's transaction had a gas
    // limit, and its run used no more of it than the limit allows.
    const auto gas = j["race_tx_gas"].get<uint64_t>();
    CHECK(gas > 0);
    CHECK(j["race_tx_gas_used"].get<uint64_t>() <= gas);
}

TEST_CASE("The --log-detail off attribution: the short line carries none of it, the outcome none of it either",
          "[node][pipeline][engine][meter]") {
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, 2, 0,
                /*acct_fold=*/false, /*respec_rounds=*/2, /*witness_defer=*/0,
                /*log_detail=*/false};
    std::mt19937_64 rng{31};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines

    const auto nonces0 = pair.nonces;  // both blocks stand on the same parent state
    const auto txs = pair.chained_txs(rng, 10);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    // None of the four members, by name or as a group.
    for (const auto& k : {"tclass", "coldmiss", "cp_cold_us", "flat_miss_absent", "refault", "mem", "race_tx_n",
                          "race_tx_wall_us", "race_tx_majflt", "reexec_tx", "race_tx", "chain_plan",
                          "ser_reexec_notqueued_never_n", "ser_reexec_notqueued_late_n", "poolsplit"}) {
        CAPTURE(k);
        CHECK_FALSE(j.contains(k));
    }

    // And the outcome the flag-off run built holds none of it: nothing was sampled.
    // The plain pipeline never took the block the API answered (its head stands at the
    // warm runs'), so the same parent carries the block whose outcome is read here --
    // at the same nonces, which is why txs2 is generated after restoring them.
    pair.nonces = nonces0;
    const auto txs2 = pair.chained_txs(rng, 10);
    const auto probe2 = pair.plain.pipe->execute(make_tx_block(parent, {}, txs2, evmc::bytes32{}));
    REQUIRE(probe2.status == BlockPipeline::Outcome::Status::kInvalid);
    const auto out = pair.plain.pipe->execute(make_tx_block(parent, {}, txs2, probe2.state_root));
    INFO("out: " << out.validation_error);
    REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(out.attrib.spec_mf == 0);
    CHECK(out.attrib.spec_off_us == 0);
    CHECK(out.attrib.respec_mf == 0);
    CHECK(out.attrib.respec_off_us == 0);
    CHECK(out.attrib.race_mf == 0);
    CHECK(out.attrib.race_off_us == 0);
    CHECK(out.attrib.warm_mf == 0);
    CHECK(out.attrib.warm_off_us == 0);
    CHECK(out.attrib.fold_mf == 0);
    CHECK(out.attrib.fold_off_us == 0);
    CHECK(out.attrib.engine_off_us == 0);
    CHECK(out.race_tx.n == 0);
    CHECK(out.reexec_tx.empty());  // the flag off keeps no re-exec rows
    CHECK(out.race_rows.empty());  // nor race meter rows
    CHECK_FALSE(out.chain_plan.has_value());
    CHECK(out.us.ser.reexec_nq_never == 0);
    CHECK(out.us.ser.reexec_nq_skipped == 0);
    CHECK(out.us.ser.reexec_nq_late == 0);
    CHECK(out.coldmiss.acc.n == 0);
    CHECK(out.coldmiss.slot.n == 0);
    CHECK(out.coldmiss.code.n == 0);
    CHECK(out.coldmiss.node.n == 0);
    CHECK_FALSE(out.poolsplit.valid);  // no marks with the flag off (and no pool here)
    CHECK_FALSE(out.refault.valid);
    CHECK_FALSE(out.mem.valid);
    CHECK_FALSE(out.fa.valid);  // the fa meter read nothing either
}

TEST_CASE("--log-detail on: the fa meter is on the VALID line and the block ends as the flag-off run does",
          "[node][pipeline][engine][meter][fa]") {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("z6m_fa_pipe_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{dir / name} << body; };
    put("memory.stat", "pgsteal 1\npgscan 2\n");
    put("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=3\n"
                           "full avg10=0.00 avg60=0.00 avg300=0.00 total=4\n");
    put("io.stat", "259:0 rbytes=5 wbytes=0 rios=6 wios=0\n");
    put("dev_stat", "10 0 5000 400 2 0 2048 0 0 0 0 0 0 0 0 1 2\n");

    struct RigPair {
        TxRig off, on;
        uint64_t number{1};
        std::vector<uint64_t> nonces;
        std::vector<Signer> signers;
        std::vector<evmc::address> recipients, universe;

        explicit RigPair(const std::string& fa_dir)
            : off{"fa_off", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/true, 0,
                  /*respec=*/true, 2, 0, /*acct_fold=*/true, /*respec_rounds=*/2, /*witness_defer=*/0,
                  /*root_writes_only=*/false, /*log_detail=*/false},
              on{"fa_on", kAmple, /*with_pool=*/false, /*node_cache=*/true, /*serial_meter=*/true, 0,
                 /*respec=*/true, 2, 0, /*acct_fold=*/true, /*respec_rounds=*/2, /*witness_defer=*/0,
                 /*root_writes_only=*/false, /*log_detail=*/true} {
            on.hooks.fa_dir = fa_dir;  // the pipeline holds the pointer: read at each execute()
            on.hooks.fa_dev_stat = (fs::path(fa_dir) / "dev_stat").string();
            for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
            for (const auto& sg : signers) universe.push_back(sg.address);
            for (uint64_t i = 0; i < 12; ++i) {
                recipients.push_back(addr(500 + i));
                universe.push_back(recipients.back());
            }
            universe.push_back(addr(7));
            nonces.assign(signers.size(), 0);
        }

        std::vector<silkworm::Transaction> random_txs(std::mt19937_64& rng, size_t n) {
            std::vector<silkworm::Transaction> txs;
            for (size_t i = 0; i < n; ++i) {
                const size_t sg = rng() % signers.size();
                txs.push_back(transfer(signers[sg], nonces[sg]++, recipients[rng() % recipients.size()],
                                       1 + rng() % 1000));
            }
            return txs;
        }

        //! The same block on both: the root, the witness and the post-state must be the off run's.
        void run(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
            const auto parent = off.header(number);
            REQUIRE(parent == on.header(number));
            const auto probe = off.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
            REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
            const auto a = off.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
            INFO("off: " << a.validation_error);
            REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
            const auto b = on.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
            INFO("on: " << b.validation_error);
            REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
            ++number;
            CHECK(b.state_root == a.state_root);
            CHECK(on.witness(number) == off.witness(number));
            CHECK_FALSE(on.witness(number).empty());
            CHECK(on.state(universe) == off.state(universe));
            CHECK_FALSE(a.fa.valid);  // the flag off samples nothing
            CHECK(b.fa.valid);       // the window ran (the fake cgroup dir opened)
        }
    };

    RigPair pair{dir.string()};
    std::mt19937_64 rng{89};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i)
        fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.random_txs(rng, 9));
    pair.run({}, pair.random_txs(rng, 10));

    // The on pipeline's line carries the eight members, each once.
    const auto txs = pair.random_txs(rng, 10);
    const auto parent = pair.on.header(pair.number);
    const auto probe = pair.on.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.on.pipe, *pair.on.db, pair.on.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    REQUIRE(j.contains("fa"));
    for (const auto& k : {"rq_us", "rios", "rmib", "off_us_per_fault", "kib_per_fault", "steal", "scan", "psi_some_us",
                           "dev"}) {
        CAPTURE(k);
        CHECK(j["fa"].contains(k));
    }
    CHECK(j["fa"].size() == 9);
    for (const auto& k : {"r", "r_us", "w_mib", "flush", "ep"}) {
        CAPTURE(k);
        CHECK(j["fa"]["dev"].contains(k));
    }
    CHECK(j["fa"]["dev"].size() == 5);
    fs::remove_all(dir);
}

TEST_CASE("fa meter: a fallback block's window is the whole outer execute, its re-run included",
          "[node][pipeline][meter][fa]") {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("z6m_fa_fallback_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const char* name, const std::string& body) { std::ofstream{dir / name} << body; };
    put("memory.stat", "pgsteal 0\npgscan 0\n");
    put("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
    put("io.stat", "259:0 rbytes=0 wbytes=0 rios=0 wios=0\n");
    put("dev_stat", "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");

    TxPair pair{kAmple, /*with_pool=*/false};
    pair.cached.hooks.fa_dir = dir.string();          // the fake cgroup; opened once, by the first metered block
    pair.cached.hooks.fa_dev_stat = (dir / "dev_stat").string();  // the fake store device, read the same way
    std::mt19937_64 rng{101};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i)
        fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});  // block 2: the fake cgroup and device open here; no fallback
    // No reads in its window: no mean await, so the episode label is 0 (the r=0 guard).
    CHECK(pair.last.fa.dev);
    CHECK(pair.last.fa.dev_r == 0);
    CHECK(pair.last.fa.dev_r_us == 0);
    CHECK_FALSE(pair.last.fa.dev_ep);
    pair.cached.hooks.reuse_fallback_every = 3;  // block 3 falls back: its re-run runs inside the outer execute

    const auto txs = pair.random_txs(rng, 8);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    // A write from the first run, before its re-run: the outer window's start is the only
    // reading before it, so the block's delta must carry it -- a window restarted at the
    // re-run's start would miss it.
    std::atomic<bool> bumped{false};
    pair.cached.spec_run_probe = [&](uint32_t) {
        if (bumped.exchange(true)) return;
        put("memory.stat", "pgsteal 500\npgscan 700\n");
        // Four reads at 2 ms each (8 ms), 1 MiB written, two flushes taking 7 ms together: an episode.
        put("dev_stat", "4 0 64 8 2 0 2048 0 0 0 0 0 0 0 0 2 7\n");
    };
    const auto b = pair.cached.pipe->execute(make_tx_block(parent, {}, txs, probe.state_root));
    INFO("block " << parent.number + 1 << ": " << b.validation_error);
    REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(b.reuse_fallback);
    CHECK(bumped.load());
    CHECK(b.fa.valid);
    CHECK(b.fa.steal == 500);
    CHECK(b.fa.scan == 700);
    CHECK(b.fa.dev);
    CHECK(b.fa.dev_r == 4);
    CHECK(b.fa.dev_r_us == 2000);   // 8 ms x 1000 / 4 reads: over the 1500 us default
    CHECK(b.fa.dev_w_mib == 1);
    CHECK(b.fa.dev_flush == 3);     // 7 ms / 2 flushes
    CHECK(b.fa.dev_ep);
    fs::remove_all(dir);
}

TEST_CASE("poolsplit: the block's transactions and their spec-run figures split by the pool's warmed marks",
          "[node][pipeline][engine][pool][meter]") {
    // --log-detail (§1.7.5): the pipeline takes the pool's per-transaction warmed marks
    // and splits the block's transactions, and the runs' own faults and cold-read waits,
    // into the class the pool had pre-executed and the one it had not. The engine's line
    // prints the object only where the pool gave the marks.
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0};
    std::mt19937_64 rng{53};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines

    // Without marks there is no split to build: the pool's data is what the object exists on.
    const auto txs_a = pair.chained_txs(rng, 10);
    const auto parent = pair.plain.header(pair.number);
    const auto probe_a = pair.plain.pipe->execute(make_tx_block(parent, {}, txs_a, evmc::bytes32{}));
    REQUIRE(probe_a.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block_a = make_tx_block(parent, {}, txs_a, probe_a.state_root);
    const auto no_marks = pair.plain.pipe->execute(make_tx_block(parent, {}, txs_a, probe_a.state_root));
    INFO("no_marks: " << no_marks.validation_error);
    REQUIRE(no_marks.status == BlockPipeline::Outcome::Status::kValid);
    CHECK_FALSE(no_marks.poolsplit.valid);

    // With them: the marks are the pool's own stamp -- an entry pre-executed on this head
    // (warmed_at == head) is what it marks -- and the counts they give are a pattern no
    // half-split passes by accident.
    const auto txs_b = pair.chained_txs(rng, 10);
    const auto parent_b = pair.plain.header(parent.number + 1);
    const auto probe_b = pair.plain.pipe->execute(make_tx_block(parent_b, {}, txs_b, evmc::bytes32{}));
    REQUIRE(probe_b.status == BlockPipeline::Outcome::Status::kInvalid);
    TxPool& pool = *pair.plain.pool;  // the rig the block runs on: its state is what the pool validates against
    std::vector<TxPool::Submission> subs;
    for (const auto& tx : txs_b) {
        Bytes raw;
        silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
        subs.push_back(TxPool::Submission{std::move(raw), std::nullopt, 0});
    }
    REQUIRE(pool.add(subs) == txs_b.size());
    const uint64_t head = pair.plain.pipe->head().number;
    auto entry = pool.to_warm(head, txs_b.size());  // every sender chain fits in a round this size
    REQUIRE(entry.size() == txs_b.size());
    entry.resize(4);  // four warmed, six not: a split no half-count passes by accident
    pool.mark_warmed(entry, head);
    std::vector<evmc::bytes32> hashes;
    for (const auto& tx : txs_b) hashes.push_back(tx.hash());
    std::vector<evmc::bytes32> warmed, hits;
    std::vector<uint8_t> stamped, marks;
    REQUIRE(pool.stamp_hashes(hashes, head, &warmed, &hits, &stamped, &marks) == txs_b.size());
    REQUIRE(marks.size() == txs_b.size());
    size_t warm = 0;
    for (const uint8_t m : marks) warm += m != 0;
    CHECK(warm == 4);
    silkworm::Block stamp_blk;
    stamp_blk.transactions = txs_b;
    std::vector<evmc::bytes32> warmed_b, hits_b;
    std::vector<uint8_t> stamped_b, marks_b;
    REQUIRE(pool.stamp_block(stamp_blk, head, &warmed_b, &hits_b, &stamped_b, &marks_b) == txs_b.size());
    CHECK(marks_b == marks);  // the same pool, the same head: both stamps mark the same transactions
    const auto out = pair.plain.pipe->execute(make_tx_block(parent_b, {}, txs_b, probe_b.state_root), nullptr, false,
                                              nullptr, &marks);
    INFO("out: " << out.validation_error);
    REQUIRE(out.status == BlockPipeline::Outcome::Status::kValid);
    REQUIRE(out.poolsplit.valid);
    CHECK(out.poolsplit.pool_n == warm);
    CHECK(out.poolsplit.np_n == txs_b.size() - warm);
    CHECK(out.poolsplit.pool_n + out.poolsplit.np_n == txs_b.size());
    // *_ran: the slots of the class a worker actually ran (meas.wall_ns != 0), so never
    // more than the class holds, and at least one where the serial pass found a capture.
    CHECK(out.poolsplit.pool_ran <= out.poolsplit.pool_n);
    CHECK(out.poolsplit.np_ran <= out.poolsplit.np_n);
    CHECK(out.poolsplit.pool_ran + out.poolsplit.np_ran <= txs_b.size());
    if (out.reuse_ready > 0) CHECK(out.poolsplit.pool_ran + out.poolsplit.np_ran >= 1);
    // The faults and the waits are sums over the class's runs (0 in a test is legal);
    // what those runs waited is inside the block's own cold reads, all threads' included.
    const uint64_t cold =
        out.coldmiss.acc.ns_us + out.coldmiss.slot.ns_us + out.coldmiss.code.ns_us + out.coldmiss.node.ns_us;
    CHECK(out.poolsplit.pool_cold_us + out.poolsplit.np_cold_us <= cold);

    // The line: pool data (an empty pool, so every mark is 0) puts the object there with
    // eight figures whose counts are the block's transactions. The engine stamps its own
    // marks from the pool -- the vectors above are only the pipeline's input.
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    api.set_txpool(pair.cached.pool.get());
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block_a).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    REQUIRE(j.contains("poolsplit"));
    const auto& ps = j["poolsplit"];
    for (const auto& k : {"pool_n", "pool_ran", "pool_mf", "pool_cold_us", "np_n", "np_ran", "np_mf", "np_cold_us",
                          "pool_db_n", "np_db_n"}) {
        CAPTURE(k);
        REQUIRE(ps.contains(k));
        CHECK(ps[k].is_number());
    }
    REQUIRE(j.contains("poolfill"));
    for (const auto& t : {"acc", "slot", "code"}) {
        CAPTURE(t);
        REQUIRE(j["poolfill"].contains(t));
        for (const auto& k : {"land", "drop", "kept", "rej", "held", "hit"}) {
            CAPTURE(k);
            CHECK(j["poolfill"][t][k].is_number());
        }
    }
    CHECK(ps["pool_n"].get<uint64_t>() + ps["np_n"].get<uint64_t>() == j["txs"].get<uint64_t>());
    CHECK(ps["pool_ran"].get<uint64_t>() <= ps["pool_n"].get<uint64_t>());
    CHECK(ps["np_ran"].get<uint64_t>() <= ps["np_n"].get<uint64_t>());

    // Without a ReuseTable the run figures have nowhere to come from: the object is not
    // published with zeros in their place (reuse off here, Amsterdam and no speculation
    // the same way), marks of the right size and all.
    TxPair noreuse{0, /*with_pool=*/false, /*cached_fallback_every=*/0, /*respec=*/false, /*reuse_mode=*/0};
    std::vector<silkworm::Withdrawal> fund_n;
    for (size_t i = 0; i < noreuse.signers.size(); ++i)
        fund_n.push_back({i, 1000 + i, noreuse.signers[i].address, 1'000'000'000});
    noreuse.run(fund_n, {});
    const auto txs_n = noreuse.chained_txs(rng, 6);
    const auto parent_n = noreuse.plain.header(noreuse.number);
    const auto probe_n = noreuse.cached.pipe->execute(make_tx_block(parent_n, {}, txs_n, evmc::bytes32{}));
    REQUIRE(probe_n.status == BlockPipeline::Outcome::Status::kInvalid);
    const std::vector<uint8_t> marks_n(txs_n.size(), 1);
    const auto no_table =
        noreuse.cached.pipe->execute(make_tx_block(parent_n, {}, txs_n, probe_n.state_root), nullptr, false, nullptr,
                                     &marks_n);
    INFO("no_table: " << no_table.validation_error);
    REQUIRE(no_table.status == BlockPipeline::Outcome::Status::kValid);
    CHECK_FALSE(no_table.poolsplit.valid);
}

TEST_CASE("The VALID line of engine_newPayload carries the re-speculation's figures between the warming's and the serial pass's meter",
          "[node][respec][pipeline][engine][meter]") {
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true};
    std::mt19937_64 rng{17};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines

    const auto txs = pair.chained_txs(rng, 10);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    auto keys_of = [](const nlohmann::ordered_json& o) {
        std::vector<std::string> keys;
        for (auto it = o.begin(); it != o.end(); ++it) keys.push_back(it.key());
        return keys;
    };
    const auto top = keys_of(j);
    CHECK(top[top.size() - 3] == "us");
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");
    const auto parts = keys_of(j["us"]["parts"]);
    // After the speculative warming's figures, in this order, and nothing but the serial pass's meter after them.
    const std::vector<std::string> respec{"respec_mode",   "respec_predicted", "respec_queued",    "respec_run",
                                          "respec_held",     "respec_failed",    "respec_missed",    "respec_false",
                                          "respec_stolen",   "respec_late",      "respec_fed",       "respec_dead",
                                          "respec_unmodelled", "respec_gas_out", "respec_gas_in", "respec_heavy",
                                          "respec_stop_us",
                                          "respec_map_us",   "respec_begin_us",  "respec_wait_us",   "respec_check_us",
                                          "respec_grace_n",
                                          "respec_grace_claimed", "respec_grace_us", "respec_late_txs",
                                          "respec_late_queued", "respec_late_us"};
    const auto peak = std::find(parts.begin(), parts.end(), "warm_wr_mf");  // the last of the warming's (--warm-reads)
    REQUIRE(peak != parts.end());
    REQUIRE(parts.end() - peak > static_cast<std::ptrdiff_t>(respec.size()) + 1);
    CHECK(std::vector<std::string>(std::next(peak), std::next(peak, 1 + static_cast<std::ptrdiff_t>(respec.size()))) == respec);
    const auto first_ser = std::find_if(parts.begin(), parts.end(), [](const std::string& k) { return k.starts_with("ser_"); });
    REQUIRE(first_ser != parts.end());
    CHECK(first_ser == std::next(peak, 1 + static_cast<std::ptrdiff_t>(respec.size())));
    CHECK(*first_ser == "ser_block");
    CHECK(parts.back() == "ser_nocap_top");  // plan 6 idea 0's top-nocap rows close the meter
    for (const auto& k : parts) CHECK(std::count(parts.begin(), parts.end(), k) == 1);
    const auto& p = j["us"]["parts"];
    for (const auto& k : respec) CHECK(p[k].is_number_unsigned());
    // ...and what they say.
    CHECK(p["respec_mode"] == 1);
    CHECK(p["respec_queued"].get<uint64_t>() <= p["respec_predicted"].get<uint64_t>());
    CHECK(p["respec_run"].get<uint64_t>() <= p["respec_queued"].get<uint64_t>());
    CHECK(p["respec_held"].get<uint64_t>() + p["respec_failed"].get<uint64_t>() <= p["respec_run"].get<uint64_t>());
    CHECK(p["respec_held"].get<uint64_t>() <= j["reuse"]["valid"].get<uint64_t>());
    // A queued transaction is run by a thread or taken from the queue by the serial pass, not both.
    CHECK(p["respec_stolen"].get<uint64_t>() + p["respec_run"].get<uint64_t>() <= p["respec_queued"].get<uint64_t>());
    CHECK(p["respec_map_us"].get<uint64_t>() > 0);
    CHECK_FALSE(p.contains("respec_sw"));  // --sweep-meter off (the default): the split is not on the line
    CHECK(p["ser_reexec_n"] == j["reuse"]["conflict"]);  // a second capture that held is no re-execution
    CHECK(p["ser_nocap_n"].get<uint64_t>() + j["reuse"]["ready"].get<uint64_t>() == txs.size());
}

TEST_CASE("--sweep-meter: the plan sweep's split is on the VALID line and inside the plan's wall",
          "[node][respec][pipeline][engine][meter]") {
    TxPair pair{kAmple, /*with_pool=*/false, /*fallback_every=*/0, /*respec=*/true, /*reuse_mode=*/2,
                 /*respec_delay_us=*/0, BlockPipeline::Config{}.parallel_account_fold, /*respec_rounds=*/2,
                 /*witness_defer=*/0, /*log_detail=*/true,
                 [](BlockPipeline::Config& c) { c.sweep_meter = true; }};
    std::mt19937_64 rng{17};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    pair.run(fund, {});
    pair.run({}, pair.chained_txs(rng, 9));  // warms the pipelines
    const auto txs = pair.chained_txs(rng, 10);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);
    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    const auto& p = j["us"]["parts"];
    CHECK(p["respec_sw"] == 1);
    const uint64_t split = p["respec_sw_pred_us"].get<uint64_t>() + p["respec_sw_add_us"].get<uint64_t>() +
                           p["respec_sw_deps_us"].get<uint64_t>() + p["respec_sw_jobs_us"].get<uint64_t>();
    // The four are spans of the sweep's wall, each floored to us and the wall once: at most +4.
    CHECK(split <= p["respec_map_us"].get<uint64_t>() + 4);
    CHECK(p["respec_sw_pred_us"].get<uint64_t>() + p["respec_sw_add_us"].get<uint64_t>() > 0);  // the block's ten txs
}

// ---- the account fold on workers and the witness's first half beside the fold -----------------------------------------

namespace {

//! The node's --parallel-folds, a number the pipeline reads at every block, for the length of a test.
struct FoldThreads {
    explicit FoldThreads(unsigned n) : old{zilkworm::host::parallel_folds_setting().exchange(n)} {}
    ~FoldThreads() { zilkworm::host::parallel_folds_setting().store(old); }
    FoldThreads(const FoldThreads&) = delete;
    FoldThreads& operator=(const FoldThreads&) = delete;
    unsigned old;
};


std::vector<silkworm::Withdrawal> fund_all(const TxPair& pair) {
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < pair.signers.size(); ++i) fund.push_back({i, 1000 + i, pair.signers[i].address, 1'000'000'000});
    return fund;
}

}  // namespace

TEST_CASE("the coldmiss histogram counts the serial side once", "[node][pipeline][meter]") {
    // The serial backend's histogram is cumulative and joins once, after the check: the
    // acc/slot/code figures are the exec stretch's misses plus the check's own. A
    // one-transfer block gives the check nothing to read -- the transfer folds no storage
    // and the fold's accounts are the ones the exec stretch already pulled -- and one
    // transaction is under the speculative pass's floor, so the serial backend is the
    // block's only account reader. A second join at the exec stretch's end would double it.
    const FoldThreads fold_threads{0};
    TxRig rig{"coldmiss-once", kAmple, /*with_pool=*/false, /*node_cache=*/false, /*serial_meter=*/false,
              0, /*respec=*/false, /*reuse_mode=*/0, 0, /*acct_fold=*/false, 2, 0,
              /*root_writes_only=*/false, /*log_detail=*/true,
              [](BlockPipeline::Config& pc) { pc.prewarm_threads = 1; }};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 2; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    const auto run_valid = [&](std::vector<silkworm::Withdrawal> w, std::vector<silkworm::Transaction> txs) {
        const auto parent = rig.header(rig.pipe->head().number);
        const auto probe = rig.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        rig.pipe->invalidate_flat_cache();  // the measured run must miss: the probe's reads warmed the cache
        rig.pipe->ancestor_cache_for_test().clear();
        const auto o = rig.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        return o;
    };
    run_valid(fund, {});
    const auto o = run_valid({}, {transfer(signers[0], 0, addr(900), 1)});
    REQUIRE(o.db_accounts >= 2);  // the sender and the absent recipient: the pin is not vacuous
    CHECK(o.coldmiss.acc.n == o.db_accounts);
    CHECK(o.coldmiss.slot.n == o.db_slots);
    CHECK(o.coldmiss.code.n == o.db_codes);
}

TEST_CASE("flat_miss_absent counts the serial misses that found no row", "[node][pipeline][meter]") {
    // The same one-transfer block: the recipient's account read is a miss that finds no
    // row, the sender's a miss that finds one. The serial backend is the block's only
    // metered account reader (no spec pass, the fold on the engine thread, the check reads
    // nothing), so the engine share is the total and the awaited and other shares are 0 --
    // and the engine share is the absent reads of db_accounts, not all of them.
    const FoldThreads fold_threads{0};
    TxRig rig{"flatmiss-absent", kAmple, /*with_pool=*/false, /*node_cache=*/false, /*serial_meter=*/false,
              0, /*respec=*/false, /*reuse_mode=*/0, 0, /*acct_fold=*/false, 2, 0,
              /*root_writes_only=*/false, /*log_detail=*/true,
              [](BlockPipeline::Config& pc) { pc.prewarm_threads = 1; }};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 2; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    const auto run_valid = [&](std::vector<silkworm::Withdrawal> w, std::vector<silkworm::Transaction> txs) {
        const auto parent = rig.header(rig.pipe->head().number);
        const auto probe = rig.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        rig.pipe->invalidate_flat_cache();  // the measured run must miss: the probe's reads warmed the cache
        rig.pipe->ancestor_cache_for_test().clear();
        const auto o = rig.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        return o;
    };
    run_valid(fund, {});
    const auto o = run_valid({}, {transfer(signers[0], 0, addr(900), 1)});
    REQUIRE(o.flat_miss_absent.valid);
    CHECK(o.flat_miss_absent.acc.engine >= 1);  // the absent recipient: the fail-before's line
    CHECK(o.flat_miss_absent.acc.engine == o.flat_miss_absent.acc.total);
    CHECK(o.flat_miss_absent.acc.awaited == 0);
    CHECK(o.flat_miss_absent.acc.other == 0);
    CHECK(o.flat_miss_absent.acc.engine <= o.db_accounts);
    CHECK(o.flat_miss_absent.slot.total == 0);  // a transfer reads no storage
    CHECK(o.flat_miss_absent.slot.engine == 0);
}

TEST_CASE("BlockPipeline with the account fold on workers: the same blocks, the same bytes",
          "[node][flatcache][pipeline][account-fold]") {
    // The fold on and off; every block is run on a plain pipeline too, and PairRun compares the state
    // root, the witness bytes (the MFBD), the stored witness, the accounts and the header.
    const bool mode = GENERATE(false, true);
    CAPTURE(mode);
    const FoldThreads fold_threads{4};
    TxPair pair{kAmple, /*with_pool=*/false, /*cached_fallback_every=*/0, 0, 2, 0, mode};
    std::mt19937_64 rng{7};
    pair.run(fund_all(pair), {});
    // The funding block meets an empty trie: no branch root to split.
    CHECK(pair.last.us.acct_fold_mode == (mode ? 2u : 0u));
    CHECK(pair.last.us.acct_fold_parts == 0);
    uint32_t split = 0;
    for (int blk = 0; blk < 8; ++blk) {
        pair.run({}, pair.random_txs(rng, 5 + rng() % 8));
        const auto& us = pair.last.us;
        INFO("block " << pair.number);
        if (mode) {
            CHECK(us.acct_fold_mode == 1u);
            CHECK(us.acct_fold_parts >= 1u);
            CHECK(us.acct_fold_parts <= 16u);
            ++split;
        } else {
            CHECK(us.acct_fold_mode == 0u);
            CHECK(us.acct_fold_parts == 0u);
        }
    }
    CHECK(split == (mode ? 8u : 0u));
}

TEST_CASE("BlockPipeline: with no --parallel-folds the account fold has no workers and says so",
          "[node][flatcache][pipeline][account-fold]") {
    const FoldThreads fold_threads{0};
    TxPair pair{kAmple, false, 0, 0, 2, 0, /*acct_fold=*/true};
    std::mt19937_64 rng{9};
    pair.run(fund_all(pair), {});
    for (int blk = 0; blk < 3; ++blk) {
        pair.run({}, pair.random_txs(rng, 6));
        CHECK(pair.last.us.acct_fold_mode == 2u);  // on, and it ran on the engine thread
        CHECK(pair.last.us.acct_fold_parts == 0u);
    }
}

TEST_CASE("BlockPipeline: the account fold across a fall-back, an invalid block and a failed re-run",
          "[node][flatcache][pipeline][account-fold]") {
    const FoldThreads fold_threads{4};
    // The funding block is 2 and the block that falls back 3 (TestHooks::reuse_fallback_every 3): the re-run has to find
    // the recorder as the first run left it.
    TxPair pair{kAmple, false, /*cached_fallback_every=*/3, 0, 2, 0, /*acct_fold=*/true};
    std::mt19937_64 rng{10};
    pair.run(fund_all(pair), {});
    for (int blk = 0; blk < 4; ++blk) {
        const auto txs = pair.random_txs(rng, 5 + rng() % 6);
        const auto parent = pair.plain.header(pair.number);
        const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto block_number = parent.number + 1;
        INFO("block " << block_number);
        // An invalid block first, on the cached pipeline: the answer is INVALID and its helper is gone with it.
        const auto bad = pair.cached.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
        CHECK(bad.status == BlockPipeline::Outcome::Status::kInvalid);
        CHECK(bad.validation_error == "state root mismatch");
        const auto a = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        const auto b = pair.cached.pipe->execute(make_tx_block(parent, {}, txs, probe.state_root));
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        CHECK(b.reuse_fallback == (block_number % 3 == 0));
        CHECK(b.state_root == a.state_root);
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(pair.cached.witness(block_number) == pair.plain.witness(block_number));
        CHECK_FALSE(pair.cached.witness(block_number).empty());
        CHECK(pair.cached.state(pair.universe) == pair.plain.state(pair.universe));
        // The re-run of a block that fell back folds one after another, whatever the flag says.
        if (b.reuse_fallback) {
            CHECK(b.us.acct_fold_mode == 2u);
            CHECK(b.us.acct_fold_parts == 0u);
        } else {
            CHECK(b.us.acct_fold_mode == 1u);
        }
        ++pair.number;
    }
}

//! Runs the block on the cached pipeline of `pair` with a root that is right or wrong, and counts the re-run lines it printed.
size_t count_reruns(const std::string& log) {
    size_t n = 0;
    for (size_t at = 0; (at = log.find("\"reuse_fallback\"", at)) != std::string::npos; ++at) ++n;
    return n;
}

// A wrong account fold on the workers, with the flat, ancestor and capture nets off: the block is re-run once, never an error.
TEST_CASE("BlockPipeline: a wrong account fold on the workers re-runs the block once, never an error",
          "[node][flatcache][pipeline][account-fold]") {
    const FoldThreads fold_threads{4};
    TxPair pair{0, false, 0, 0, /*reuse_mode=*/1, 0, /*acct_fold=*/true, 2, 0, true,
                [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; }};
    std::mt19937_64 rng{12};
    pair.run(fund_all(pair), {});
    pair.run({}, pair.random_txs(rng, 6));
    const auto txs = pair.random_txs(rng, 8);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    pair.cached.hooks.account_fold_wrong_root = true;
    CoutCapture cap;
    const auto b = pair.cached.pipe->execute(make_tx_block(parent, {}, txs, probe.state_root));
    const auto log = cap.text();
    INFO("validation_error: " << b.validation_error);
    CHECK(b.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(b.reuse_fallback);
    CHECK(count_reruns(log) == 1);
}

// The verdict's refold of a root-writes-only block: a fault or the header's root in it is our data's fault, never INVALID.
TEST_CASE("BlockPipeline root-writes-only: the verdict's refold finding a fault or the header's root is an internal error",
          "[node][flatcache][pipeline][root-writes-only][refold]") {
    const FoldThreads fold_threads{0};
    const int seam = GENERATE(0, 1, 2);
    CAPTURE(seam);
    TxRig rig{"refold_seam", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true,
              [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; }};
    const Signer from{41};
    uint64_t number = 1;
    std::vector<silkworm::Withdrawal> fund{{0, 1, from.address, 100'000'000}};
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used, uint8_t s) {
        const auto parent = rig.header(number);
        rig.hooks.verdict_refold_seam = 0;
        const auto probe = rig.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        rig.hooks.verdict_refold_seam = s;
        auto b = rig.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(rig.pipe->sync());
        return b;
    };
    REQUIRE(run(fund, {}, {}, 0).status == BlockPipeline::Outcome::Status::kValid);
    ++number;
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = 0;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 21'000;
    tx.to = addr(900);
    tx.value = 7;
    from.sign(tx);
    const auto b = run({}, {tx}, {21'000}, static_cast<uint8_t>(seam));
    INFO("validation_error: " << b.validation_error);
    CHECK(b.us.rwo == 1);  // the block ran the root-writes-only check
    if (seam == 0) {
        CHECK(b.status == BlockPipeline::Outcome::Status::kValid);
    } else {
        CHECK(b.status == BlockPipeline::Outcome::Status::kInternalError);
        CHECK(b.internal == (seam == 1 ? Error::kRootMismatch : Error::kTrieNodeMissing));
    }
}

// --code-readahead: the contract's body crosses a page, so the call reads it from the store as one
// advised range instead of serial 4 KiB faults. The answers, the roots, the witnesses and the state
// must be the ones the flag-off run gives.
TEST_CASE("BlockPipeline with --code-readahead on answers and commits as it does off", "[node][pipeline][code]") {
    // The contract's runtime, past a page: PUSH0 POP pairs (no stack change, gas 4 a pair) and a STOP.
    constexpr size_t kRuntimePairs = 2100;
    Bytes runtime;
    runtime.reserve(2 * kRuntimePairs + 1);
    for (size_t i = 0; i < kRuntimePairs; ++i) {
        runtime.push_back(0x5f);  // PUSH0
        runtime.push_back(0x50);  // POP
    }
    runtime.push_back(0x00);  // STOP
    // Its init code, kInit's idiom: a prologue that CODECOPYs the runtime out of itself and returns it (the
    // create's output is the code the account gets), then the runtime's bytes as data.
    Bytes init;
    auto push2 = [](Bytes& b, uint16_t v) {
        b.push_back(0x61);  // PUSH2
        b.push_back(static_cast<uint8_t>(v >> 8));
        b.push_back(static_cast<uint8_t>(v & 0xff));
    };
    const uint16_t off = 15;  // the prologue's own length: 3 + 3 + 1 + 1 + 3 + 3 + 1
    push2(init, static_cast<uint16_t>(runtime.size()));  // CODECOPY's size
    push2(init, off);                                    // CODECOPY's offset (into this code)
    init.push_back(0x5f);                                // CODECOPY's destOffset
    init.push_back(0x39);                                // CODECOPY
    push2(init, static_cast<uint16_t>(runtime.size()));  // RETURN's size
    push2(init, 0);                                      // RETURN's offset
    init.push_back(0xf3);                                // RETURN
    REQUIRE(init.size() == off);
    init += runtime;
    struct Pair {
        TxRig off, on;
        Pair()
            : off{"code_ra_off", 0, false, false},
              on{"code_ra_on", 0, false, false, true, 0, false, 2, 0,
                 BlockPipeline::Config{}.parallel_account_fold, 2, 0, false, true,
                 [](BlockPipeline::Config& pc) { pc.code_readahead = true; }} {}
    } rig;
    const Signer creator{61}, caller{62};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    const std::vector<evmc::address> universe{contract, creator.address, caller.address, addr(7)};
    // Gas limits over the 4 KiB init code's intrinsic gas, and over the runtime's own on the call. The legacy
    // code deposit costs 200 gas a byte at the create: 4,201 bytes are 840,200 on top of the intrinsic.
    auto create_tx_big = [&](const Signer& from, uint64_t nonce) {
        auto tx = tx_base(nonce, 1'200'000);
        tx.set_data(init);
        from.sign(tx);
        return tx;
    };
    auto call_tx_big = [&](const Signer& from, uint64_t nonce, const evmc::address& to) {
        auto tx = tx_base(nonce, 200'000);
        tx.to = to;
        Bytes d(32, 0);
        d[31] = 1;
        tx.set_data(std::move(d));
        from.sign(tx);
        return tx;
    };
    // The gas each transaction uses, from a run of the block on a read backend (front_overlap_test's
    // seal): a create of a 4 KiB body pays EIP-2028/EIP-3860/deposit costs no hand constant predicts.
    auto sealed_used = [&](const silkworm::BlockHeader& parent, const std::vector<silkworm::Withdrawal>& w,
                           const std::vector<silkworm::Transaction>& txs) {
        std::vector<uint64_t> used;
        auto rt = rig.off.db->begin_read();
        REQUIRE(rt.has_value());
        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(st.sanitize());
        DbHostBackend backend{*rig.off.db, *rt};
        WitnessRecorder rec;
        st.attach_host(backend, rec);
        st.insert_header(parent);
        silkworm::Block b = make_tx_block(parent, w, txs, evmc::bytes32{});
        // The intrinsic gas counts the calldata's non-zero bytes, which the pipeline's pre-validation caches
        // on each transaction (set_data leaves it 0); execute_block takes it as given.
        for (auto& tx : b.transactions) {
            size_t non_zero = 0;
            for (const uint8_t byte : tx.data) non_zero += byte != 0;
            tx.set_data_non_zero_bytes(non_zero);
        }
        const auto rules = silkworm::protocol::rule_set_factory(rig.off.chain);
        REQUIRE(rules != nullptr);
        silkworm::ExecutionProcessor proc{b, *rules, st, rig.off.chain};
        std::vector<silkworm::Receipt> receipts;
        (void)proc.execute_block(receipts);
        uint64_t prev = 0;
        size_t i = 0;
        for (const auto& r : receipts) {
            INFO("sealed block " << parent.number + 1 << " tx " << i << " data " << b.transactions[i].data.size()
                 << " to " << b.transactions[i].to.has_value());
            REQUIRE(r.success);
            ++i;
            used.push_back(r.cumulative_gas_used - prev);
            prev = r.cumulative_gas_used;
        }
        rt->abort();
        return used;
    };
    uint64_t number = 1;
    BlockPipeline::Outcome last_off, last_on;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs) {
        const auto parent = rig.off.header(number);
        REQUIRE(parent == rig.on.header(number));
        const auto used = sealed_used(parent, w, txs);
        REQUIRE(used.size() == txs.size());
        INFO("block " << number + 1 << " gas " << (used.empty() ? 0 : used[0]));
        const auto probe = rig.off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        last_off = rig.off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("off: " << last_off.validation_error);
        REQUIRE(last_off.status == BlockPipeline::Outcome::Status::kValid);
        last_on = rig.on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("on: " << last_on.validation_error);
        REQUIRE(last_on.status == BlockPipeline::Outcome::Status::kValid);
        ++number;
        CHECK(last_on.state_root == last_off.state_root);
        CHECK(rig.on.header(number) == rig.off.header(number));
        CHECK(rig.on.witness(number) == rig.off.witness(number));
        CHECK(rig.on.state(universe) == rig.off.state(universe));
    };
    const std::vector<silkworm::Withdrawal> fund{{0, 1, creator.address, 100'000'000},
                                                {1, 1, caller.address, 100'000'000}};
    run(fund, {});
    run({}, {create_tx_big(creator, 0)});
    {
        // The store holds the runtime the create deposited, over several pages, for the call to read.
        auto rt = rig.on.db->begin_read();
        REQUIRE(rt.has_value());
        const auto row = rig.on.db->get_account(*rt, contract);
        REQUIRE(row.has_value());
        const auto ours = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{runtime}));
        const auto held = rig.on.db->get_code(*rt, row->code_hash);
        INFO("account hash is ours " << (row->code_hash == ours) << ", stored body "
             << (held ? static_cast<long>(held->size()) : -1L) << " bytes, ours " << runtime.size());
        CHECK(row->code_hash == ours);
        CHECK(held.has_value());
        CHECK(Bytes{held->data(), held->size()} == runtime);
    }
    // The call's body is read from the store: on, one advice over its pages; off, none.
    run({}, {call_tx_big(caller, 0, contract)});
    CHECK(last_off.us.code_ra_n == 0);
    CHECK(last_off.us.code_ra_pages == 0);
    CHECK(last_on.us.code_ra_n > 0);
    CHECK(last_on.us.code_ra_pages >= 2);
    CHECK_FALSE(last_off.code_ra_arm.has_value());  // the flag off: no arm on the line
    CHECK(last_on.code_ra_arm == std::optional<bool>{true});
}

// --early-storage-fold: same root, header, witness, state and access list as with the flag off; `first_write` makes every later write unpredicted.
TEST_CASE("BlockPipeline with --early-storage-fold: the same blocks end as they do with the flag off",
          "[node][flatcache][pipeline][early-fold]") {
    const bool first_write = GENERATE(false, true);
    const uint8_t defer_mode = GENERATE(uint8_t{1}, uint8_t{2});
    CAPTURE(first_write, defer_mode);
    const FoldThreads fold_threads{4};
    constexpr uint64_t kTransferGas = 21'000;
    const Signer creators[]{Signer{21}, Signer{22}, Signer{23}};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}};
    evmc::address contracts[3];
    for (size_t i = 0; i < 3; ++i) contracts[i] = silkworm::create_address(creators[i].address, 0);

    struct Pair {
        TxRig off, on;
        explicit Pair(uint8_t defer_mode, bool first_write)
            : off{"early_off", kAmple, false, true, true, 0, false, 2, 0, true, 2, defer_mode, /*root_writes_only=*/true,
                  true},
              on{"early_on", kAmple, false, true, true, 0, false, 2, 0, true, 2, defer_mode, /*root_writes_only=*/true,
                 true, [](BlockPipeline::Config& pc) { pc.early_storage_fold = true; }} {
            on.hooks.early_fold_first_write = first_write;
            on.hooks.early_fold_settle = true;  // the check finds every fold done
        }
    } rig{defer_mode, first_write};

    uint64_t caller_nonce[4]{};
    // A fresh slot of contract `c`: every set costs the same.
    auto set_slot = [&](size_t who, size_t c, uint8_t slot) {
        return call_tx(callers[who], caller_nonce[who]++, contracts[c], slot);
    };

    std::vector<evmc::address> universe{contracts[0], contracts[1], contracts[2], addr(7)};
    for (const auto& s : creators) universe.push_back(s.address);
    for (const auto& s : callers) universe.push_back(s.address);
    uint64_t number = 1;
    BlockPipeline::Outcome last_on;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = rig.off.header(number);
        REQUIRE(parent == rig.on.header(number));
        const auto probe = rig.off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        // A block that names another root is INVALID on the early pipeline too; its re-run starts no folds.
        const auto bad = rig.on.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(bad.status == BlockPipeline::Outcome::Status::kInvalid);
        CHECK(bad.validation_error == "state root mismatch");
        const auto a = rig.off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        const auto b = rig.on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(rig.on.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(rig.on.header(number) == rig.off.header(number));
        CHECK(rig.on.witness(number) == rig.off.witness(number));
        CHECK_FALSE(rig.on.witness(number).empty());
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(rig.on.state(universe) == rig.off.state(universe));
        {
            auto rt = rig.on.db->begin_read();
            auto rt2 = rig.off.db->begin_read();
            REQUIRE(rt.has_value());
            REQUIRE(rt2.has_value());
            const auto bal_on = rig.on.db->get_bal(*rt, number);
            const auto bal_off = rig.off.db->get_bal(*rt2, number);
            REQUIRE(bal_on.has_value());
            REQUIRE(bal_off.has_value());
            CHECK(*bal_on == *bal_off);
        }
        // Off: no trace. On: every fold started is accounted for.
        CHECK(a.us.early_fold_mode == 0);
        CHECK(a.us.early_fold_started == 0);
        INFO("fallback " << b.reuse_fallback << " reuse_used " << b.reuse_used << " ready " << b.reuse_ready << " applied "
                         << b.reuse_applied << " txs " << txs.size());
        // A block of fewer than four txs is not speculated: no captures, mode 2.
        if (txs.size() >= 4) CHECK(b.us.early_fold_mode == 1);
        CHECK(b.us.early_fold_mode != 0);
        CHECK(b.us.early_fold_used + b.us.early_fold_redone == b.us.early_fold_started);
        CHECK(b.us.early_fold_late <= b.us.early_fold_redone);
        last_on = b;
    };

    // Fund the senders; make three contracts.
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    for (const auto& s : creators) fund.push_back({wi++, 1, s.address, 100'000'000});
    for (const auto& s : callers) fund.push_back({wi++, 1, s.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creators[0], 0, kInit), create_tx(creators[1], 0, kInit), create_tx(creators[2], 0, kInit)},
        {kCreateGas, kCreateGas, kCreateGas});
    CHECK(last_on.us.early_fold_started == 0);  // creations give code: no early fold

    // Contract 0 is written by txs 0, 2, 6; contract 1 by 1, 4, 7; contract 2 by 3, 5.
    run({},
        {set_slot(0, 0, 1), set_slot(1, 1, 1), set_slot(2, 0, 2), set_slot(3, 2, 1), set_slot(0, 1, 2), set_slot(1, 2, 2),
         set_slot(2, 0, 3), set_slot(3, 1, 3)},
        std::vector<uint64_t>(8, kSetGas));
    if (first_write) {
        // Each fold starts at the first write; the next voids it.
        CHECK(last_on.us.early_fold_started == 3);
        CHECK(last_on.us.early_fold_late == 3);
        CHECK(last_on.us.early_fold_used == 0);
        CHECK(last_on.us.early_fold_redone == 3);
        CHECK(last_on.us.early_fold_pf_skip == 0);  // voided folds: the prefetch warms their slots
    } else {
        // Each starts at its last write; the check takes all three.
        CHECK(last_on.us.early_fold_started == 3);
        CHECK(last_on.us.early_fold_late == 0);
        CHECK(last_on.us.early_fold_used == 3);
        CHECK(last_on.us.early_fold_redone == 0);
        CHECK(last_on.us.early_fold_work_us > 0);
        CHECK(last_on.us.early_fold_pf_skip == 8);  // the eight slots written: their folds read the paths already
    }

    // Tries that hold storage now; a transfer among the calls; an account written once.
    run({},
        {set_slot(0, 0, 4), set_slot(1, 1, 4), set_slot(2, 0, 5), set_slot(3, 2, 3), set_slot(0, 1, 5), set_slot(1, 2, 4)},
        std::vector<uint64_t>(6, kSetGas));
    CHECK(last_on.us.early_fold_started == 3);
    CHECK(last_on.us.early_fold_used + last_on.us.early_fold_redone == 3);
    {
        auto tr = tx_base(caller_nonce[2]++, 21'000);
        tr.to = addr(900);
        tr.value = 7;
        callers[2].sign(tr);
        run({}, {set_slot(3, 0, 6), std::move(tr), set_slot(0, 2, 5), set_slot(1, 1, 6)},
            {kSetGas, kTransferGas, kSetGas, kSetGas});
        CHECK(last_on.us.early_fold_started == 3);
    }
}

// A wrong early fold with the flat, ancestor and capture nets off: the block is re-run, never answered INVALID.
TEST_CASE("BlockPipeline with --early-storage-fold: a wrong early fold re-runs the block, never INVALID",
          "[node][flatcache][pipeline][early-fold]") {
    const FoldThreads fold_threads{4};
    const Bytes kRuntime{0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
    Bytes kInit{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    kInit += kRuntime;
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune_off = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; };
    // flat cache off, shadow captures (none applied), no ancestor cache: no net but the early one.
    TxRig off{"early_wr_off", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true, tune_off};
    TxRig on{"early_wr_on", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) { tune_off(pc); pc.early_storage_fold = true; }};
    auto tx_base = [](uint64_t nonce, uint64_t gas) {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = nonce;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = gas;
        return tx;
    };
    on.hooks.early_fold_settle = true;  // the check finds every fold done
    uint64_t number = 1;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used, bool wrong) {
        const auto parent = off.header(number);
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        on.hooks.early_fold_wrong_root = wrong;
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(on.pipe->sync());
        ++number;
        return b;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {}, false);
    auto create = tx_base(0, 100'000);
    create.set_data(kInit);
    creator.sign(create);
    run({}, {create}, {55'332}, false);
    std::vector<silkworm::Transaction> txs;
    for (size_t i = 0; i < 4; ++i) {
        auto tx = tx_base(0, 60'000);
        tx.to = contract;
        Bytes d(32, 0);
        d[31] = static_cast<uint8_t>(i + 1);
        tx.set_data(std::move(d));
        callers[i].sign(tx);
        txs.push_back(std::move(tx));
    }
    const auto b = run({}, txs, std::vector<uint64_t>(4, 43'256), true);
    INFO("validation_error: " << b.validation_error);
    CHECK(b.status != BlockPipeline::Outcome::Status::kInvalid);
    CHECK(b.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(b.reuse_fallback);  // the early fold was taken, found wrong, and the block ran again without it
}

// Controls of the case above, early folds on and the hook off: a good block takes no re-run, a bad header root exactly one.
TEST_CASE("BlockPipeline with --early-storage-fold: a good block takes no re-run, a bad root one and is INVALID",
          "[node][flatcache][pipeline][early-fold]") {
    const bool bad_root = GENERATE(false, true);
    CAPTURE(bad_root);
    const FoldThreads fold_threads{4};
    const Bytes kRuntime{0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
    Bytes kInit{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    kInit += kRuntime;
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune_off = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; };
    TxRig off{"early_ctl_off", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true, tune_off};
    TxRig on{"early_ctl_on", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) { tune_off(pc); pc.early_storage_fold = true; }};
    auto tx_base = [](uint64_t nonce, uint64_t gas) {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = nonce;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = gas;
        return tx;
    };
    on.hooks.early_fold_settle = true;  // the check finds every fold done
    uint64_t number = 1;
    std::string log;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used, bool bad) {
        const auto parent = off.header(number);
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root)).status ==
                BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());  // its commit thread logs: not into the capture below
        auto root = probe.state_root;
        if (bad) root.bytes[0] ^= 1;
        CoutCapture cap;
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, root));
        REQUIRE(on.pipe->sync());  // the commit thread logs too: read the capture after it
        log = cap.text();
        ++number;
        return b;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {}, false);
    auto create = tx_base(0, 100'000);
    create.set_data(kInit);
    creator.sign(create);
    run({}, {create}, {55'332}, false);
    std::vector<silkworm::Transaction> txs;
    for (size_t i = 0; i < 4; ++i) {
        auto tx = tx_base(0, 60'000);
        tx.to = contract;
        Bytes d(32, 0);
        d[31] = static_cast<uint8_t>(i + 1);
        tx.set_data(std::move(d));
        callers[i].sign(tx);
        txs.push_back(std::move(tx));
    }
    const auto b = run({}, txs, std::vector<uint64_t>(4, 43'256), bad_root);
    INFO("validation_error: " << b.validation_error);
    if (!bad_root) {
        CHECK(b.status == BlockPipeline::Outcome::Status::kValid);
        CHECK_FALSE(b.reuse_fallback);
        CHECK(count_reruns(log) == 0);
        CHECK(b.us.early_fold_used > 0);
    } else {
        CHECK(b.status == BlockPipeline::Outcome::Status::kInvalid);
        CHECK(b.validation_error == "state root mismatch");
        CHECK(count_reruns(log) == 1);
    }
}

TEST_CASE("BlockPipeline with --early-storage-fold: the check's wait names the folds it waited for",
          "[node][flatcache][pipeline][early-fold]") {
    // A fold thread holds its begun fold until the check takes it: the check's take waits for it --
    // the wait the VALID line's early_fold_awaited* meters name.
    const FoldThreads fold_threads{4};
    const Bytes kRuntime{0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
    Bytes kInit{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    kInit += kRuntime;
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune_off = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; };
    TxRig off{"early_wait_off", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true, tune_off};
    TxRig on{"early_wait_on", 0, false, true, true, 0, false, 1, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) { tune_off(pc); pc.early_storage_fold = true; }};
    on.hooks.early_fold_hold_for_test = true;  // no settle: the check waits, and the meters say so
    auto tx_base = [](uint64_t nonce, uint64_t gas) {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = nonce;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = gas;
        return tx;
    };
    uint64_t number = 1;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root)).status ==
                BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        ++number;
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(on.pipe->sync());
        return b;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {});
    auto create = tx_base(0, 100'000);
    create.set_data(kInit);
    creator.sign(create);
    run({}, {create}, {55'332});
    std::vector<silkworm::Transaction> txs;
    for (size_t i = 0; i < 4; ++i) {
        auto tx = tx_base(0, 60'000);
        tx.to = contract;
        Bytes d(32, 0);
        d[31] = static_cast<uint8_t>(i + 1);
        tx.set_data(std::move(d));
        callers[i].sign(tx);
        txs.push_back(std::move(tx));
    }
    const auto b = run({}, txs, std::vector<uint64_t>(4, 43'256));
    INFO("validation_error: " << b.validation_error);
    INFO("early fold: mode " << b.us.early_fold_mode << " started " << b.us.early_fold_started << " used " << b.us.early_fold_used
         << " redone " << b.us.early_fold_redone << " late " << b.us.early_fold_late << " awaited " << b.us.early_fold_awaited);
    REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(b.us.early_fold_awaited >= 1);
    CHECK(b.us.early_fold_await_slots > 0);
    CHECK(b.us.early_fold_await_work_us > 0);   // the largest awaited fold's own wall
    CHECK(b.us.early_fold_await_busy >= 1);     // a fold thread was busy at the first wait
    CHECK(b.us.early_fold_wait_us >= b.us.early_fold_await_work_us);
    CHECK(b.us.early_fold_started >= b.us.early_fold_awaited);
}

// --fold-parts: an early fold of >= 64 slots runs as parts; same blocks as without. `delay`: fold threads slow, so the engine runs parts.
TEST_CASE("BlockPipeline with --fold-parts: large early folds run as parts and end as the whole ones",
          "[node][flatcache][pipeline][early-fold][fold]") {
    const uint32_t delay = GENERATE(0u, 20'000u);
    CAPTURE(delay);
    const FoldThreads fold_threads{4};
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}, Signer{35}, Signer{36}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune_off = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; pc.early_storage_fold = true; };
    TxRig off{"parts_off", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true, tune_off};
    TxRig on{"parts_on", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) { tune_off(pc); pc.fold_parts = true; }};
    if (delay == 0) {
        on.hooks.early_fold_settle = true;
    } else {
        on.hooks.early_fold_delay_us = delay;
    }
    uint64_t number = 1;
    uint64_t nonce[6]{};
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(on.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(on.header(number) == off.header(number));
        CHECK(on.witness(number) == off.witness(number));
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(b.us.early_fold_used + b.us.early_fold_redone == b.us.early_fold_started);
        CHECK(a.us.fold_parts_n == 0);
        CHECK_FALSE(a.fold_parts_arm.has_value());
        return b;
    };
    // Slots [first, first + n) of the contract, one fresh slot a transaction.
    auto sets = [&](uint8_t first, uint8_t n) {
        std::vector<silkworm::Transaction> txs;
        for (uint8_t i = 0; i < n; ++i) txs.push_back(call_tx(callers[i % 6], nonce[i % 6]++, contract, static_cast<uint8_t>(first + i)));
        return txs;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    // An empty storage root: no split.
    const auto first = run({}, sets(1, 80), std::vector<uint64_t>(80, kSetGas));
    CHECK(first.us.fold_parts_n == 0);
    REQUIRE(first.fold_parts_arm.has_value());
    CHECK(*first.fold_parts_arm);
    // 90 inserts over 80 slots: the fold runs as parts.
    const auto second = run({}, sets(81, 90), std::vector<uint64_t>(90, kSetGas));
    INFO("parts " << second.us.fold_parts_n << " engine " << second.us.fold_parts_engine << " used " << second.us.early_fold_used
                  << " started " << second.us.early_fold_started);
    CHECK(second.us.fold_parts_n >= 2);
    CHECK(second.us.early_fold_used >= 1);
    CHECK(second.us.fold_parts_engine <= second.us.fold_parts_n);
    if (delay == 0) CHECK(second.us.fold_parts_engine == 0);  // settled: every part was run by a fold thread
    else CHECK(second.us.fold_parts_engine >= 1);
    CHECK(second.us.early_fold_parts_unclean == 0);  // every part came back clean
    // Plan 6 §3's counter: one part forced unclean, and the check folds the account itself -- parts_unclean says so
    // and the block is still the off rig's (run() checks root, header, witness and the fold tallies).
    if (delay == 0) {
        on.hooks.early_fold_unclean_for_test = true;
        // Slots 171..250: all fresh (the two blocks above wrote 1..170), so every call costs kSetGas.
        const auto third = run({}, sets(171, 80), std::vector<uint64_t>(80, kSetGas));
        INFO("unclean " << third.us.early_fold_parts_unclean << " redone " << third.us.early_fold_redone);
        CHECK(third.us.early_fold_parts_unclean >= 1);
        CHECK(third.us.early_fold_redone >= 1);
    }
}

// --early-fold-threads: only the size of the early-fold pool changes. Six threads end every block as three do and
// as the fold-off pipeline does (root, header, witness and its bytes), and the folds really ran on both.
TEST_CASE("BlockPipeline with --early-fold-threads 6: the same blocks as with 3, and as the fold off",
          "[node][flatcache][pipeline][early-fold][threads]") {
    const FoldThreads fold_threads{4};
    const Signer creator_a{41}, creator_b{42};
    const Signer callers[]{Signer{51}, Signer{52}, Signer{53}, Signer{54}, Signer{55}, Signer{56}};
    const evmc::address contract_a = silkworm::create_address(creator_a.address, 0);
    const evmc::address contract_b = silkworm::create_address(creator_b.address, 0);
    auto tune = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; };
    TxRig off{"threads_off", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             tune};
    TxRig three{"threads_3", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, true, true,
                [&](BlockPipeline::Config& pc) { tune(pc); pc.early_storage_fold = true; pc.early_fold_threads = 3; }};
    TxRig six{"threads_6", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, true, true,
              [&](BlockPipeline::Config& pc) { tune(pc); pc.early_storage_fold = true; pc.early_fold_threads = 6; }};
    uint64_t number = 1;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        REQUIRE(parent == three.header(number));
        REQUIRE(parent == six.header(number));
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        ++number;
        auto b = three.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("three: " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(three.pipe->sync());
        auto c = six.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("six: " << c.validation_error);
        REQUIRE(c.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(six.pipe->sync());
        CHECK(b.state_root == a.state_root);
        CHECK(c.state_root == a.state_root);
        CHECK(three.header(number) == off.header(number));
        CHECK(six.header(number) == off.header(number));
        CHECK(three.witness(number) == off.witness(number));
        CHECK(six.witness(number) == off.witness(number));
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(c.witness_bytes == a.witness_bytes);
        return std::pair{b, c};
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator_a.address, 100'000'000});
    fund.push_back({wi++, 1, creator_b.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creator_a, 0, kInit), create_tx(creator_b, 0, kInit)}, {kCreateGas, kCreateGas});
    // Two contracts, 40 fresh slots each: two folds at once, whichever size the pool has.
    std::vector<silkworm::Transaction> txs;
    uint64_t nonce[6]{};
    for (uint8_t i = 0; i < 80; ++i) {
        txs.push_back(call_tx(callers[i % 6], nonce[i % 6]++, i % 2 == 0 ? contract_a : contract_b,
                                 static_cast<uint8_t>(1 + i / 2)));
    }
    const auto outs = run({}, txs, std::vector<uint64_t>(txs.size(), kSetGas));
    INFO("three: started " << outs.first.us.early_fold_started << " used " << outs.first.us.early_fold_used
         << "; six: started " << outs.second.us.early_fold_started << " used " << outs.second.us.early_fold_used);
    CHECK(outs.first.us.early_fold_started >= 2);   // both contracts' folds, with three threads...
    CHECK(outs.second.us.early_fold_started >= 2);  // ...and with six
    CHECK(outs.first.us.early_fold_used + outs.first.us.early_fold_redone == outs.first.us.early_fold_started);
    CHECK(outs.second.us.early_fold_used + outs.second.us.early_fold_redone == outs.second.us.early_fold_started);
}

// Plan 6 idea 0: the awaited fold's slots by the kind of their writer. A caller whose chain of two 20 Mgas
// transactions is over a worker's cap (the block's gas limit, 30,000,000) is left out: the serial pass runs both,
// and the slots they write are no-capture ones. Three other callers' slots come from applied captures. The fold
// threads sleep, so the check waits on the fold and the figures name it.
TEST_CASE("BlockPipeline with --early-storage-fold: the awaited fold's slots by writer kind, captured and no-capture",
          "[node][flatcache][pipeline][early-fold][meter]") {
    const FoldThreads fold_threads{4};
    const Signer creator{61};
    const Signer callers[]{Signer{71}, Signer{72}, Signer{73}, Signer{74}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune_off = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; };
    TxRig off{"kinds_off", 0, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true, tune_off};
    TxRig on{"kinds_on", 0, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) { tune_off(pc); pc.early_storage_fold = true; }};
    on.hooks.early_fold_hold_for_test = true;  // no settle: the check waits on the fold
    uint64_t number = 1;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");  // the block is otherwise valid
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("off: " << a.validation_error);
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        ++number;
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("on: " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(on.pipe->sync());
        CHECK(on.header(number) == off.header(number));
        CHECK(on.witness(number) == off.witness(number));
        return b;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    // 100 ETH each: a 20 Mgas transaction's maximum gas cost (20e6 x 50e9 wei) must fit the balance.
    fund.push_back({wi++, 1, creator.address, 100'000'000'000ull});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000'000ull});
    run(fund, {}, {});
    run({}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    std::vector<silkworm::Transaction> txs;
    for (uint8_t slot = 1; slot <= 2; ++slot) {
        auto tx = call_tx(callers[0], slot - 1, contract, slot);  // one sender: a chain of 2 x 20 Mgas, over the cap
        tx.gas_limit = 20'000'000;
        callers[0].sign(tx);  // the gas limit is signed: sign again after raising it
        txs.push_back(std::move(tx));
    }
    for (uint8_t slot = 3; slot <= 5; ++slot) txs.push_back(call_tx(callers[slot - 2], 0, contract, slot));
    const auto b = run({}, txs, std::vector<uint64_t>(txs.size(), kSetGas));
    INFO("awaited " << b.us.early_fold_awaited << " slots " << b.us.early_fold_await_slots << " cap "
         << b.us.early_fold_await_slots_cap << " nocap " << b.us.early_fold_await_slots_nocap);
    CHECK(b.us.ser.nocap_n == 2);       // the left-out chain: no capture for either transaction
    CHECK(b.reuse_applied == 3);        // the other three applied their captures
    CHECK(b.us.early_fold_awaited >= 1);
    CHECK(b.us.early_fold_await_slots == 5);        // the contract's five written slots
    CHECK(b.us.early_fold_await_slots_cap == 3);    // of them, the captured transactions' three
    CHECK(b.us.early_fold_await_slots_nocap == 2);  // ...and the no-capture ones' two
}

// --fold-warm: the prefetch leaves a covered account's slots out only once its early fold (every part too) is done.
TEST_CASE("BlockPipeline with --fold-warm: a started fold's slots are warmed, a done fold's are skipped",
          "[node][flatcache][pipeline][early-fold][fold-warm]") {
    const bool parts = GENERATE(false, true);
    CAPTURE(parts);
    const FoldThreads fold_threads{4};
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}, Signer{35}, Signer{36}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune_off = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; pc.early_storage_fold = true; };
    TxRig off{"warm_off", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             tune_off};
    TxRig on{"warm_on", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) {
                 tune_off(pc);
                 pc.fold_warm = true;
                 pc.fold_parts = parts;
             }};
    uint64_t number = 1;
    uint64_t nonce[6]{};
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(on.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(on.header(number) == off.header(number));
        CHECK(on.witness(number) == off.witness(number));
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(a.us.fold_warm_slots == 0);  // off: every covered account's slots are left out
        CHECK_FALSE(a.fold_warm_arm.has_value());
        return std::pair{a, b};
    };
    // Slots [first, first + n) of the contract, one fresh slot a transaction.
    auto sets = [&](uint8_t first, uint8_t n) {
        std::vector<silkworm::Transaction> txs;
        for (uint8_t i = 0; i < n; ++i)
            txs.push_back(call_tx(callers[i % 6], nonce[i % 6]++, contract, static_cast<uint8_t>(first + i)));
        return txs;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    // A fold the serial pass waits for: done before the prefetch builds, its slots are left out.
    on.hooks.early_fold_settle = true;
    const auto [settled_off, settled_on] = run({}, sets(1, 80), std::vector<uint64_t>(80, kSetGas));
    CHECK(settled_on.fold_warm_arm == std::optional<bool>{true});
    CHECK(settled_on.us.early_fold_started >= 1);
    CHECK(settled_on.us.early_fold_pf_skip == 80);
    CHECK(settled_on.us.fold_warm_slots == 0);
    CHECK(settled_off.us.early_fold_pf_skip == 80);
    CHECK(settled_off.us.fold_warm_slots == 0);
    if (parts) CHECK(settled_on.us.fold_parts_n == 0);  // an empty storage root does not split
    // A fold still queued or running when the prefetch builds: its slots are warmed 32 wide like any other's.
    on.hooks.early_fold_settle = false;
    on.hooks.early_fold_hold_for_test = true;
    const auto [started_off, started_on] = run({}, sets(81, 90), std::vector<uint64_t>(90, kSetGas));
    CHECK(started_on.us.early_fold_started >= 1);
    CHECK(started_on.us.fold_warm_slots == 90);
    CHECK(started_on.us.early_fold_pf_skip == 0);
    CHECK(started_off.us.fold_warm_slots == 0);
    CHECK(started_off.us.early_fold_pf_skip == 90);
    if (parts) CHECK(started_on.us.fold_parts_n >= 2);  // a split's whole is done before its parts: every part must be done
}

// --fold-warm: same root, header, witness, state and BAL as with the flag off; large single-account write sets.
TEST_CASE("BlockPipeline with --fold-warm: the same blocks end as they do with the flag off",
          "[node][flatcache][pipeline][early-fold][fold-warm]") {
    const FoldThreads fold_threads{4};
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}, Signer{35}, Signer{36}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune = [](BlockPipeline::Config& pc) { pc.ancestor_cache = false; pc.early_storage_fold = true; };
    TxRig off{"warm_id_off", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             tune};
    TxRig on{"warm_id_on", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) {
                 tune(pc);
                 pc.fold_warm = true;
                 pc.fold_parts = true;
             }};
    on.hooks.early_fold_delay_us = 100'000;  // the folds are started but not done when the prefetch builds
    std::vector<evmc::address> universe{contract};
    for (const auto& s : callers) universe.push_back(s.address);
    universe.push_back(creator.address);
    uint64_t number = 1;
    uint64_t nonce[6]{};
    uint64_t warm_slots = 0;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(on.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(on.header(number) == off.header(number));
        CHECK(on.witness(number) == off.witness(number));
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(on.state(universe) == off.state(universe));
        auto rt = on.db->begin_read();
        auto rt2 = off.db->begin_read();
        REQUIRE(rt.has_value());
        REQUIRE(rt2.has_value());
        const auto bal_on = on.db->get_bal(*rt, number);
        const auto bal_off = off.db->get_bal(*rt2, number);
        REQUIRE(bal_on.has_value());
        REQUIRE(bal_off.has_value());
        CHECK(*bal_on == *bal_off);
        warm_slots += b.us.fold_warm_slots;
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    // Three blocks of one account, 80 fresh slots each: the root grows, then the folds split into parts. Slot 0 is
    // skipped: its all-zero calldata would change the intrinsic gas and re-run the block without reuse.
    for (uint8_t k = 0; k < 3; ++k) {
        std::vector<silkworm::Transaction> txs;
        for (uint8_t i = 0; i < 80; ++i)
            txs.push_back(call_tx(callers[i % 6], nonce[i % 6]++, contract, static_cast<uint8_t>(k * 80 + i + 1)));
        run({}, txs, std::vector<uint64_t>(80, kSetGas));
    }
    CHECK(warm_slots > 0);
}

// --warm-yield: same root, header, witness, state and BAL as with the flag off; slow paths at a width of one, so the
// switch ends the warming in a block whose serial pass is long done.
TEST_CASE("BlockPipeline with --warm-yield: the same blocks end as they do with the flag off",
          "[node][flatcache][pipeline][prefetch][yield]") {
    const FoldThreads fold_threads{4};
    const Signer creator{21};
    const Signer callers[]{Signer{31}, Signer{32}, Signer{33}, Signer{34}, Signer{35}, Signer{36}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    auto tune = [](BlockPipeline::Config& pc) {
        pc.ancestor_cache = false;
        pc.warm_width = 1;  // the warming walks one path at a time: the slow tail crosses the prefetch's start
    };
    TxRig off{"wy_id_off", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
              tune};
    TxRig on{"wy_id_on", kAmple, false, true, true, 0, false, 2, 0, true, 2, 2, /*root_writes_only=*/true, true,
             [&](BlockPipeline::Config& pc) {
                 tune(pc);
                 pc.warm_yield = true;
             }};
    off.hooks.warm_probe_for_test = [](const prefetch::PathJob&) {
        std::this_thread::sleep_for(std::chrono::microseconds{500});
    };
    on.hooks.warm_probe_for_test = [](const prefetch::PathJob&) {
        std::this_thread::sleep_for(std::chrono::microseconds{500});
    };
    std::vector<evmc::address> universe{contract};
    for (const auto& s : callers) universe.push_back(s.address);
    universe.push_back(creator.address);
    uint64_t number = 1;
    uint64_t nonce[6]{};
    uint64_t left = 0;
    uint32_t stor_nodes = 0, stor_accounts = 0;  // the storage folds' meter over the block
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto probe = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(off.pipe->sync());
        auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, probe.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        REQUIRE(on.pipe->sync());
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(on.header(number) == off.header(number));
        CHECK(on.witness(number) == off.witness(number));
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(on.state(universe) == off.state(universe));
        auto rt = on.db->begin_read();
        auto rt2 = off.db->begin_read();
        REQUIRE(rt.has_value());
        REQUIRE(rt2.has_value());
        const auto bal_on = on.db->get_bal(*rt, number);
        const auto bal_off = off.db->get_bal(*rt2, number);
        REQUIRE(bal_on.has_value());
        REQUIRE(bal_off.has_value());
        CHECK(*bal_on == *bal_off);
        // The storage folds' split: the slots' folds run after the pass, none early (no --early-storage-fold).
        CHECK(b.us.root_us.stor_early == 0);
        stor_nodes = std::max(stor_nodes, b.us.root_us.stor_nodes);
        stor_accounts = std::max(stor_accounts, b.us.root_us.stor_accounts);
        // Off: no arm, no figures. On: the arm, and nothing lost between the warmed paths and the left ones.
        CHECK_FALSE(a.warm_yield_arm.has_value());
        CHECK(a.us.warm_yield_us == 0);
        CHECK(a.us.warm_yield_jobs == 0);
        CHECK(a.us.warm_yield_bypass == 0);
        if (b.us.warm_distinct > 0) {
            CHECK(b.warm_yield_arm == std::optional<bool>{true});
            CHECK(b.us.warm_done + b.us.warm_yield_jobs == b.us.warm_distinct);
            left += b.us.warm_yield_jobs;
        }
    };
    std::vector<silkworm::Withdrawal> fund;
    uint64_t wi = 0;
    fund.push_back({wi++, 1, creator.address, 100'000'000});
    for (const auto& c : callers) fund.push_back({wi++, 1, c.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    for (uint8_t k = 0; k < 2; ++k) {
        std::vector<silkworm::Transaction> txs;
        for (uint8_t i = 0; i < 60; ++i)
            txs.push_back(call_tx(callers[i % 6], nonce[i % 6]++, contract, static_cast<uint8_t>(k * 60 + i + 1)));
        run({}, txs, std::vector<uint64_t>(60, kSetGas));
    }
    off.hooks.warm_probe_for_test = nullptr;
    on.hooks.warm_probe_for_test = nullptr;
    CHECK(stor_nodes >= 1);  // --log-detail: the slots' storage tries were folded and their nodes read
    CHECK(stor_accounts >= 1);
    CHECK(left > 0);  // the switch met paths still queued
}

TEST_CASE("The VALID line carries the account fold's and the deferred witness's figures after the witness's, us, majflt and io still last",
          "[node][flatcache][pipeline][engine][account-fold]") {
    const FoldThreads fold_threads{4};
    TxPair pair{kAmple, false, 0, 0, 2, 0, /*acct_fold=*/true};
    std::mt19937_64 rng{11};
    pair.run(fund_all(pair), {});
    pair.run({}, pair.random_txs(rng, 6));  // a block of the cached pipeline's own: the one under test is the next
    const auto txs = pair.random_txs(rng, 8);
    const auto parent = pair.plain.header(pair.number);
    const auto probe = pair.plain.pipe->execute(make_tx_block(parent, {}, txs, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    const silkworm::Block block = make_tx_block(parent, {}, txs, probe.state_root);

    EngineApi api{*pair.cached.pipe, *pair.cached.db, pair.cached.chain};
    std::string reply, log;
    {
        CoutCapture capture;
        reply = api.handle(new_payload_request(block).dump());
        log = capture.text();
    }
    INFO("reply " << reply << "\nlog " << log);
    REQUIRE(nlohmann::json::parse(reply)["result"]["status"] == "VALID");
    std::string line;
    std::istringstream lines{log};
    for (std::string l; std::getline(lines, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l;
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line.substr(line.find('{')));
    auto keys_of = [](const nlohmann::ordered_json& o) {
        std::vector<std::string> keys;
        for (auto it = o.begin(); it != o.end(); ++it) keys.push_back(it.key());
        return keys;
    };
    const auto top = keys_of(j);
    REQUIRE(top.size() >= 3);
    CHECK(top[top.size() - 3] == "us");
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");
    CHECK(keys_of(j["us"]).back() == "parts");
    const auto parts = keys_of(j["us"]["parts"]);
    // Right after "wit_assemble": the assembler's phases and the shared node cache's evictions
    // (block_pipeline.hpp Micros), then the fold's figures, in this order, and before the tail's
    // "release".
    const std::vector<std::string> split{"wit_nodes_us", "wit_chain_us", "wit_wait_us", "wit_tail_us", "cache_evict"};
    // Then the deferred witness's (--witness-defer).
    const std::vector<std::string> mine{
        "acct_fold_mode",
        "acct_fold_parts",
        "acct_fold_why",
        "acct_fold_dels",
        "root_pre_us",
        "root_check_us",
        "root_storage_us",
        "root_fold_run_us",
        "root_fold_merge_us",
        "root_fold_claim_us",
        "root_fold_wait_us",
        "root_fold_join_us",
        "root_stor_hash_us",
        "root_stor_sort_us",
        "root_stor_ncreated",
        "root_stor_prep_us",
        "root_stor_walk_us",
        "root_stor_fin_us",
        "root_stor_post_us",
        "root_acct_us",
        "root_acct_run_us",
        "root_acct_merge_us",
        "root_acct_hash_us",
        "root_acct_walk_us",
        "root_acct_nodes",
        "root_acct_db_reads",
        "root_acct_paths",
        "root_acct_early",
        "root_stor_fold_hash_us",
        "root_stor_fold_walk_us",
        "root_stor_fold_nodes",
        "root_stor_fold_db_reads",
        "root_stor_fold_accounts",
        "root_stor_fold_early",
        "root_tail_us",
        "root_tail_pre_us",
        "root_tail_print_us",
        "root_tail_absent_us",
        "root_tail_rlp_us",
        "root_tail_journal_us",
        "root_tail_recovery_us",
        "root_post_us",
        "note_pre_us",
        "note_probe_us",
        "wit_defer",
        "wit_defer_mode",
        "wit_defer_us",
        "wit_defer_bytes"};
    const auto n = static_cast<std::ptrdiff_t>(mine.size());
    const auto at = std::find(parts.begin(), parts.end(), "acct_fold_mode");
    REQUIRE(at != parts.end());
    REQUIRE(parts.end() - at >= n + 1);
    REQUIRE(at - parts.begin() >= static_cast<std::ptrdiff_t>(split.size()));
    CHECK(std::vector<std::string>(at, at + n) == mine);
    CHECK(std::vector<std::string>(at - static_cast<std::ptrdiff_t>(split.size()), at) == split);
    CHECK(*(at + n) == "release");
    for (const auto& k : parts) CHECK(std::count(parts.begin(), parts.end(), k) == 1);
    const auto& p = j["us"]["parts"];
    for (const auto& k : mine) CHECK(p[k].is_number_unsigned());
    for (const auto& k : split) CHECK(p[k].is_number_unsigned());
    // The node store and the envelope are parts of the assembly on the engine thread: neither can
    // outlast the wall time it is inside (the helper's "wit_chain_us" can, it runs beside).
    CHECK(p["wit_nodes_us"] <= p["wit_assemble"]);
    CHECK(p["wit_tail_us"] <= p["wit_assemble"]);
    CHECK(p["acct_fold_mode"] == 1);
    CHECK(p["acct_fold_parts"].get<uint64_t>() >= 1);
    // The account fold's split: a block with account updates touched nodes and folded paths; no early account fold
    // exists, so the early count is 0. hash + walk is per thread (the workers' included) and can pass the wall.
    CHECK(p["root_acct_nodes"].get<uint64_t>() >= 1);
    CHECK(p["root_acct_paths"].get<uint64_t>() >= 1);
    CHECK(p["root_acct_early"] == 0);
    // The storage folds' split: this block writes no storage, so there is nothing to fold and nothing early.
    CHECK(p["root_stor_fold_hash_us"] == 0);
    CHECK(p["root_stor_fold_walk_us"] == 0);
    CHECK(p["root_stor_fold_nodes"] == 0);
    CHECK(p["root_stor_fold_db_reads"] == 0);
    CHECK(p["root_stor_fold_accounts"] == 0);
    CHECK(p["root_stor_fold_early"] == 0);
    // pre + check + post share their time points with us.root: they add up to it within the three truncations.
    {
        const auto root = j["us"]["root"].get<int64_t>();
        const auto sum = p["root_pre_us"].get<int64_t>() + p["root_check_us"].get<int64_t>() + p["root_post_us"].get<int64_t>();
        INFO("root " << root << " sum " << sum);
        CHECK(root - sum >= 0);
        CHECK(root - sum <= 2);
        CHECK(p["root_tail_pre_us"].get<int64_t>() + p["root_tail_print_us"].get<int64_t>() + p["root_tail_absent_us"].get<int64_t>() +
                  p["root_tail_rlp_us"].get<int64_t>() + p["root_tail_journal_us"].get<int64_t>() +
                  p["root_tail_recovery_us"].get<int64_t>() == p["root_tail_us"].get<int64_t>());
        CHECK(p["root_storage_us"].get<int64_t>() + p["root_acct_us"].get<int64_t>() + p["root_tail_us"].get<int64_t>() <=
              p["root_check_us"].get<int64_t>());
        CHECK(p["root_fold_run_us"].get<int64_t>() <= p["root_storage_us"].get<int64_t>());
        {
            // The five cuts add up to the span within their truncations.
            const auto cuts = p["root_stor_hash_us"].get<int64_t>() + p["root_stor_prep_us"].get<int64_t>() +
                              p["root_stor_walk_us"].get<int64_t>() + p["root_stor_fin_us"].get<int64_t>() +
                              p["root_stor_post_us"].get<int64_t>();
            const auto stor = p["root_storage_us"].get<int64_t>();
            CHECK(stor - cuts >= 0);
            CHECK(stor - cuts <= 5);
            CHECK(p["root_fold_claim_us"].get<int64_t>() + p["root_fold_run_us"].get<int64_t>() +
                      p["root_fold_wait_us"].get<int64_t>() + p["root_fold_merge_us"].get<int64_t>() <=
                  p["root_stor_fin_us"].get<int64_t>() + 4);
            CHECK(p["root_stor_sort_us"].get<int64_t>() <= p["root_stor_hash_us"].get<int64_t>());
            CHECK(p["root_fold_join_us"].get<int64_t>() <= p["root_fold_merge_us"].get<int64_t>() + 1);
        }
        CHECK(p["root_acct_run_us"].get<int64_t>() <= p["root_acct_us"].get<int64_t>());
    }
    // The explicit slow-block classifier (the window scripts' prefetch > 100 or prewarm > 150,
    // the same us/1000 figures and thresholds), printed instead of derived.
    CHECK(j["io_stall"] == (j["us"]["prefetch"].get<uint64_t>() / 1000 > 100 ||
                                    j["us"]["prewarm"].get<uint64_t>() / 1000 > 150
                                ? 1
                                : 0));
}

TEST_CASE("BlockPipeline answers INVALID for a block that names another root with the account fold on: the serial fold decides",
          "[node][flatcache][pipeline][account-fold]") {
    // No reuse and no caches: nothing else in the pipeline makes a block run again before a verdict. The split's root is compared
    // with the header's before any of it is applied, so a block that names another root is decided by the serial fold inside the
    // check, and is answered by the run that executed it -- not by a second one, which only a storage fold on workers (none
    // here) or a cache would bring.
    const FoldThreads fold_threads{4};
    TxRig rig{"acct_invalid", 0, false, /*node_cache=*/false, /*serial_meter=*/false, 0, /*respec=*/false, /*reuse_mode=*/0, 0,
              /*acct_fold=*/true};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    const auto run_valid = [&](std::vector<silkworm::Withdrawal> w, std::vector<silkworm::Transaction> txs) {
        const auto parent = rig.header(rig.pipe->head().number);
        const auto probe = rig.pipe->execute(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        const auto o = rig.pipe->execute(make_tx_block(parent, w, txs, probe.state_root));
        REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
        return o;
    };
    run_valid(fund, {});
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::vector<silkworm::Transaction> txs;
    for (uint64_t k = 0; k < 8; ++k) {
        const size_t sdr = k % signers.size();
        txs.push_back(transfer(signers[sdr], nonces[sdr]++, addr(600 + k), 1 + k));
    }
    // The block as it is: its account fold is split.
    const auto good = run_valid({}, txs);
    CHECK(good.us.acct_fold_mode == 1u);
    CHECK(good.us.acct_fold_parts >= 1u);
    // The same kind of block with a state root that is not its own: INVALID, answered by the run that executed it.
    std::vector<silkworm::Transaction> more;
    for (uint64_t k = 0; k < 8; ++k) {
        const size_t sdr = k % signers.size();
        more.push_back(transfer(signers[sdr], nonces[sdr]++, addr(700 + k), 1 + k));
    }
    const auto parent = rig.header(rig.pipe->head().number);
    const auto probe = rig.pipe->execute(make_tx_block(parent, {}, more, evmc::bytes32{}));  // learns the root
    REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
    evmc::bytes32 wrong = probe.state_root;
    wrong.bytes[5] ^= 0x42;
    std::string log;
    BlockPipeline::Outcome bad;
    // (the ancestors the previous block left in the cache would have the block run again first, for their own sake)
    rig.pipe->ancestor_cache_for_test().clear();
    {
        CoutCapture capture;
        bad = rig.pipe->execute(make_tx_block(parent, {}, more, wrong));
        log = capture.text();
    }
    INFO(log);
    CHECK(bad.status == BlockPipeline::Outcome::Status::kInvalid);
    CHECK(bad.validation_error == "state root mismatch");
    CHECK_FALSE(bad.reuse_fallback);
    CHECK(bad.state_root == probe.state_root);  // what the serial fold found is the block's true root
    CHECK(log.find("state root (parallel folds)") == std::string::npos);
    // and the node goes on: the same block with its own root is valid, and its account fold is split
    const auto again = rig.pipe->execute(make_tx_block(parent, {}, more, probe.state_root));
    CHECK(again.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(again.us.acct_fold_mode == 1u);
}

TEST_CASE("BlockPipeline with the witness built after VALID: the same witness, stored once the commit thread has run",
          "[node][flatcache][pipeline][witness-defer]") {
    // 1: the commit (and so the assembly) on the engine thread; 2: on the background commit thread, as the node runs it.
    const uint8_t defer = GENERATE(uint8_t{1}, uint8_t{2});
    CAPTURE(defer);
    TxPair pair{kAmple, /*with_pool=*/false, /*cached_fallback_every=*/0, 0, 2, 0,
                /*acct_fold=*/false, /*respec_rounds=*/2, defer};
    std::mt19937_64 rng{11};
    pair.run(fund_all(pair), {});
    CHECK(pair.last.us.wit_defer == 1u);
    CHECK(pair.last.witness_bytes == 0u);  // nothing was assembled before the reply
    for (int blk = 0; blk < 8; ++blk) {
        // run() compares the stored witness of every block with the plain pipeline's, which builds it before the reply.
        pair.run({}, pair.random_txs(rng, 5 + rng() % 8));
        const auto& us = pair.last.us;
        INFO("block " << pair.number);
        CHECK(us.wit_defer == 1u);
        // 1: this block's own (the commit ran inside execute(), which read the hand-over after it); 2: the previous
        // block's, joined by this block's sync(). Either way a witness was built.
        CHECK(us.wit_defer_mode == 1u);
        CHECK(us.wit_defer_bytes > 0u);
    }
}

// ------------------------------------------------- the hot-state flags, on and off

//! Every hot-state behaviour at once: the eviction by S3-FIFO, a per-owner cap,
//! the write-through at VALID and the targeted unwind. Whatever the caches hold
//! may only change how fast the block is answered, never what it answers.
TEST_CASE("BlockPipeline with the hot-state flags on runs a chain as it runs without them, across a reorg the "
          "targeted unwind spares",
          "[node][flatcache][pipeline]") {
    Universe u;
    for (uint64_t i = 0; i < 12; ++i) u.accounts.push_back(addr(200 + i));
    constexpr uint64_t kBlocks = 14;
    const int variant = GENERATE(0, 1, 2, 3);
    CAPTURE(variant);  // 0 wt; 1 +targeted; 2 +s3fifo and the cap; 3 + the node cache
    const auto tune = [variant](BlockPipeline::Config& pc) {
        pc.cache_write_through = true;
        pc.cache_targeted_unwind = variant >= 1;
        pc.cache_policy = variant >= 2 ? CachePolicy::kS3Fifo : CachePolicy::kClock;
        pc.cache_owner_cap_pct = variant >= 2 ? 20 : 0;
        pc.shared_node_cache_bytes = variant >= 3 ? size_t{32} << 20 : 0;
    };
    Rig plain{"hot_plain", 0};
    Rig cached{"hot_cached", kTight, 0, tune};
    REQUIRE(cached.pipe->flat_cache().enabled());
    REQUIRE(cached.pipe->flat_cache().policy() == (variant >= 2 ? CachePolicy::kS3Fifo : CachePolicy::kClock));
    REQUIRE(cached.pipe->flat_cache().tracks_owners() == (variant >= 2));

    std::mt19937_64 rng{99};
    uint64_t next_index = 0;
    auto step = [&](uint64_t n, const std::vector<silkworm::Withdrawal>& w, bool warm) {
        const auto parent_a = plain.header(n - 1);
        const auto parent_b = cached.header(n - 1);
        REQUIRE(parent_a == parent_b);
        const Ran a = run_block(plain, parent_a, w);
        REQUIRE(a.out.status == BlockPipeline::Outcome::Status::kValid);
        const auto b_out = cached.pipe->execute(make_block(parent_b, w, a.root));
        INFO("block " << n << ": " << b_out.validation_error);
        REQUIRE(b_out.status == BlockPipeline::Outcome::Status::kValid);
        CHECK(b_out.state_root == a.root);
        CHECK(b_out.witness_bytes == a.out.witness_bytes);
        CHECK(cached.witness(n) == plain.witness(n));
        CHECK_FALSE(cached.witness(n).empty());
        CHECK(cached.state(u) == plain.state(u));
        CHECK(cached.header(n) == plain.header(n));
        CHECK_FALSE(b_out.reuse_fallback);
        if (warm) CHECK(b_out.flat_acc_hits > 0);
    };
    for (uint64_t n = 2; n <= kBlocks; ++n) step(n, withdrawals(rng, u, next_index), /*warm=*/n >= 4);
    CHECK(cached.pipe->flat_cache().stats().write_throughs == kBlocks - 1);  // every block wrote through
    CHECK(cached.pipe->flat_cache().entries() > 0);
    const auto before = cached.pipe->flat_cache().stats();

    // A reorg to a branch from kBlocks-3: with the targeted unwind on, the
    // caches keep everything the rolled-back blocks' undo records do not name,
    // and the keys they do name come back to what the database is restored to.
    REQUIRE(plain.engine->unwind_locked(kBlocks - 3).has_value());
    REQUIRE(cached.engine->unwind_locked(kBlocks - 3).has_value());
    if (variant >= 1) {
        CHECK(cached.pipe->flat_cache().entries() > 0);         // not dropped whole
        CHECK(cached.pipe->flat_cache().stats().clears == before.clears);
        CHECK(cached.pipe->flat_cache().stats().targeted == before.targeted + 1);
    }
    CHECK(cached.pipe->flat_cache().reader().active());     // tagged with the head the unwind leaves
    CHECK(cached.state(u) == plain.state(u));
    {
        // Every account the cache answers must be the row the database holds
        // at the head the unwind leaves.
        const auto r = cached.pipe->flat_cache().reader();
        auto rt = cached.db->begin_read();
        REQUIRE(rt.has_value());
        for (const auto& x : u.accounts) {
            AccountRow held;
            const Hit h = r.account(x, held);
            const auto dbrow = cached.db->get_account(*rt, x);
            if (h == Hit::kPresent) {
                INFO("account " << silkworm::to_hex(ByteView{x.bytes, sizeof x.bytes}) << " held "
                                 << held.nonce << "/" << intx::to_string(held.balance) << " db "
                                 << (dbrow ? (std::to_string(dbrow->nonce) + "/" + intx::to_string(dbrow->balance))
                                           : std::string{"none"}));
                REQUIRE(dbrow.has_value());
                CHECK(held == *dbrow);
            } else if (h == Hit::kAbsent) {
                INFO("account " << silkworm::to_hex(ByteView{x.bytes, sizeof x.bytes}) << " held absent, db "
                                 << (dbrow ? "row" : "none"));
                CHECK_FALSE(dbrow.has_value());
            }
        }
    }
    // The replacement branch runs as a cold run would have: same blocks, same
    // bytes, and the cache answers from what it kept.
    for (uint64_t n = kBlocks - 2; n <= kBlocks + 1; ++n) {
        step(n, withdrawals(rng, u, next_index), /*warm=*/n > kBlocks - 2);
    }
    if (variant >= 1) CHECK(cached.pipe->flat_cache().stats().targeted == before.targeted + 1);
}

TEST_CASE("BlockPipeline: a reorg over contracts, storage and created/destroyed accounts ends the same "
          "with the targeted unwind, with it off, and with no caches",
          "[node][flatcache][pipeline]") {
    // The chain that stresses the unwind: block 3 creates a contract and funds a
    // fresh account (created within the rolled-back window), block 4 writes its
    // storage twice; the reorg takes both blocks back, and the replacement
    // branch creates the same contract again at the same address and writes
    // other slots of it. Three pipelines run the same chain -- the targeted
    // unwind on, the caches on with it off (the wholesale drop), and no caches
    // at all -- and every root and witness they produce must be the same
    // bytes, whatever the caches kept or dropped.
    const Signer creator{11}, caller{12};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    const evmc::address fresh_a = addr(600), fresh_b = addr(601);

    // The pipelines: plain (no caches), wholesale (caches, no targeted unwind)
    // and targeted (caches and the unwind).
    Rig plain{"reorgc_plain", 0};
    Rig wholesale{"reorgc_wholesale", kTight};
    Rig targeted{"reorgc_targeted", kTight, 0, [](BlockPipeline::Config& pc) {
        pc.cache_targeted_unwind = true;
    }};
    struct Pipes {
        const char* name;
        Rig* rig;
    };
    const Pipes pipes[]{{"plain", &plain}, {"wholesale", &wholesale}, {"targeted", &targeted}};

    // Every pipeline runs the same blocks; the first run (on plain) finds the
    // root with a wrong-root probe, the others must reach it from the caches
    // they kept -- or dropped. The roots and the witnesses come out the same
    // bytes, whatever the caches did.
    auto run_all = [&](uint64_t n, const std::vector<silkworm::Withdrawal>& w,
                       std::vector<silkworm::Transaction> txs, const std::vector<uint64_t>& used) {
        const auto parent = plain.header(n - 1);
        auto probe = plain.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        INFO("block " << n << " probe: " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        Ran r;
        r.root = probe.state_root;
        r.out = plain.pipe->execute(make_gas_block(parent, w, txs, used, r.root));
        REQUIRE(r.out.status == BlockPipeline::Outcome::Status::kValid);
        for (const auto& p : pipes) {
            if (p.rig == &plain) continue;
            const auto par = p.rig->header(n - 1);
            REQUIRE(par == parent);
            const auto o =
                p.rig->pipe->execute(make_gas_block(par, w, txs, used, r.root));
            INFO(p.name << " block " << n << ": " << o.validation_error);
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
            CHECK(o.state_root == r.root);
            CHECK(o.witness_bytes == r.out.witness_bytes);
            CHECK(p.rig->witness(n) == plain.witness(n));
        }
        return r;
    };
    // The rows the databases hold, compared across the three.
    auto same_state = [&](const std::vector<evmc::address>& who) {
        for (const auto& p : pipes) {
            if (p.rig == &plain) continue;
            auto rt0 = plain.db->begin_read();
            auto rt1 = p.rig->db->begin_read();
            REQUIRE(rt0.has_value());
            REQUIRE(rt1.has_value());
            for (const auto& a : who) {
                const auto r0 = plain.db->get_account(*rt0, a);
                const auto r1 = p.rig->db->get_account(*rt1, a);
                CHECK(r0.has_value() == r1.has_value());
                if (r0 && r1) CHECK(*r0 == *r1);
            }
        }
    };
    const std::vector<evmc::address> watched{creator.address, caller.address, contract, fresh_a, fresh_b};

    // Block 2, shared by the branches: it funds the two senders (a create and a
    // call at 50 gwei cost more than a 1e14 balance pays).
    const std::vector<silkworm::Withdrawal> fund{{0, 1, creator.address, 10'000'000},
                                                 {1, 2, caller.address, 10'000'000}};
    run_all(2, fund, {}, {});
    // Branch A: the contract, an account created inside it, and its storage.
    run_all(3, {{2, 1, fresh_a, 1'000'000'000}}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    run_all(4, {}, {call_tx(caller, 0, contract, 1), call_tx(caller, 1, contract, 2)}, {kSetGas, kSetGas});
    same_state(watched);
    CHECK(plain.header(4).state_root == wholesale.header(4).state_root);
    CHECK(plain.header(4).state_root == targeted.header(4).state_root);

    // The reorg to block 2: the contract, fresh_a and the storage it wrote are
    // gone (created inside the window), and the caches follow the database.
    REQUIRE(plain.engine->unwind_locked(2).has_value());
    REQUIRE(wholesale.engine->unwind_locked(2).has_value());
    REQUIRE(targeted.engine->unwind_locked(2).has_value());
    CHECK(wholesale.pipe->flat_cache().entries() == 0);   // dropped whole
    CHECK(targeted.pipe->flat_cache().entries() > 0);     // spared what the records do not name
    CHECK(targeted.pipe->flat_cache().stats().targeted == 1);
    same_state(watched);  // fresh_a: gone everywhere

    // Branch B: the same contract created again at the same address -- the
    // caches' held code for it is the same body (content-addressed), and its
    // storage starts from what the unwind restored: empty. fresh_b is a
    // different created account; slot 1 is written from its restored
    // pre-value (zero: a set, not the repeat it was on branch A), slot 3 is
    // new.
    run_all(3, {{2, 1, fresh_b, 2'000'000'000}}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    run_all(4, {}, {call_tx(caller, 0, contract, 3), call_tx(caller, 1, contract, 1)}, {kSetGas, kSetGas});
    same_state(watched);
    CHECK(plain.header(4).state_root == wholesale.header(4).state_root);
    CHECK(plain.header(4).state_root == targeted.header(4).state_root);
}

//! A forkchoice to a sibling of the head (the engine's reorg path: unwind_nolock, then the side block) with
//! --cache-targeted-unwind on, off, and no caches: every block's header, witness, BAL and undo record (its diff), and
//! the rows, equal the oracle's (no caches, no engine). The unwound block deploys a contract and creates an account;
//! the block after the reorg reads both (a transfer that would run the code, and one to the account), with the absence
//! filter on. On: the flat cache keeps >= 99% of its live entries over the unwind (filled past the sweep's bound, with
//! present rows of an account the unwound block modified), the node cache is not dropped, and every held key the cache
//! answers is the database's row.
TEST_CASE("BlockPipeline: a forkchoice to a sibling ends the same with the targeted unwind, without it and with no "
          "caches, and the targeted unwind keeps the caches",
          "[node][flatcache][pipeline][unwind][cache][absent]") {
    using nlohmann::json;
    const bool wt = GENERATE(false, true);
    CAPTURE(wt);
    constexpr size_t kFlat = size_t{128} << 20;
    constexpr uint64_t kFiller = FlatCache::kUnwindScanMaxSlots + 4096;
    const auto tune = [wt](bool caches, bool targeted) {
        return [=](BlockPipeline::Config& pc) {
            pc.absent_filter = AbsenceFilter::Mode::kOn;
            if (!caches) return;
            pc.cache_write_through = wt;
            pc.cache_targeted_unwind = targeted;
            pc.shared_node_cache_bytes = size_t{32} << 20;
        };
    };
    Rig oracle{"tu_oracle", 0};
    Rig plain{"tu_plain", 0, 0, tune(false, false)};
    Rig off{"tu_off", kFlat, 0, tune(true, false)};
    Rig on{"tu_on", kFlat, 0, tune(true, true)};
    Rig* const nodes[]{&plain, &off, &on};
    for (Rig* r : nodes) {
        AbsenceFilter* f = r->pipe->absent_for_test();
        REQUIRE(f != nullptr);
        for (int i = 0; i < 5000 && f->state() != AbsenceFilter::State::kReady; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
        REQUIRE(f->state() == AbsenceFilter::State::kReady);
    }

    const Signer creator{21}, caller{22};
    const evmc::address c0 = silkworm::create_address(creator.address, 0);
    const evmc::address c1 = silkworm::create_address(creator.address, 1);  // deployed by the unwound block only
    const evmc::address fresh_a = addr(700), fresh_b = addr(701);           // fresh_a: created by the unwound block
    const std::vector<evmc::address> watched{creator.address, caller.address, c0, c1, fresh_a, fresh_b};
    const std::vector<std::pair<evmc::address, uint64_t>> slots{{c0, 1}, {c0, 2}, {c0, 3}, {c0, 4}, {c1, 0}, {c1, 5}};

    auto seal = [&](const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> w,
                    std::vector<silkworm::Transaction> txs, const std::vector<uint64_t>& used) {
        const auto probe = oracle.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        INFO("probe " << parent.number + 1 << ": " << probe.validation_error);
        REQUIRE(probe.validation_error == "state root mismatch");
        auto b = make_gas_block(parent, std::move(w), std::move(txs), used, probe.state_root);
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        return b;
    };
    auto hex = [](const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); };
    auto np = [](Rig& r, const silkworm::Block& b) {
        const json res = json::parse(r.engine->handle(new_payload_request(b).dump()));
        REQUIRE(res.contains("result"));
        return res["result"]["status"].get<std::string>();
    };
    auto fcu = [&](Rig& r, const evmc::bytes32& head) {
        const std::string z = hex(evmc::bytes32{});
        const json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_forkchoiceUpdatedV2"},
                       {"params", json::array({json{{"headBlockHash", hex(head)}, {"safeBlockHash", z},
                                                    {"finalizedBlockHash", z}}})}};
        const json res = json::parse(r.engine->handle(req.dump()));
        REQUIRE(res.contains("result"));
        return res["result"]["payloadStatus"]["status"].get<std::string>();
    };
    auto rows = [&](Rig& r) {
        auto rt = r.db->begin_read();
        REQUIRE(rt.has_value());
        std::string s;
        for (const auto& a : watched) {
            const auto row = r.db->get_account(*rt, a);
            s += row ? std::to_string(row->nonce) + ":" + intx::to_string(row->balance) + ":" +
                           silkworm::to_hex(row->code_hash) + ":" + silkworm::to_hex(row->storage_root)
                     : "none";
            s += ";";
        }
        for (const auto& [a, k] : slots) {
            const auto v = r.db->get_storage(*rt, a, word(k));
            s += v ? silkworm::to_hex(*v) : "none";
            s += ";";
        }
        return s;
    };
    auto record = [](Rig& r, uint64_t n) {
        Bytes bal, undo;
        {
            auto rt = r.db->begin_read();  // closed before header()/witness() open theirs
            REQUIRE(rt.has_value());
            if (auto b = r.db->get_bal(*rt, n)) bal = *b;
            if (auto u = r.db->get_undo_raw(*rt, n)) undo = *u;
        }
        return std::make_tuple(r.header(n), r.witness(n), bal, undo);
    };
    auto same = [&](uint64_t n) {
        for (Rig* r : nodes) {
            INFO("block " << n << " node " << (r == &plain ? "plain" : r == &off ? "off" : "on"));
            CHECK(record(*r, n) == record(oracle, n));
            CHECK(rows(*r) == rows(oracle));
        }
    };
    auto feed = [&](const silkworm::Block& b) {
        for (Rig* r : nodes) REQUIRE(np(*r, b) == "VALID");
        same(b.header.number);
    };
    // Every account and slot the cache answers is the database's row.
    auto cache_is_db = [&](Rig& r) {
        const auto rd = r.pipe->flat_cache().reader();
        REQUIRE(rd.active());
        auto rt = r.db->begin_read();
        REQUIRE(rt.has_value());
        size_t answered = 0;
        for (const auto& a : watched) {
            AccountRow held{};
            const Hit h = rd.account(a, held);
            const auto db = r.db->get_account(*rt, a);
            if (h == Hit::kMiss) continue;
            ++answered;
            CHECK((h == Hit::kPresent) == db.has_value());
            if (h == Hit::kPresent && db) CHECK(held == *db);
        }
        for (const auto& [a, k] : slots) {
            evmc::bytes32 held{};
            const Hit h = rd.storage(a, word(k), held);
            const auto db = r.db->get_storage(*rt, a, word(k));
            if (h == Hit::kMiss) continue;
            ++answered;
            CHECK((h == Hit::kPresent) == db.has_value());
            if (h == Hit::kPresent && db) CHECK(held == *db);
        }
        return answered;
    };

    // 2: the senders funded (withdrawals land after the transactions). 3 (N): c0 deployed, two of its slots set.
    const auto b2 = seal(oracle.header(1), {{0, 1, creator.address, 1'000'000'000}, {1, 2, caller.address, 1'000'000'000}},
                         {}, {});
    feed(b2);
    const auto b3 = seal(b2.header, {}, {create_tx(creator, 0, kInit), call_tx(caller, 0, c0, 1), call_tx(caller, 1, c0, 2)},
                         {kCreateGas, kSetGas, kSetGas});
    feed(b3);
    // Truthful absences of accounts that never exist, past the sweep's bound.
    for (Rig* r : {&off, &on}) {
        const auto rd = r->pipe->flat_cache().reader();
        REQUIRE(rd.active());
        for (uint64_t i = 0; i < kFiller; ++i) rd.fill_storage(addr(5'000'000 + i % 1000), word(i), std::nullopt);
        REQUIRE(r->pipe->flat_cache().entries(FlatCache::Kind::kSlot) > FlatCache::kUnwindScanMaxSlots);
    }
    // 4 (N+1, unwound): c1 deployed and written, fresh_a created, c0 modified (a third slot).
    const auto b4a = seal(b3.header, {{2, 3, fresh_a, 1'000'000'000}},
                          {create_tx(creator, 1, kInit), call_tx(caller, 2, c1, 5), call_tx(caller, 3, c0, 3)},
                          {kCreateGas, kSetGas, kSetGas});
    feed(b4a);
    // 4' (N+1'): its sibling, kept by the oracle as a branch it reorgs to directly.
    REQUIRE(oracle.engine->unwind_locked(3).has_value());
    const auto b4b = seal(b3.header, {{2, 3, fresh_b, 2'000'000'000}}, {call_tx(caller, 2, c0, 4)}, {kSetGas});
    for (Rig* r : nodes) REQUIRE(np(*r, b4b) == "ACCEPTED");
    const size_t live0 = on.pipe->flat_cache().live_entries();
    const auto nodes0 = on.pipe->shared_nodes().stats();
    const auto flat0 = on.pipe->flat_cache().stats();
    for (Rig* r : nodes) REQUIRE(fcu(*r, b4b.header.hash()) == "VALID");
    same(4);
    // On: nothing dropped, the tags at the new head, within 1% of the live entries.
    CHECK(on.pipe->flat_cache().stats().targeted == flat0.targeted + 1);
    CHECK(on.pipe->flat_cache().stats().clears == flat0.clears);
    CHECK(on.pipe->shared_nodes().stats().targeted == nodes0.targeted + 1);
    CHECK(on.pipe->shared_nodes().stats().clears == nodes0.clears);
    CHECK(on.pipe->shared_nodes().bytes() > 0);
    const size_t live1 = on.pipe->flat_cache().live_entries();
    CAPTURE(live0, live1);
    CHECK(live1 * 100 >= live0 * 99);
    CHECK(off.pipe->flat_cache().live_entries() < 1000);  // off: dropped whole, then refilled by 4' only
    CHECK(cache_is_db(on) > 0);
    {
        const auto rd = on.pipe->flat_cache().reader();
        AccountRow row{};
        const Hit h = rd.account(c1, row);
        CHECK(h != Hit::kPresent);  // the deploy is undone
        CHECK(rd.account(fresh_a, row) != Hit::kPresent);
    }
    // 5 (N+2): c0's slot 3 (fresh again), a transfer to fresh_a, and one to c1 that would run c1's code (a store
    // past 21,000 gas) if any cache still held the deploy.
    const auto b5 = seal(b4b.header, {},
                         {transfer(caller, 3, fresh_a, 1), transfer(caller, 4, c1, 1, 60'000), call_tx(caller, 5, c0, 3)},
                         {21'000, 21'000, kSetGas});
    feed(b5);
    CHECK(cache_is_db(on) > 0);
    for (Rig* r : nodes) CHECK(r->pipe->absent_for_test()->counters().bad == 0);
    bool any_bal = false;
    for (uint64_t n = 2; n <= 5; ++n) any_bal |= !std::get<2>(record(oracle, n)).empty();
    CHECK(any_bal);
}

TEST_CASE("BlockPipeline with the hot-state flags on answers transactions as it answers them without them",
          "[node][flatcache][pipeline]") {
    const auto tune = [](BlockPipeline::Config& pc) {
        pc.cache_policy = CachePolicy::kS3Fifo;
        pc.cache_owner_cap_pct = 20;
        pc.cache_write_through = true;
        pc.shared_node_cache_bytes = size_t{32} << 20;  // the trie nodes ride along
    };
    TxPair pair{kTight, /*with_pool=*/true, /*cached_fallback_every=*/0, /*respec=*/false, /*reuse_mode=*/2,
                /*respec_delay_us=*/0, /*acct_fold=*/false, /*respec_rounds=*/2, /*witness_defer=*/0,
                /*log_detail=*/true, tune};
    REQUIRE(pair.cached.pipe->flat_cache().policy() == CachePolicy::kS3Fifo);
    // refresh_head() at construction binds (and drops) the empty cache: the
    // clears the checks below discount.
    const uint64_t clears0 = pair.cached.pipe->flat_cache().stats().clears;
    std::mt19937_64 rng{29};
    pair.run(fund_all(pair), {});
    for (int blk = 0; blk < 8; ++blk) {
        pair.run({}, pair.random_txs(rng, 5 + rng() % 8));
        INFO("block " << pair.number);
        CHECK(pair.last.flat_acc_hits + pair.last.flat_slot_hits > 0);
    }
    for (int blk = 0; blk < 4; ++blk) {
        // the conflicts a sender chain makes: the captures of one block read
        // what another block's speculative workers wrote
        pair.run({}, pair.chained_txs(rng, 5 + rng() % 8));
    }
    CHECK(pair.cached.pipe->flat_cache().stats().write_throughs == pair.number - 1);
    CHECK(pair.cached.pipe->flat_cache().entries() > 0);
    CHECK(pair.cached.pipe->flat_cache().stats().clears == clears0);
}

// --spec-scout on, against the same node off. Without a flat cache every scout run meets a placeholder (the sender
// at least) and is discarded; with one, only the cold reads do. Either way every block ends as the off node's (root,
// witness, header, accounts), a wrong root is INVALID on both with the same computed root, and no block falls back.
// The independent block's transfers must all hold: a published placeholder capture (sender absent, no cache) would
// fail its check. Placeholders are answered on the workers, never on the thread that runs the serial pass.
// code_miss: every scout code read is a placeholder while the accounts are real, so a worker that kept its VM
// (evmone's per-VM CodeCache, keyed by code hash) would run the contract as empty code after the discard.
TEST_CASE("BlockPipeline with --spec-scout on: transfers and contract calls end as they do off",
          "[node][flatcache][pipeline][scout]") {
    const int shape = GENERATE(0, 1, 2);  // flat 0; flat kAmple; flat kAmple with code_miss
    const size_t flat = shape == 0 ? 0 : kAmple;
    const bool code_miss = shape == 2;
    const bool respec = GENERATE(false, true);
    CAPTURE(flat, code_miss, respec);
    std::atomic<uint64_t> placeholders{0};
    std::atomic<bool> on_engine{false};
    const auto engine_thread = std::this_thread::get_id();
    TxRig off{"scout_off", flat, false, true, true, 0, respec};
    TxRig on{"scout_on", flat, false, true, true, 0, respec, 2, 0, BlockPipeline::Config{}.parallel_account_fold, 2, 0,
             /*root_writes_only=*/false, /*log_detail=*/true,
             [](BlockPipeline::Config& pc) { pc.spec_scout = BlockPipeline::Config::Scout::kOn; }};
    on.hooks.scout_placeholder_for_test = [&] {
        placeholders.fetch_add(1, std::memory_order_relaxed);
        if (std::this_thread::get_id() == engine_thread) on_engine.store(true);
    };
    on.hooks.scout_code_miss_for_test = code_miss;
    const Signer creator{61};
    const std::vector<Signer> callers{Signer{62}, Signer{63}, Signer{64}};
    const std::vector<Signer> payers{Signer{65}, Signer{66}, Signer{67}};
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    std::vector<evmc::address> universe{creator.address, contract, addr(7)};
    for (const auto& s : callers) universe.push_back(s.address);
    for (const auto& s : payers) universe.push_back(s.address);
    for (uint64_t i = 0; i < 8; ++i) universe.push_back(addr(900 + i));
    std::vector<uint64_t> call_nonce(callers.size(), 0), pay_nonce(payers.size(), 0);
    uint64_t number = 1;
    uint64_t runs = 0, discard = 0, keys = 0, hits = 0, applied = 0;
    auto run = [&](const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
                   const std::vector<uint64_t>& used) {
        const auto parent = off.header(number);
        REQUIRE(parent == on.header(number));
        const auto bad_off = off.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        const auto bad_on = on.pipe->execute(make_gas_block(parent, w, txs, used, evmc::bytes32{}));
        REQUIRE(bad_off.status == BlockPipeline::Outcome::Status::kInvalid);
        CHECK(bad_on.status == BlockPipeline::Outcome::Status::kInvalid);
        CHECK(bad_on.validation_error == bad_off.validation_error);
        CHECK(bad_on.state_root == bad_off.state_root);
        runs += bad_on.us.scout_runs;
        discard += bad_on.us.scout_discard;
        keys += bad_on.us.scout_keys;
        hits += bad_on.us.scout_hit;
        const auto a = off.pipe->execute(make_gas_block(parent, w, txs, used, bad_off.state_root));
        REQUIRE(a.status == BlockPipeline::Outcome::Status::kValid);
        const auto b = on.pipe->execute(make_gas_block(parent, w, txs, used, bad_off.state_root));
        INFO("block " << number + 1 << ": " << b.validation_error);
        REQUIRE(b.status == BlockPipeline::Outcome::Status::kValid);
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(on.witness(number) == off.witness(number));
        CHECK(on.header(number) == off.header(number));
        CHECK(on.state(universe) == off.state(universe));
        CHECK_FALSE(a.reuse_fallback);
        CHECK_FALSE(b.reuse_fallback);
        runs += b.us.scout_runs;
        discard += b.us.scout_discard;
        keys += b.us.scout_keys;
        hits += b.us.scout_hit;
        applied += b.reuse_applied;
        return std::pair{a, b};
    };
    std::vector<silkworm::Withdrawal> fund;
    fund.push_back({0, 1, creator.address, 100'000'000});
    for (const auto& s : callers) fund.push_back({fund.size(), 1, s.address, 100'000'000});
    for (const auto& s : payers) fund.push_back({fund.size(), 1, s.address, 100'000'000});
    run(fund, {}, {});
    run({}, {create_tx(creator, 0, kInit)}, {kCreateGas});
    uint8_t slot = 1;
    for (int blk = 0; blk < 5; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        for (size_t c = 0; c < callers.size(); ++c) {
            for (int k = 0; k < 2; ++k) {  // a chain of two calls, each on a fresh slot
                txs.push_back(call_tx(callers[c], call_nonce[c]++, contract, slot++));
                used.push_back(kSetGas);
            }
        }
        for (size_t p = 0; p < payers.size(); ++p) {
            for (int k = 0; k < 2; ++k) {
                const evmc::address to = (blk + k) % 2 == 0 ? payers[(p + 1) % payers.size()].address
                                                            : addr(900 + (p + static_cast<size_t>(blk)) % 8);
                txs.push_back(transfer(payers[p], pay_nonce[p]++, to, 1 + static_cast<uint64_t>(blk)));
                used.push_back(21'000);
            }
        }
        run({}, txs, used);
    }
    {
        // Independent (and >= 4, so the block speculates): each sender once, each to a recipient no one else touches.
        std::vector<silkworm::Transaction> txs;
        for (size_t p = 0; p < payers.size(); ++p) txs.push_back(transfer(payers[p], pay_nonce[p]++, addr(950 + p), 3));
        for (size_t c = 0; c < callers.size(); ++c) txs.push_back(transfer(callers[c], call_nonce[c]++, addr(960 + c), 3));
        const auto [a, b] = run({}, txs, std::vector<uint64_t>(txs.size(), 21'000));
        INFO("applied off " << a.reuse_applied << " on " << b.reuse_applied << " ready off " << a.reuse_ready
                            << " on " << b.reuse_ready);
        CHECK(a.reuse_conflict == 0);
        CHECK(b.reuse_conflict == 0);
        CHECK(b.reuse_applied == a.reuse_applied);
        CHECK(b.reuse_applied == txs.size());
    }
    INFO("scout runs " << runs << " discarded " << discard << " keys " << keys << " hits " << hits << " applied " << applied
                       << " placeholders " << placeholders.load());
    CHECK(runs > 0);
    CHECK(discard > 0);
    CHECK(keys > 0);
    CHECK(hits > 0);
    CHECK(applied > 0);
    CHECK(placeholders.load() > 0);
    CHECK_FALSE(on_engine.load());
    if (flat == 0) CHECK(discard == runs);  // no cache: every scout run meets a placeholder
}
