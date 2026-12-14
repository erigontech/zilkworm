// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The bounded caches' clock eviction and the targeted unwind, driven on FlatCache
// and SharedNodeCache directly. The pipeline-level on/off byte identity is
// flat_cache_test.cpp's.

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstring>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/prefetch.hpp>

using namespace zilkworm::host;
using zilkworm::host::prefetch::SharedNodeCache;
using silkworm::Bytes;

namespace {

using Kind = FlatCache::Kind;
using Hit = FlatCache::Hit;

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
//! A row that differs with `n` in every field a row has (flat_cache_test's).
AccountRow row(uint64_t n) {
    AccountRow r;
    r.nonce = n;
    r.balance = intx::uint256{n} * 1000 + 1;
    if (n % 3 == 0) r.code_hash = h32(n);
    if (n % 4 == 0) r.storage_root = h32(n + 7);
    return r;
}
Bytes body(uint64_t n, size_t len) { return Bytes(len, static_cast<uint8_t>(n)); }

//! A write set of the shape apply() looks at.
BlockWriteSet make_ws(uint64_t number, const evmc::bytes32& block_hash, const evmc::bytes32& parent_hash) {
    BlockWriteSet ws{};
    ws.number = number;
    ws.block_hash = block_hash;
    ws.header.number = number;
    ws.header.parent_hash = parent_hash;
    return ws;
}

//! The smallest ClockMap the tests can drive: one key, one value, one cost.
struct TinyEntry {
    int v{0};
    bool used{true};
    bool dead{false};
};
struct TinyCharge {
    static size_t of(const int&, const TinyEntry&) noexcept { return 10; }
};
struct IntHash {
    size_t operator()(const int& k) const noexcept { return static_cast<size_t>(k) * size_t{0x9E3779B97F4A7C15ull}; }
};
using TinyMap =
    flat_cache_detail::ClockMap<int, TinyEntry, TinyCharge, flat_cache_detail::NoObserver, IntHash>;

//! The entries every shard holds, by key.
template <typename M>
std::vector<int> held(M& m) {
    std::vector<int> out;
    for (auto& sh : m.shards()) {
        std::lock_guard lk{sh.mu};
        for (const auto& [k, e] : sh.map) {
            if (!e.dead) out.push_back(k);
        }
    }
    return out;
}
template <typename M>
bool holds(M& m, int k) {
    for (const int x : held(m)) {
        if (x == k) return true;
    }
    return false;
}

}  // namespace

// ------------------------------------------------------------------ the policy

TEST_CASE("ClockMap by clock keeps a used entry through the budget it fits", "[node][cachepolicy]") {
    // One shard budget = 50 = five entries. All keys below are 0 mod 64: one
    // shard (std::hash<int> is the identity here).
    TinyMap m{3200, {}};
    auto& sh = m.shard_of(0);
    REQUIRE(m.shard_budget() == 50);
    for (int k = 0; k <= 4; ++k) REQUIRE(m.insert_locked(sh, k * 64, TinyEntry{k}));
    REQUIRE(held(m).size() == 5);
    // A sixth evicts the front of the clock, after the pass has cleared every
    // bit once.
    REQUIRE(m.insert_locked(sh, 5 * 64, TinyEntry{5}));
    REQUIRE(held(m).size() == 5);
    CHECK_FALSE(holds(m, 0));
    CHECK(holds(m, 5 * 64));
    CHECK(m.bytes() <= 50);
    CHECK(sh.evictions > 0);
}

TEST_CASE("the targeted unwind's dead shell keeps its queue spot, and the hand reclaims it",
          "[node][cachepolicy]") {
    // One shard budget = 50 = five entries; every key below is a multiple of
    // 64, so all of them land in the one shard.
    SECTION("by clock") {
        TinyMap m{3200, {}};
        auto& sh = m.shard_of(0);
        for (int k = 0; k < 5; ++k) REQUIRE(m.insert_locked(sh, k * 64, TinyEntry{k}));
        REQUIRE(held(m).size() == 5);
        auto* node = [&] {
            std::lock_guard lk{sh.mu};
            return &*sh.map.find(2 * 64);
        }();
        // One key dies in place: the queue slot still points at it, and its
        // bytes are gone. A shell the unwind left must stay where the hand
        // will pass, or the fresh entry that takes its place is live, charged
        // and in no queue -- unevictable, and the budget a lie.
        REQUIRE(m.mark_dead_locked(sh, 2 * 64));
        {
            std::lock_guard lk{sh.mu};
            CHECK(node->second.dead);
            size_t spots = 0;
            for (const auto* p : sh.clock) spots += p == &*node;
            CHECK(spots == 1);
            CHECK(sh.bytes == 40);  // the shard's own accounting (m.bytes() locks)
            CHECK(sh.map.size() == 5);  // the shell waits for the hand
        }
        // The unwind's revive paths take the shell's place and its spot with
        // it: still one pointer, still the queue's, still accounted.
        REQUIRE(m.insert_locked(sh, 2 * 64, TinyEntry{9}));
        {
            std::lock_guard lk{sh.mu};
            CHECK_FALSE(node->second.dead);
            size_t spots = 0;
            for (const auto* p : sh.clock) spots += p == &*node;
            CHECK(spots == 1);
            CHECK(sh.bytes == 50);
        }
        // And when it dies again the hand -- not a queue the shell was taken
        // out of -- reclaims it: the map shell is gone once the hand has been
        // round, and the budget holds.
        REQUIRE(m.mark_dead_locked(sh, 2 * 64));
        for (int k = 5; k < 8; ++k) (void)m.insert_locked(sh, k * 64, TinyEntry{k});
        {
            std::lock_guard lk{sh.mu};
            CHECK(sh.map.find(2 * 64) == sh.map.end());
            CHECK(sh.bytes <= 50);
        }
        CHECK_FALSE(holds(m, 2 * 64));
    }
}

// ------------------------------------------------------- FlatCache targeted unwind

TEST_CASE("FlatCache::targeted_unwind restores the keys the records name and keeps the rest",
          "[node][flatcache][cachepolicy]") {
    FlatCache c{1u << 24};
    const uint64_t head_number = 5;
    const auto head_hash = h32(5);
    const auto a1 = addr(1), a2 = addr(2), a3 = addr(3), a4 = addr(4);
    c.bind(head_number, head_hash);
    const uint64_t clears0 = c.stats().clears;  // bind's own drop of an empty cache
    REQUIRE(c.reader().active());
    {
        const FlatCache::Reader r = c.reader();
        r.fill_account(a1, row(11));
        r.fill_account(a2, row(12));
        r.fill_account(a3, row(13));
        r.fill_storage(a1, word(1), word(111));
        r.fill_storage(a1, word(2), word(222));
        r.fill_storage(a2, word(3), word(333));
        r.fill_storage(a3, word(5), word(555));  // a slot the record says nothing of
        r.fill_storage(a1, word(9), std::nullopt);  // an absence of a named account
        r.fill_account(a4, row(14));
        r.fill_storage(a4, word(7), word(777));  // a4 has no pre-row: unwind_to deletes its storage
        r.fill_code(h32(9), body(9, 40));
        CHECK(c.entries() == 11);
    }
    const uint64_t epoch = c.epoch();

    // One block rolled back: a1's row back to row(10), slot 1 to zero, slot 2 to a pre-value; a3 named with its pre-row
    // (modified: its unnamed slot is unchanged, kept); a4 created by the block (no pre-row): its unvouched slot goes.
    std::vector<UndoRecord> records;
    UndoRecord u{};
    u.accounts.emplace_back(a1, row(10));
    u.storage.emplace_back(a1, word(1), evmc::bytes32{});
    u.storage.emplace_back(a1, word(2), word(22));
    u.accounts.emplace_back(a3, row(13));
    u.accounts.emplace_back(a4, std::nullopt);
    records.push_back(std::move(u));

    c.targeted_unwind(records, head_number, head_hash, head_number - 1, h32(4));
    CHECK(c.stats().targeted == 1);
    CHECK(c.reader().active());  // the tag moved to the head the unwind leaves
    CHECK(c.epoch() != epoch);   // readers taken before are inert; new ones are served
    {
        const FlatCache::Reader r = c.reader();
        AccountRow out;
        CHECK(r.account(a1, out) == Hit::kPresent);
        CHECK(out == row(10));
        CHECK(r.account(a2, out) == Hit::kPresent);  // not named: kept
        CHECK(out == row(12));
        CHECK(r.account(a3, out) == Hit::kPresent);  // named with its pre-row: restored
        CHECK(out == row(13));
        evmc::bytes32 slot3;
        CHECK(r.storage(a3, word(5), slot3) == Hit::kPresent);  // modified account, unnamed slot: kept
        CHECK(slot3 == word(555));
        CHECK(r.account(a4, out) == Hit::kAbsent);
        CHECK(r.storage(a4, word(7), slot3) == Hit::kMiss);  // swept
        evmc::bytes32 slot_out;
        CHECK(r.storage(a1, word(1), slot_out) == Hit::kAbsent);
        CHECK(r.storage(a1, word(2), slot_out) == Hit::kPresent);
        CHECK(slot_out == word(22));
        // The absence of a named account stays an absence: no row before the
        // unwind is no row after, whether a delete took the account's slots
        // from the flat tables or not. A miss would ask the database for the
        // same answer.
        CHECK(r.storage(a1, word(9), slot_out) == Hit::kAbsent);
        CHECK(r.storage(a2, word(3), slot_out) == Hit::kPresent);  // not named: kept
        CHECK(slot_out == word(333));
        CHECK(r.code(h32(9)) != nullptr);  // code is content-addressed: nothing to unwind
    }
    CHECK(c.stats().clears == clears0);  // nothing was dropped
    CHECK(c.stats().wipes >= 1);   // a4's sweep
    // a4's dead shell is no row of any head: the walk yields live entries only. Four accounts, five slots
    // (a1's two named and its absence, a2's, a3's), one body.
    size_t walked_accounts = 0, walked_slots = 0, walked_codes = 0;
    CHECK(c.for_each(
        [&](const evmc::address&, bool, const AccountRow&) {
            ++walked_accounts;
            return true;
        },
        [&](const evmc::address&, const evmc::bytes32&, bool, const evmc::bytes32&) {
            ++walked_slots;
            return true;
        },
        [&](const evmc::bytes32&, ByteView) {
            ++walked_codes;
            return true;
        }));
    CHECK(walked_accounts == 4);
    CHECK(walked_slots == 5);
    CHECK(c.live_entries() == 10);
    CHECK(walked_codes == 1);
    // A further record of the same key, from the block before, wins.
    std::vector<UndoRecord> older;
    UndoRecord u2{};
    u2.accounts.emplace_back(a1, row(9));
    older.push_back(std::move(u2));
    c.targeted_unwind(older, head_number - 1, h32(4), head_number - 2, h32(3));
    CHECK(c.stats().targeted == 2);
    {
        const FlatCache::Reader r = c.reader();
        AccountRow out;
        CHECK(r.account(a1, out) == Hit::kPresent);
        CHECK(out == row(9));
    }
    // From any other tag, nothing happens.
    c.targeted_unwind(older, 99, h32(99), 98, h32(98));
    CHECK(c.stats().targeted == 2);

    // A dead shell may not reach the slot registry twice: the next block zeroes a4's shell key again and a4 holds
    // another slot, whose count is the registry's one. A sub for the shell would take it, and the delete after
    // would skip the wipe it gates: slot 8 would survive stale.
    {
        const FlatCache::Reader r = c.reader();
        r.fill_storage(a4, word(8), word(888));
    }
    BlockWriteSet ws4 = make_ws(head_number - 1, h32(4), h32(3));
    ws4.storage.emplace_back(a4, word(7), evmc::bytes32{});  // the shell's key, zero again
    c.apply(ws4);
    const uint64_t wipes_before = c.stats().wipes;
    BlockWriteSet ws5 = make_ws(head_number, h32(5), h32(4));
    ws5.accounts.emplace_back(a4, std::nullopt);
    c.apply(ws5);
    CAPTURE(wipes_before, c.stats().wipes);
    {
        const FlatCache::Reader r = c.reader();
        evmc::bytes32 out{};
        CHECK(r.storage(a4, word(8), out) == Hit::kAbsent);  // wiped to an absence, not erased
        AccountRow out_a{};
        CHECK(r.account(a4, out_a) == Hit::kAbsent);       // the delete is held
    }
}

TEST_CASE("FlatCache::targeted_unwind applies the records of one call head first: the oldest value wins",
          "[node][flatcache][cachepolicy]") {
    FlatCache c{1u << 24};
    c.bind(5, h32(5));
    const auto a1 = addr(1);
    {
        const FlatCache::Reader r = c.reader();
        r.fill_account(a1, row(11));
        r.fill_storage(a1, word(1), word(111));
    }
    // Two blocks rolled back in one call: the newer block's record first, the
    // older's last -- what unwind_to leaves the database holding, which is the
    // last one written.
    std::vector<UndoRecord> records;
    UndoRecord newer{};
    newer.accounts.emplace_back(a1, row(10));
    newer.storage.emplace_back(a1, word(1), word(110));
    UndoRecord older{};
    older.accounts.emplace_back(a1, row(9));
    older.storage.emplace_back(a1, word(1), word(90));
    records.push_back(std::move(newer));
    records.push_back(std::move(older));
    c.targeted_unwind(records, 5, h32(5), 3, h32(3));
    CHECK(c.stats().targeted == 1);
    const FlatCache::Reader r = c.reader();
    AccountRow out;
    CHECK(r.account(a1, out) == Hit::kPresent);
    CHECK(out == row(9));  // the older block's pre-row, not the newer's
    evmc::bytes32 slot{};
    CHECK(r.storage(a1, word(1), slot) == Hit::kPresent);
    CHECK(slot == word(90));
}

TEST_CASE("the targeted unwind keeps a big flat cache for modified accounts, drops it whole when a deleted "
          "account's sweep would walk too much, and keeps it when nothing needs the walk",
          "[node][flatcache][cachepolicy]") {
    // A slot table past the sweep's bound, of accounts the registry holds.
    FlatCache big{size_t{96} << 20};  // the slots' share holds > kUnwindScanMaxSlots rows
    big.bind(5, h32(5));
    constexpr uint64_t kSlots = FlatCache::kUnwindScanMaxSlots + 16;
    {
        const FlatCache::Reader r = big.reader();
        for (uint64_t i = 0; i < kSlots; ++i) {
            r.fill_storage(addr(1 + i % 97), word(i), word(i));
        }
    }
    REQUIRE(big.entries() >= kSlots);
    {
        const FlatCache::Reader r = big.reader();
        evmc::bytes32 out{};
        REQUIRE(r.storage(addr(1 + 3 % 97), word(3), out) == Hit::kPresent);
    }
    // A modified account (pre-row present) with an unnamed present slot: no sweep, nothing goes.
    const size_t live0 = big.live_entries();
    const uint64_t big_wipes0 = big.stats().wipes;
    std::vector<UndoRecord> modified;
    UndoRecord um{};
    um.accounts.emplace_back(addr(1), row(10));
    um.storage.emplace_back(addr(1), word(0), word(5));  // named: point-updated
    modified.push_back(std::move(um));
    big.targeted_unwind(modified, 5, h32(5), 4, h32(4));
    CHECK(big.stats().targeted == 1);
    CHECK(big.stats().wipes == big_wipes0);
    CHECK(big.live_entries() == live0);
    {
        const FlatCache::Reader r = big.reader();
        evmc::bytes32 out{};
        CHECK(r.storage(addr(1), word(0), out) == Hit::kPresent);
        CHECK(out == word(5));
        CHECK(r.storage(addr(1), word(97), out) == Hit::kPresent);  // unnamed: kept
        CHECK(out == word(97));
    }
    // addr(1) created by the block (no pre-row): its unvouched present slots need the walk, past the bound.
    std::vector<UndoRecord> records;
    UndoRecord u{};
    u.accounts.emplace_back(addr(1), std::nullopt);
    records.push_back(std::move(u));
    big.targeted_unwind(records, 4, h32(4), 3, h32(3));
    CHECK(big.stats().targeted == 1);          // not applied: the walk was refused
    CHECK(big.entries() == 0);                 // everything went instead
    CHECK_FALSE(big.reader().active());        // untagged until the next bind
    CHECK_FALSE(big.tag().valid);
    big.bind(3, h32(3));
    CHECK(big.reader().active());

    // The same cache short of the bound: the sweep walks, and only the keys it
    // cannot vouch for go.
    FlatCache small{size_t{8} << 20};
    small.bind(5, h32(5));
    {
        const FlatCache::Reader r = small.reader();
        r.fill_storage(addr(1), word(1), word(111));
        r.fill_storage(addr(1), word(2), word(222));
    }
    std::vector<UndoRecord> named;
    UndoRecord u2{};
    u2.accounts.emplace_back(addr(1), std::nullopt);  // created by the block
    u2.storage.emplace_back(addr(1), word(1), evmc::bytes32{});  // slot 1 was zero before
    named.push_back(std::move(u2));
    small.targeted_unwind(named, 5, h32(5), 4, h32(4));
    CHECK(small.stats().targeted == 1);
    CHECK(small.tag().valid);
    {
        const FlatCache::Reader r = small.reader();
        evmc::bytes32 out{};
        CHECK(r.storage(addr(1), word(1), out) == Hit::kAbsent);  // the record's pre-value
        CHECK(r.storage(addr(1), word(2), out) == Hit::kMiss);    // unvouched present of a deleted account: let go
    }

    // And when the records name only accounts without a present row held, no
    // sweep runs at all: everything the keys do not name is kept.
    FlatCache cold{size_t{8} << 20};
    cold.bind(5, h32(5));
    {
        const FlatCache::Reader r = cold.reader();
        r.fill_account(addr(7), row(77));
        r.fill_storage(addr(9), word(1), word(999));  // held, but addr(9) is not named
    }
    std::vector<UndoRecord> elsewhere;
    UndoRecord u3{};
    u3.accounts.emplace_back(addr(7), row(70));  // named; no present slots of its are held
    u3.storage.emplace_back(addr(8), word(1), word(81));  // named; not held
    elsewhere.push_back(std::move(u3));
    const uint64_t wipes0 = cold.stats().wipes;
    cold.targeted_unwind(elsewhere, 5, h32(5), 4, h32(4));
    CHECK(cold.stats().targeted == 1);
    CHECK(cold.stats().wipes == wipes0);  // no scan ran
    {
        const FlatCache::Reader r = cold.reader();
        AccountRow held{};
        CHECK(r.account(addr(7), held) == Hit::kPresent);
        CHECK(held == row(70));
        evmc::bytes32 slot_out{};
        CHECK(r.storage(addr(9), word(1), slot_out) == Hit::kPresent);  // untouched: kept
        CHECK(slot_out == word(999));
    }
}

// ------------------------------------------------- SharedNodeCache targeted unwind

TEST_CASE("SharedNodeCache::targeted_unwind restores the positions the records name and keeps the rest",
          "[node][cachepolicy]") {
    SharedNodeCache c{1u << 20};
    const auto parent = h32(6);
    c.bind(6, parent);
    const auto owner = h32(1);  // a storage trie; owner 0 is the account trie
    const std::vector<std::pair<evmc::bytes32, std::vector<uint8_t>>> ps{
        {{owner}, {}}, {{owner}, {1}}, {{owner}, {1, 2}}, {{evmc::bytes32{}}, {}}, {{owner}, {3}}};
    for (size_t i = 0; i < ps.size(); ++i) {
        const uint8_t one_byte = static_cast<uint8_t>(i + 1);
        c.fill(ps[i].first, ps[i].second, h32(100 + i), Bytes{&one_byte, 1});
    }
    REQUIRE(c.entries() == ps.size());

    // One block rolled back: position {1} held a stub row again -- a leaf
    // stub, tag and preimage, which the unwind puts back into the database
    // verbatim but the cache lets go (a read expands a stub from the
    // preimages, which the record does not carry); {1,2} was empty before;
    // {3} goes back to the plain row the record carries; the others are
    // untouched.
    std::vector<UndoRecord> records;
    UndoRecord u{};
    UndoRecord::NodeUndo n1{};
    n1.owner = owner;
    n1.path_len = 1;
    n1.path[0] = 1;
    n1.present = true;
    static const uint8_t fp_bytes[]{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
    n1.raw.assign(fp_bytes, fp_bytes + sizeof fp_bytes);  // fp(8)
    n1.raw.push_back(kStubAccount);                       // a real leaf stub: tag ‖ address(20)
    for (const uint8_t b : addr(1).bytes) n1.raw.push_back(b);
    CHECK(n1.raw.size() == kRowHash + 1 + sizeof addr(1).bytes);
    CHECK(is_stub_payload(ByteView{n1.raw.data() + kRowHash, n1.raw.size() - kRowHash}));
    UndoRecord::NodeUndo n2{};
    n2.owner = owner;
    n2.path_len = 2;
    n2.path[0] = 1;
    n2.path[1] = 2;
    n2.present = false;
    UndoRecord::NodeUndo n3{};
    n3.owner = owner;
    n3.path_len = 1;
    n3.path[0] = 3;
    n3.present = true;
    static const uint8_t plain_bytes[]{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x0A, 0x0B};
    n3.raw.assign(plain_bytes, plain_bytes + sizeof plain_bytes);  // fp(8) ‖ payload(2)
    u.nodes.push_back(n1);
    u.nodes.push_back(n2);
    u.nodes.push_back(n3);
    records.push_back(std::move(u));

    c.targeted_unwind(records, 6, parent, 5, h32(5));
    CHECK(c.stats().targeted == 1);
    CHECK(c.tag().valid);
    CHECK(c.tag().number == 5);
    // The stub's position is let go: a miss reads the database, which expands
    // the stub from the preimages the record does not carry.
    CHECK_FALSE(c.lookup(owner, ps[1].second).has_value());
    CHECK_FALSE(c.lookup(owner, ps[2].second).has_value());  // was empty before: gone
    const auto held3 = c.lookup(owner, ps[4].second);
    REQUIRE(held3.has_value());                // the plain row: verbatim
    evmc::bytes32 fp_expect{};
    for (size_t i = 0; i < 8; ++i) fp_expect.bytes[i] = n3.raw[i];
    CHECK(held3->first == fp_expect);          // the row's fp
    CHECK(held3->second == Bytes{n3.raw.data() + 8, 2});  // its payload
    CHECK(c.lookup(owner, ps[0].second).has_value());        // untouched: kept
    CHECK(c.lookup(evmc::bytes32{}, ps[3].second).has_value());
    // The dead shell ps[2] left is not a row of any head: what a dump's walk
    // yields is the live entries only, so a dump taken over the shells (a
    // targeted unwind landed while a shutdown dump was pending) never carries
    // a pre-unwind row as a live one.
    size_t walked = 0;
    CHECK(c.for_each([&](std::string_view, const evmc::bytes32&, ByteView) {
        ++walked;
        return true;
    }));
    CHECK(walked == 3);
    // From any other tag, nothing happens.
    c.targeted_unwind(records, 99, h32(99), 98, h32(98));
    CHECK(c.stats().targeted == 1);

    // The block after the unwind rewrites the emptied position: the shell
    // comes back as the fresh node -- served, accounted, and in the queue the
    // hand passes, which the next fills' evictions prove.
    BlockWriteSet ws6 = make_ws(6, h32(6), h32(5));
    BlockWriteSet::NodePut np{};
    np.owner = owner;
    np.hash = h32(7);
    np.rlp = Bytes{0x42};
    np.path_len = 2;
    np.path[0] = 1;
    np.path[1] = 2;
    ws6.nodes_put.push_back(np);
    c.apply(ws6);
    const auto revived = c.lookup(owner, ps[2].second);
    REQUIRE(revived.has_value());
    // What a read of the database hands back: the hash's fingerprint, tail zero.
    evmc::bytes32 revived_fp{};
    std::memcpy(revived_fp.bytes, h32(7).bytes, kRowHash);
    CHECK(revived->first == revived_fp);
    CHECK(revived->second == Bytes{0x42});
    walked = 0;
    CHECK(c.for_each([&](std::string_view, const evmc::bytes32&, ByteView) {
        ++walked;
        return true;
    }));
    CHECK(walked == 4);
}
