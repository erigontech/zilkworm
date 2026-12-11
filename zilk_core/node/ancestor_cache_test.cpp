// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The ancestors of a block, kept across blocks (ancestor_cache.hpp), and the DirectState entry points
// that take hashes already computed (insert_header(header, hash), insert_block_hash(es)).
//
// What has to hold is equivalence: BlockPipeline used to read the 256 headers before a block from the
// database, decode them, hash them and insert them into each DirectState one by one, and what BLOCKHASH
// and read_header answer after that is what the cache and the new entry points must leave. So every
// check here compares with that old path, written out below as read_old(), and not with what the new
// code believes. The cache's own rules (rebuild on any head it does not hold, advance only by a child
// that landed, keep only a chain) are checked against the database after every step.
//
// The second half runs whole blocks through BlockPipeline::execute: a contract stores BLOCKHASH(number - k)
// for the k each transaction picks, so the state root of every block depends on every position of the
// window -- in the speculative workers (4 of them, applying their captures) and in the serial pass. The
// same blocks run on two nodes, one reading its ancestors from the database for every block and one keeping
// them, through a reorg and an unwind; the kept set is made wrong, to see that no verdict of INVALID rests
// on it; and the pool's pre-warm, which reads the set from its own thread, runs on both kinds of node.
// The last case does all of that at once, in a seeded random order (blocks, unwinds, the same blocks applied
// again, blocks that are invalid, a kept set that is forged), because a cache is a state machine and its
// bugs are in the order of events more than in any one of them.
//
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

#include <evmone_precompiles/secp256k1.hpp>

#include <zilk_core/core/common_zz/data_byte_count.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/ancestor_cache.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;
using namespace intx::literals;
using silkworm::BlockHeader;
using silkworm::Bytes;
using silkworm::ByteView;
using silkworm::cmd::state_transition::RootChecker;
using zilkworm::BlockHashEntry;
using zilkworm::DirectState;

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_anc_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++) + ".mdbx");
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
        o.retention = 512;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

evmc::bytes32 rnd32(std::mt19937_64& g) {
    evmc::bytes32 h{};
    for (int i = 0; i < 4; ++i) {
        const uint64_t v = g();
        std::memcpy(h.bytes + 8 * i, &v, 8);
    }
    return h;
}

//! A header of one of the five shapes a block's RLP takes (each field after the base fee exists only
//! if the one before it does): 0 none, 1 London, 2 Shanghai, 3 Cancun, 4 Prague.
BlockHeader make_header(uint64_t number, const evmc::bytes32& parent, std::mt19937_64& g, int shape) {
    BlockHeader h;
    h.parent_hash = parent;
    h.ommers_hash = silkworm::kEmptyListHash;
    for (auto& b : h.beneficiary.bytes) b = static_cast<uint8_t>(g());
    h.state_root = rnd32(g);
    h.transactions_root = rnd32(g);
    h.receipts_root = rnd32(g);
    for (auto& b : h.logs_bloom) b = static_cast<uint8_t>(g());
    h.difficulty = shape == 0 ? intx::uint256{g() % 1000} : intx::uint256{0};
    h.number = number;
    h.gas_limit = 30'000'000;
    h.gas_used = g() % 30'000'000;
    h.timestamp = 1'700'000'000 + 12 * number;
    h.extra_data.resize(g() % 33);
    for (auto& b : h.extra_data) b = static_cast<uint8_t>(g());
    h.prev_randao = rnd32(g);
    for (auto& b : h.nonce) b = shape == 0 ? static_cast<uint8_t>(g()) : uint8_t{0};
    if (shape >= 1) h.base_fee_per_gas = intx::uint256{1'000'000'000u + g() % 9'000'000'000u};
    if (shape >= 2) h.withdrawals_root = rnd32(g);
    if (shape >= 3) {
        h.blob_gas_used = (g() % 7) * 131072;
        h.excess_blob_gas = g() % 50'000'000;
        h.parent_beacon_block_root = rnd32(g);
    }
    if (shape >= 4) h.requests_hash = rnd32(g);
    return h;
}

//! `n` linked headers from `first` (the first one's parent is `parent`). The shape depends on the number,
//! so every window of 256 holds all five.
std::vector<BlockHeader> make_chain(uint64_t first, size_t n, uint64_t seed, evmc::bytes32 parent = {}) {
    std::mt19937_64 g{seed};
    std::vector<BlockHeader> v;
    v.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        v.push_back(make_header(first + i, parent, g, static_cast<int>(((first + i) / 40) % 5)));
        parent = v.back().hash();
    }
    return v;
}

Bytes encoded(const BlockHeader& h) {
    Bytes b;
    silkworm::rlp::encode(b, h);
    return b;
}

//! What the commit and the importers leave in the database for these blocks: a row each, the canonical hash,
//! and (unless `head` is false) the meta naming the last one as the head.
void store(HostDb& db, const std::vector<BlockHeader>& hs, bool head = true) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    for (const auto& h : hs) {
        const Bytes rlp = encoded(h);
        REQUIRE(db.put_header(*w, h.number, ByteView{rlp}).has_value());
        REQUIRE(db.put_canonical(*w, h.number, h.hash()).has_value());
    }
    if (head) {
        Meta m{};
        m.head = hs.back().number;
        m.head_hash = hs.back().hash();
        REQUIRE(db.put_meta(*w, m).has_value());
    }
    REQUIRE(w->commit().has_value());
}

struct Holder {
    std::vector<uint8_t> blob;
    DirectState state;
    Holder() : blob{DirectState::build_blob_from_accounts({}, {}, {})}, state{std::span<uint8_t>{blob.data(), blob.size()}} {
        REQUIRE(state.sanitize());
    }
};

//! The ancestors of block `number` as BlockPipeline read them before the cache existed: this is that loop,
//! verbatim, with the state it filled.
struct Old {
    std::vector<BlockHeader> ancestors;
    std::unique_ptr<Holder> state = std::make_unique<Holder>();
};
Old read_old(const HostDb& db, const HostDb::Txn& txn, uint64_t number, uint32_t count = 256) {
    Old o;
    const uint64_t first = number > count ? number - count : 1;
    for (uint64_t n = first; n < number; ++n) {
        auto rlp = db.get_header_rlp(txn, n);
        if (!rlp) continue;
        BlockHeader h;
        ByteView v{*rlp};
        if (!silkworm::rlp::decode(v, h)) continue;
        o.state->state.insert_header(h, h.hash());  // the host's window, as the old loop's insert_header filled it
        o.ancestors.push_back(h);
    }
    return o;
}

//! The states BlockPipeline now builds from a set: the main state takes every header with its hash, a
//! speculative worker's takes the hashes alone.
std::unique_ptr<Holder> main_state(const AncestorSet& s) {
    auto h = std::make_unique<Holder>();
    for (size_t i = 0; i < s.headers.size(); ++i) h->state.insert_header(s.headers[i], entry_hash(s.hashes[i]));
    return h;
}
std::unique_ptr<Holder> worker_state(const AncestorSet& s) {
    auto h = std::make_unique<Holder>();
    h->state.insert_block_hashes(s.hashes);
    return h;
}

//! BLOCKHASH and read_header of `a` and `b` agree for every number in [0, hi] and at the ends of the range, as
//! the block `exec` asks it (zilkworm's get_block_hash takes the executing block's header: the host answers from
//! its hash window, a state with headers only by walking them back from exec's parent).
void same_blockhash(const DirectState& a, const DirectState& b, const BlockHeader& exec, uint64_t hi) {
    bool all = true;
    for (uint64_t n = 0; n <= hi; ++n) all = all && a.get_block_hash(exec, n) == b.get_block_hash(exec, n);
    CHECK(all);
    CHECK(a.get_block_hash(exec, UINT64_MAX) == b.get_block_hash(exec, UINT64_MAX));
}
void same_headers(const DirectState& a, const DirectState& b, const std::vector<BlockHeader>& hs) {
    bool all = true;
    for (const auto& h : hs) all = all && a.read_header(h.number, h.hash()) == b.read_header(h.number, h.hash());
    CHECK(all);
    CHECK(a.read_header(1, evmc::bytes32{}) == b.read_header(1, evmc::bytes32{}));
}

//! What the set holds, against what the old loop produced for the same block.
void same_as_old(const AncestorSet& s, const Old& o) {
    REQUIRE(s.headers.size() == o.ancestors.size());
    CHECK(s.headers == o.ancestors);
    REQUIRE(s.hashes.size() == s.headers.size());
    bool hashes_ok = true;
    for (size_t i = 0; i < s.headers.size(); ++i) {
        hashes_ok = hashes_ok && s.hashes[i].block_number == s.headers[i].number && entry_hash(s.hashes[i]) == s.headers[i].hash();
    }
    CHECK(hashes_ok);
}

}  // namespace

// ---------------------------------------------------------------------------------------------------------
// DirectState
// ---------------------------------------------------------------------------------------------------------

TEST_CASE("DirectState: hashes handed in answer BLOCKHASH and read_header as insert_header does",
          "[node][ancestors][direct-state]") {
    const uint64_t head = GENERATE(0u, 1u, 2u, 255u, 256u, 257u, 300u, 700u);
    CAPTURE(head);
    TempDb tmp{"ds"};
    auto db = tmp.open();
    const uint64_t number = head + 1;  // the block being executed
    const auto chain = make_chain(1, std::max<uint64_t>(head, 1), 7 + head);
    store(*db, chain);
    auto txn = db->begin_read();
    REQUIRE(txn.has_value());
    const Old old = read_old(*db, *txn, number);
    const evmc::bytes32 head_hash = head == 0 ? evmc::bytes32{} : chain[head - 1].hash();
    AncestorCache cache{256, true};
    AncestorCache::How how{};
    const auto set = cache.for_head(*db, *txn, head, head_hash, how);
    REQUIRE(set != nullptr);
    same_as_old(*set, old);

    const auto main = main_state(*set);
    const auto worker = worker_state(*set);
    BlockHeader exec;  // the block being executed, as the EVM's BLOCKHASH sees it
    exec.number = number;
    exec.parent_hash = head_hash;
    // BLOCKHASH: every number, in and out of the window, in and out of the chain.
    same_blockhash(old.state->state, main->state, exec, head + 300);
    same_blockhash(old.state->state, worker->state, exec, head + 300);
    // read_header: the main state answers for every ancestor, as before.
    same_headers(old.state->state, main->state, old.ancestors);
    // ...and for the window the way the EVM sees it: BLOCKHASH(n) is the hash of the header n.
    for (const auto& h : old.ancestors) REQUIRE(worker->state.get_block_hash(exec, h.number) == h.hash());
    // A worker never keeps a header (it asks for none): read_header is what it always was for a state that
    // was not given one.
    for (const auto& h : old.ancestors) REQUIRE_FALSE(worker->state.read_header(h.number, h.hash()).has_value());
}

TEST_CASE("DirectState: insert_header with the hash is insert_header", "[node][ancestors][direct-state]") {
    std::mt19937_64 g{99};
    Holder a, b;
    evmc::bytes32 parent{};
    for (uint64_t n = 10; n < 30; ++n) {
        const BlockHeader h = make_header(n, parent, g, static_cast<int>(n % 5));
        a.state.insert_header(h);
        b.state.insert_header(h, h.hash());
        parent = h.hash();
    }
    BlockHeader exec;  // block 30, child of the last: the header walk reaches every inserted header
    exec.number = 30;
    exec.parent_hash = parent;
    same_blockhash(a.state, b.state, exec, 40);
    // read_header looks a header up by its hash alone.
    bool all = true;
    std::mt19937_64 g2{99};
    parent = {};
    for (uint64_t n = 10; n < 30; ++n) {
        const BlockHeader h = make_header(n, parent, g2, static_cast<int>(n % 5));
        all = all && a.state.read_header(n, h.hash()) == b.state.read_header(n, h.hash()) && b.state.read_header(n, h.hash()) == h;
        parent = h.hash();
    }
    CHECK(all);
}

TEST_CASE("DirectState: insert_block_hashes ends as repeated insert_header calls do, in any order",
          "[node][ancestors][direct-state]") {
    std::mt19937_64 g{5};
    // Numbers in the order they are inserted: ascending, descending, shuffled, with repeats (a second hash
    // for a number replaces the first), and with a first part already in the state.
    const std::vector<std::vector<uint64_t>> orders{
        {1, 2, 3, 4, 5, 6, 7, 8},
        {8, 7, 6, 5, 4, 3, 2, 1},
        {5, 3, 9, 1, 7, 2, 8},
        {4, 4, 4},
        {1, 2, 2, 3, 3, 3, 9},
        {3, 9, 3, 1, 9, 1, 5, 5},
        {},
    };
    for (const auto& order : orders) {
        for (const bool seeded : {false, true}) {
            CAPTURE(order, seeded);
            Holder old, fresh;
            std::vector<BlockHashEntry> entries;
            if (seeded) {
                // Something already there: some numbers of the window, one of them again below.
                for (const uint64_t n : {2u, 6u, 11u}) {
                    const BlockHeader h = make_header(n, rnd32(g), g, 1);
                    old.state.insert_header(h, h.hash());
                    fresh.state.insert_header(h, h.hash());
                }
            }
            for (const uint64_t n : order) {
                const BlockHeader h = make_header(n, rnd32(g), g, 1);  // a different header (hash) every time
                old.state.insert_header(h, h.hash());
                entries.push_back(block_hash_entry(n, h.hash()));
            }
            fresh.state.insert_block_hashes(entries);
            BlockHeader exec;  // above every number inserted: the windows answer
            exec.number = 15;
            same_blockhash(old.state, fresh.state, exec, 14);
        }
    }
    // The single entry point too.
    Holder a, b;
    for (const uint64_t n : {7u, 3u, 7u, 5u}) {
        const BlockHeader h = make_header(n, rnd32(g), g, 1);
        a.state.insert_header(h, h.hash());
        b.state.insert_block_hash(n, h.hash());
    }
    BlockHeader exec;
    exec.number = 11;
    same_blockhash(a.state, b.state, exec, 10);
}

// ---------------------------------------------------------------------------------------------------------
// AncestorCache
// ---------------------------------------------------------------------------------------------------------

TEST_CASE("AncestorCache: a window read from the database is what the pipeline always read",
          "[node][ancestors][cache]") {
    const uint64_t head = GENERATE(0u, 1u, 2u, 255u, 256u, 257u, 300u);
    const uint32_t count = GENERATE(256u, 4u);
    CAPTURE(head, count);
    TempDb tmp{"read"};
    auto db = tmp.open();
    const auto chain = make_chain(1, std::max<uint64_t>(head, 1), 11 + head);
    store(*db, chain);
    const evmc::bytes32 head_hash = head == 0 ? evmc::bytes32{} : chain[head - 1].hash();
    auto txn = db->begin_read();
    REQUIRE(txn.has_value());

    AncestorCache cache{count, true};
    AncestorCache::How how{};
    const auto set = cache.for_head(*db, *txn, head, head_hash, how);
    REQUIRE(set != nullptr);
    CHECK(how == AncestorCache::How::kRebuilt);
    CHECK(set->head_number == head);
    CHECK(set->head_hash == head_hash);
    same_as_old(*set, read_old(*db, *txn, head + 1, count));
    if (head == 0) {
        CHECK(set->headers.empty());  // nothing to execute on: the pipeline answers kNotFound, as before
        CHECK_FALSE(set->chained);
        CHECK(cache.get() == nullptr);
    } else {
        CHECK(set->headers.size() == std::min<uint64_t>(head, count));
        CHECK(set->chained);
        // The second block on this head finds it ready: the very same object, nothing read.
        AncestorCache::How again{};
        const auto second = cache.for_head(*db, *txn, head, head_hash, again);
        CHECK(again == AncestorCache::How::kHit);
        CHECK(second == set);
        CHECK(cache.get() == set);
    }
}

// The window's first block: count back, but never below 0 -- BLOCKHASH is legal
// for every number below the block, 0 included, and a chain that starts at
// genesis needs the genesis header's state root for its first check.
TEST_CASE("AncestorCache: the window starts at block 0, not 1", "[node][ancestors][cache]") {
    AncestorCache c64{64, true};
    CHECK(c64.first_for(1) == 0);
    CHECK(c64.first_for(64) == 0);
    CHECK(c64.first_for(65) == 1);
    CHECK(c64.first_for(1000) == 936);
    AncestorCache c256{256, true};
    CHECK(c256.first_for(1) == 0);
    CHECK(c256.first_for(256) == 0);
    CHECK(c256.first_for(257) == 1);
    AncestorCache off{256, false};
    CHECK(off.first_for(1) == 0);  // the window's shape does not depend on the cache being kept
}

TEST_CASE("AncestorCache: a database that starts above block 1 still has a window", "[node][ancestors][cache]") {
    TempDb tmp{"start"};
    auto db = tmp.open();
    // Imported at height 900: rows 900.. only, and the head is 1000.
    const auto chain = make_chain(900, 101, 3);
    store(*db, chain);
    auto txn = db->begin_read();
    REQUIRE(txn.has_value());
    AncestorCache cache{256, true};
    AncestorCache::How how{};
    const auto set = cache.for_head(*db, *txn, 1000, chain.back().hash(), how);
    same_as_old(*set, read_old(*db, *txn, 1001));
    CHECK(set->headers.size() == 101);  // the 155 rows below are missing, which is not a hole in the window
    CHECK(set->chained);
    CHECK(cache.get() == set);
}

TEST_CASE("AncestorCache: advance follows the database, block by block, for longer than the window",
          "[node][ancestors][cache]") {
    TempDb tmp{"adv"};
    auto db = tmp.open();
    auto chain = make_chain(1, 300, 21);
    store(*db, chain);
    AncestorCache cache{256, true};
    AncestorCache::How how{};
    {
        auto txn = db->begin_read();
        REQUIRE(txn.has_value());
        (void)cache.for_head(*db, *txn, 300, chain.back().hash(), how);
        REQUIRE(how == AncestorCache::How::kRebuilt);
    }
    std::mt19937_64 g{77};
    const AncestorCache uncached{256, false};
    AncestorCache reference{256, false};
    size_t hits = 0;
    for (uint64_t n = 301; n <= 301 + 700; ++n) {
        // The block lands: its row, its canonical hash and the meta in one write transaction, then the commit calls advance().
        BlockHeader next = make_header(n, chain.back().hash(), g, static_cast<int>((n / 40) % 5));
        chain.push_back(next);
        store(*db, {next});
        cache.advance(next);

        auto txn = db->begin_read();
        REQUIRE(txn.has_value());
        const auto got = cache.for_head(*db, *txn, n, next.hash(), how);
        if (how != AncestorCache::How::kHit) FAIL("block " << n << ": the cache did not follow the commit");
        ++hits;
        // The same block's window read afresh, uncached, and by the old loop.
        AncestorCache::How how2{};
        const auto fresh = reference.for_head(*db, *txn, n, next.hash(), how2);
        CHECK(how2 == AncestorCache::How::kRebuilt);
        const Old old = read_old(*db, *txn, n + 1);
        same_as_old(*got, old);
        CHECK(got->headers == fresh->headers);
        CHECK(got->chained);
        REQUIRE(got->headers.size() == 256);
        CHECK(got->headers.front().number == n + 1 - 256);
        CHECK(got->headers.back().number == n);
        if (n % 97 == 0) {  // the states, now and then: they are what executes
            const auto m = main_state(*got);
            const auto w = worker_state(*got);
            BlockHeader exec;  // block n + 1, the child of the head
            exec.number = n + 1;
            exec.parent_hash = next.hash();
            same_blockhash(old.state->state, m->state, exec, n + 10);
            same_blockhash(old.state->state, w->state, exec, n + 10);
            same_headers(old.state->state, m->state, old.ancestors);
        }
    }
    CHECK(hits == 701);
    (void)uncached;
}

TEST_CASE("AncestorCache: a head it does not hold is read again", "[node][ancestors][cache]") {
    TempDb tmp{"reorg"};
    auto db = tmp.open();
    auto chain = make_chain(1, 400, 31);
    store(*db, chain);
    AncestorCache cache{256, true};
    AncestorCache::How how{};
    {
        auto txn = db->begin_read();
        (void)cache.for_head(*db, *txn, 400, chain.back().hash(), how);
        REQUIRE(how == AncestorCache::How::kRebuilt);
    }
    const auto first = cache.get();
    REQUIRE(first != nullptr);

    SECTION("a reorg to a branch from block 390: the same height, another hash") {
        // The branch replaces rows 391..400 (the unwind deleted them and the new blocks wrote theirs).
        auto branch = make_chain(391, 10, 32, chain[389].hash());
        store(*db, branch);
        auto txn = db->begin_read();
        const auto set = cache.for_head(*db, *txn, 400, branch.back().hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
        CHECK(set != first);
        CHECK(set->head_hash == branch.back().hash());
        same_as_old(*set, read_old(*db, *txn, 401));
        CHECK(set->chained);
        CHECK(cache.get() == set);
        // ...and the old branch's set is not what a block on the old head gets any more.
        const auto back = cache.for_head(*db, *txn, 400, chain.back().hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);  // the database holds the branch: this "head" is read as it is...
        CHECK_FALSE(back->chained);                  // ...and is not a chain ending at that hash, so it is not kept
        CHECK(cache.get() == nullptr);
    }
    SECTION("an unwind to block 380 (the head is lower)") {
        auto txn = db->begin_read();
        const auto set = cache.for_head(*db, *txn, 380, chain[379].hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
        CHECK(set->head_number == 380);
        CHECK(set->headers.back().number == 380);
        same_as_old(*set, read_old(*db, *txn, 381));
    }
    SECTION("a catch-up that moved the head by many blocks") {
        auto more = make_chain(401, 50, 33, chain.back().hash());
        store(*db, more);
        auto txn = db->begin_read();
        const auto set = cache.for_head(*db, *txn, 450, more.back().hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
        same_as_old(*set, read_old(*db, *txn, 451));
        CHECK(set->chained);
    }
    SECTION("a failed commit leaves the head where it was: the set is still the one") {
        auto txn = db->begin_read();
        const auto again = cache.for_head(*db, *txn, 400, chain.back().hash(), how);
        CHECK(how == AncestorCache::How::kHit);
        CHECK(again == first);
    }
    SECTION("advance with a header that is not the child of the head leaves the set alone") {
        std::mt19937_64 g{1};
        const BlockHeader wrong_parent = make_header(401, rnd32(g), g, 4);
        cache.advance(wrong_parent);
        CHECK(cache.get() == first);
        const BlockHeader wrong_number = make_header(402, chain.back().hash(), g, 4);
        cache.advance(wrong_number);
        CHECK(cache.get() == first);
        const BlockHeader same_height = make_header(400, chain[398].hash(), g, 4);
        cache.advance(same_height);
        CHECK(cache.get() == first);
        // The next block, whose parent is 401 on a head the set does not hold, reads the window.
        const BlockHeader child = make_header(401, chain.back().hash(), g, 4);
        store(*db, {child});
        auto txn = db->begin_read();
        const auto set = cache.for_head(*db, *txn, 401, child.hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
        same_as_old(*set, read_old(*db, *txn, 402));
    }
    SECTION("advance with a header that does not come back from its own RLP drops the set") {
        // A withdrawals root without a base fee: the RLP is positional, so it would be read back as a base fee.
        std::mt19937_64 g{2};
        BlockHeader odd = make_header(401, chain.back().hash(), g, 2);
        odd.base_fee_per_gas.reset();
        cache.advance(odd);
        CHECK(cache.get() == nullptr);
    }
    SECTION("a disabled cache keeps nothing and reads every time") {
        AncestorCache off{256, false};
        auto txn = db->begin_read();
        const auto a = off.for_head(*db, *txn, 400, chain.back().hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
        CHECK(a->chained);
        CHECK(off.get() == nullptr);
        off.advance(make_header(401, chain.back().hash(), *std::make_unique<std::mt19937_64>(3), 1));
        CHECK(off.get() == nullptr);
        const auto b = off.for_head(*db, *txn, 400, chain.back().hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
        CHECK(a != b);
        same_as_old(*b, read_old(*db, *txn, 401));
    }
    SECTION("clear() forgets it") {
        cache.clear();
        CHECK(cache.get() == nullptr);
        auto txn = db->begin_read();
        (void)cache.for_head(*db, *txn, 400, chain.back().hash(), how);
        CHECK(how == AncestorCache::How::kRebuilt);
    }
}

TEST_CASE("AncestorCache: what is not one chain is used for its block and never kept", "[node][ancestors][cache]") {
    TempDb tmp{"broken"};
    auto db = tmp.open();
    auto chain = make_chain(1, 1000, 41);
    AncestorCache cache{256, true};
    AncestorCache::How how{};

    // Each case stores rows 1..1000 with one thing wrong, as a database that was written some other way
    // might hold them. The window is whatever the old loop read; it must not be kept.
    SECTION("a row missing inside the window") {
        auto rows = chain;
        rows.erase(rows.begin() + 949);  // block 950
        store(*db, rows);
    }
    SECTION("a row that does not decode") {
        store(*db, chain);
        auto w = db->begin_write();
        REQUIRE(db->put_header(*w, 960, ByteView{Bytes{0x01, 0x02}}).has_value());
        REQUIRE(w->commit().has_value());
    }
    SECTION("a header that is not its successor's parent") {
        auto rows = chain;
        std::mt19937_64 g{4};
        rows[969] = make_header(970, rnd32(g), g, 3);  // block 970 does not descend from 969 (and 971 not from it)
        store(*db, rows);
    }
    SECTION("a row stored under another number's key") {
        store(*db, chain);
        auto w = db->begin_write();
        const Bytes rlp = encoded(chain[979]);  // header 980 under key 975
        REQUIRE(db->put_header(*w, 975, ByteView{rlp}).has_value());
        REQUIRE(w->commit().has_value());
    }
    SECTION("the head's hash is not the hash of the head's row") {
        store(*db, chain);
        auto txn = db->begin_read();
        std::mt19937_64 g{5};
        const auto set = cache.for_head(*db, *txn, 1000, rnd32(g), how);
        CHECK_FALSE(set->chained);
        CHECK(cache.get() == nullptr);
        same_as_old(*set, read_old(*db, *txn, 1001));
        return;
    }
    auto txn = db->begin_read();
    REQUIRE(txn.has_value());
    const auto set = cache.for_head(*db, *txn, 1000, chain.back().hash(), how);
    CHECK(how == AncestorCache::How::kRebuilt);
    CHECK_FALSE(set->chained);
    CHECK(cache.get() == nullptr);
    same_as_old(*set, read_old(*db, *txn, 1001));
    // The next block reads again, and so on: nothing stands on it.
    (void)cache.for_head(*db, *txn, 1000, chain.back().hash(), how);
    CHECK(how == AncestorCache::How::kRebuilt);
    // The states built from it answer as the old path's do, whatever the database holds.
    const Old old = read_old(*db, *txn, 1001);
    BlockHeader exec;  // block 1001
    exec.number = 1001;
    exec.parent_hash = chain.back().hash();
    same_blockhash(old.state->state, main_state(*set)->state, exec, 1010);
    same_blockhash(old.state->state, worker_state(*set)->state, exec, 1010);
}

TEST_CASE("AncestorCache: readers never see a half-built set while blocks land", "[node][ancestors][cache][threads]") {
    // The pool's pre-warm reads the kept set from its own thread while the commit advances it.
    std::mt19937_64 g{123};
    const auto chain = make_chain(1, 256, 51);
    auto base = std::make_shared<AncestorSet>();
    base->head_number = 256;
    base->head_hash = chain.back().hash();
    base->headers = chain;
    for (const auto& h : chain) base->hashes.push_back(block_hash_entry(h.number, h.hash()));
    base->chained = true;
    AncestorCache cache{256, true};
    cache.set_for_test(base);

    constexpr int kBlocks = 1500;
    std::vector<BlockHeader> next;
    {
        evmc::bytes32 parent = chain.back().hash();
        for (int i = 0; i < kBlocks; ++i) {
            next.push_back(make_header(257 + static_cast<uint64_t>(i), parent, g, static_cast<int>(i % 5)));
            parent = next.back().hash();
        }
    }
    std::atomic<bool> done{false};
    std::atomic<uint64_t> seen{0}, bad{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 3; ++t) {
        readers.emplace_back([&] {
            while (!done.load()) {
                const auto s = cache.get();
                if (!s) { ++bad; continue; }
                ++seen;
                // One chain ending at the tag, the two vectors parallel, the numbers ascending.
                bool ok = s->chained && s->headers.size() == s->hashes.size() && !s->headers.empty() &&
                          s->headers.back().number == s->head_number && entry_hash(s->hashes.back()) == s->head_hash &&
                          s->headers.size() <= 256;
                for (size_t i = 1; ok && i < s->headers.size(); ++i) {
                    ok = s->headers[i].number == s->headers[i - 1].number + 1 &&
                         s->headers[i].parent_hash == entry_hash(s->hashes[i - 1]) && s->hashes[i].block_number == s->headers[i].number;
                }
                if (!ok) ++bad;
            }
        });
    }
    for (const auto& h : next) cache.advance(h);
    done.store(true);
    for (auto& r : readers) r.join();
    CHECK(bad.load() == 0);
    CHECK(seen.load() > 0);
    const auto last = cache.get();
    REQUIRE(last != nullptr);
    CHECK(last->head_number == 256 + kBlocks);
    CHECK(last->headers.size() == 256);
    CHECK(last->head_hash == next.back().hash());
}

// ---------------------------------------------------------------------------------------------------------
// BlockPipeline::execute, end to end
// ---------------------------------------------------------------------------------------------------------

namespace {

constexpr size_t kSenders = 12;
constexpr uint64_t kSeeded = 300;  // headers 1..300 are in the database before the first block

//! London from genesis, merged: what a block needs of its header is the base fee and nothing after it.
const silkworm::ChainConfig kChain = [] {
    silkworm::ChainConfig c{};
    c.chain_id = 1;
    c.homestead_block = 0;
    c.tangerine_whistle_block = 0;
    c.spurious_dragon_block = 0;
    c.byzantium_block = 0;
    c.constantinople_block = 0;
    c.petersburg_block = 0;
    c.istanbul_block = 0;
    c.berlin_block = 0;
    c.london_block = 0;
    c.rule_set_config = silkworm::protocol::EthashConfig{.validate_seal = false};
    return c;
}();

evmc::address sender_addr(size_t i) {
    evmc::address a{};
    a.bytes[0] = 0x10;
    a.bytes[19] = static_cast<uint8_t>(i);
    return a;
}
evmc::address contract_addr() {
    evmc::address a{};
    a.bytes[0] = 0xC0;
    a.bytes[19] = 0xDE;
    return a;
}
evmc::address coinbase_addr() {
    evmc::address a{};
    a.bytes[0] = 0xFE;
    return a;
}

//! Stores BLOCKHASH(NUMBER - k) in slot k, k being the first word of the calldata:
//! PUSH1 0, CALLDATALOAD, DUP1, NUMBER, SUB, BLOCKHASH, SWAP1, SSTORE, STOP.
const Bytes kCode{0x60, 0x00, 0x35, 0x80, 0x43, 0x03, 0x40, 0x90, 0x55, 0x00};

evmc::bytes32 slot_of(uint64_t k) {
    evmc::bytes32 s{};
    for (int i = 0; i < 8; ++i) s.bytes[31 - i] = static_cast<uint8_t>(k >> (8 * i));
    return s;
}

struct Call {
    size_t sender;
    uint64_t k;
};

//! One node's database: twelve senders who can call one contract, and 300 headers on top of that state;
//! and the record of the chain that the tests keep for themselves, which is what BLOCKHASH has to answer from.
struct World {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    std::vector<BlockHeader> chain;                    // blocks 1.., ascending: the headers BLOCKHASH is about
    std::vector<std::vector<Call>> history;            // the calls of block kSeeded + 1 + i
    std::map<uint64_t, evmc::bytes32> slots;           // slot k -> what it must hold: the hash BLOCKHASH(number - k) gave

    explicit World(const char* tag) : tmp{tag}, db{tmp.open()} { seed(); }

    void seed() {
        std::vector<DirectState::AccountInfo> initial;
        auto account = [&](const evmc::address& a, uint64_t nonce, const intx::uint256& balance, const evmc::bytes32& code_hash) {
            DirectState::AccountInfo info{};
            info.addr = a;
            info.account.nonce = nonce;
            std::memcpy(info.account.balance, &balance, 32);  // native-endian, as Account keeps it
            std::memcpy(info.account.code_hash, code_hash.bytes, 32);
            std::memcpy(info.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
            initial.push_back(info);
        };
        const evmc::bytes32 code_hash = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{kCode}));
        for (size_t i = 0; i < kSenders; ++i) account(sender_addr(i), 0, intx::uint256{1'000'000'000'000'000'000ull} * 1000, silkworm::kEmptyHash);
        account(contract_addr(), 1, 0, code_hash);

        // The root of that state, and the trie nodes that make it, by the root checker the node itself uses.
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        REQUIRE_FALSE(blob.empty());
        DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(genesis.sanitize());
        for (const auto& e : genesis.addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            zilkworm::Account* const acc = genesis.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.set_multi_block(true);
        BlockHeader zero{};
        zero.gas_limit = 30'000'000;
        zero.state_root = silkworm::kEmptyRoot;
        genesis.insert_header(zero);
        BlockHeader first{};
        first.number = 1;
        first.parent_hash = zero.hash();
        first.gas_limit = 30'000'000;
        CollectingNodeSink sink;
        RootChecker rc{genesis};
        rc.set_node_sink(&sink);
        const auto res = rc.check(first, EVMC_LONDON);
        REQUIRE(res.missing_nodes == 0);
        const evmc::bytes32 root = res.computed_root;

        // 300 headers; the last one carries the root, and a base fee a block on it can keep.
        std::mt19937_64 g{777};
        evmc::bytes32 parent{};
        for (uint64_t n = 1; n <= kSeeded; ++n) {
            BlockHeader h = make_header(n, parent, g, 1);
            h.gas_used = h.gas_limit / 2;
            h.base_fee_per_gas = intx::uint256{1'000'000'000u};
            if (n == kSeeded) h.state_root = root;
            parent = h.hash();
            chain.push_back(std::move(h));
        }

        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : sink.puts()) {
            const ByteView rlp{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, rlp).has_value());
            REQUIRE(db->put_node_at(*w, np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, np.hash, rlp).has_value());
        }
        for (const auto& info : initial) REQUIRE(db->put_account(*w, info.addr, AccountRow::from_pod(info.account)).has_value());
        REQUIRE(db->put_code(*w, code_hash, ByteView{kCode}).has_value());
        for (const auto& h : chain) {
            const Bytes rlp = encoded(h);
            REQUIRE(db->put_header(*w, h.number, ByteView{rlp}).has_value());
            REQUIRE(db->put_canonical(*w, h.number, h.hash()).has_value());
        }
        Meta m{};
        m.head = kSeeded;
        m.head_hash = chain.back().hash();
        m.state_root = root;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(w->commit().has_value());
    }

    //! An account the pool can take transactions from: its flat row only, since no block includes it.
    void fund(const evmc::address& a) {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        AccountRow row{};
        row.balance = intx::uint256{1} << 80;
        REQUIRE(db->put_account(*w, a, row).has_value());
        REQUIRE(w->commit().has_value());
    }

    //! A block on the head, calling the contract as `calls` say; not sealed (no gas used, roots or bloom).
    silkworm::Block block(const std::vector<Call>& calls) const {
        const BlockHeader& parent = chain.back();
        silkworm::Block b{};
        b.header.parent_hash = parent.hash();
        b.header.number = parent.number + 1;
        b.header.ommers_hash = silkworm::kEmptyListHash;
        b.header.beneficiary = coinbase_addr();
        b.header.gas_limit = parent.gas_limit;
        b.header.timestamp = parent.timestamp + 12;
        b.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
        std::vector<uint64_t> next(kSenders, 0);
        for (size_t i = 0; i < kSenders; ++i) {
            uint64_t n = 0;
            for (const auto& blk : history) for (const auto& c : blk) n += c.sender == i;
            next[i] = n;
        }
        for (const auto& c : calls) {
            silkworm::Transaction t{};
            t.type = silkworm::TransactionType::kDynamicFee;
            t.chain_id = intx::uint256{1};
            t.nonce = next[c.sender]++;
            t.max_priority_fee_per_gas = intx::uint256{1'000'000'000u};
            t.max_fee_per_gas = *b.header.base_fee_per_gas * 2 + 1'000'000'000u;
            t.gas_limit = 100'000;
            t.to = contract_addr();
            t.value = 0;
            Bytes d(32, 0);
            for (int i = 0; i < 8; ++i) d[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(c.k >> (8 * i));
            t.set_data(std::move(d));
            t.r = 1;
            t.s = 1;
            t.set_sender(sender_addr(c.sender));
            b.transactions.push_back(std::move(t));
        }
        b.header.transactions_root = silkworm::protocol::compute_transaction_root(b);
        return b;
    }

    //! Block `b` is on the chain: the test's record follows it.
    void landed(const silkworm::Block& b, const std::vector<Call>& calls) {
        for (const auto& c : calls) {
            if (c.k >= 1 && c.k <= 256) slots[c.k] = chain[b.header.number - c.k - 1].hash();  // BLOCKHASH(number - k)
        }
        chain.push_back(b.header);
        history.push_back(calls);
    }

    //! The database has been unwound to `target`: so is the record.
    void unwound(uint64_t target) {
        chain.resize(target);
        history.resize(target - kSeeded);
        slots.clear();
        for (size_t i = 0; i < history.size(); ++i) {
            const uint64_t number = kSeeded + 1 + i;
            for (const auto& c : history[i]) {
                if (c.k >= 1 && c.k <= 256) slots[c.k] = chain[number - c.k - 1].hash();
            }
        }
    }

    //! What the database holds in the contract's slots, against what BLOCKHASH had to answer.
    void check_slots() const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        bool all = true;
        for (uint64_t k = 0; k <= 260; ++k) {
            const auto got = db->get_storage(*rt, contract_addr(), slot_of(k));
            const auto it = slots.find(k);
            if (it == slots.end()) {
                all = all && !got.has_value();  // out of the window, or never asked
            } else {
                all = all && got.has_value() && *got == it->second;
            }
        }
        CHECK(all);
    }
};

//! The header's gas used, receipts root and bloom: from running the block on a state of its own, whose ancestors
//! are read the way the pipeline read them before there was a cache. (The header of a block that has not been
//! sealed fails the checks that follow the transactions, and the receipts are there all the same.)
void seal(const World& w, silkworm::Block& b) {
    auto rt = w.db->begin_read();
    REQUIRE(rt.has_value());
    Old old = read_old(*w.db, *rt, b.header.number);
    DbHostBackend backend{*w.db, *rt};
    WitnessRecorder rec;
    old.state->state.attach_host(backend, rec);
    auto rules = silkworm::protocol::rule_set_factory(kChain);
    REQUIRE(rules != nullptr);
    // zilkworm #179: execution reads each transaction's non-zero calldata byte count, which pre_validate_transaction
    // sets; this runs the block without pre-validating it, so it sets them itself (unset, every byte costs 4 gas).
    for (const auto& t : b.transactions) t.set_data_non_zero_bytes(zilkworm::count_nonzero_bytes(t.data));
    silkworm::ExecutionProcessor proc{b, *rules, old.state->state, kChain};
    std::vector<silkworm::Receipt> receipts;
    (void)proc.execute_block(receipts);
    REQUIRE(receipts.size() == b.transactions.size());
    bool succeeded = true;
    for (const auto& r : receipts) succeeded = succeeded && r.success;
    REQUIRE(succeeded);
    constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    b.header.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
    b.header.receipts_root = silkworm::trie::root_hash(receipts, kEncoder);
    silkworm::Bloom bloom{};
    for (const auto& r : receipts) silkworm::join(bloom, r.bloom);
    b.header.logs_bloom = bloom;
}

BlockPipeline::Config pipeline_config(bool cache, uint8_t reuse) {
    BlockPipeline::Config c{};
    c.chain = &kChain;
    c.ancestor_cache = cache;
    c.emit_witness = true;
    c.prewarm_threads = 4;
    c.prefetch_threads = 2;
    c.reuse_mode = reuse;
    return c;
}

using Status = BlockPipeline::Outcome::Status;

struct Node {
    World w;
    BlockPipeline pipe;
    using Tweak = std::function<void(BlockPipeline::Config&)>;
    static BlockPipeline::Config config(bool cache, uint8_t reuse, const Tweak& tweak) {
        auto c = pipeline_config(cache, reuse);
        if (tweak) tweak(c);
        return c;
    }
    Node(const char* tag, bool cache, uint8_t reuse, const Tweak& tweak = {})
        : w{tag}, pipe{*w.db, config(cache, reuse, tweak)} {
        pipe.refresh_head();
    }

    BlockPipeline::Outcome run(const silkworm::Block& b) {
        silkworm::Block copy = b;
        return pipe.execute(std::move(copy));
    }
    //! Everything an unwind by the engine does, then the record.
    void unwind(uint64_t target) {
        REQUIRE(pipe.sync().has_value());
        {
            auto wtx = w.db->begin_write();
            REQUIRE(wtx.has_value());
            REQUIRE(w.db->unwind_to(*wtx, target).has_value());
            REQUIRE(wtx->commit().has_value());
        }
        pipe.invalidate_shared_nodes();
        pipe.refresh_head();
        w.unwound(target);
    }
    //! A window read afresh, uncached, for the head the pipeline is at.
    std::shared_ptr<const AncestorSet> fresh_window() {
        REQUIRE(pipe.sync().has_value());
        auto rt = w.db->begin_read();
        REQUIRE(rt.has_value());
        const auto head = pipe.head();
        AncestorCache off{256, false};
        AncestorCache::How how{};
        return off.for_head(*w.db, *rt, head.number, head.hash, how);
    }
};

//! Two nodes that are given the same blocks: one reads its ancestors from the database for every block, the
//! other keeps them.
struct Twins {
    Node off;
    Node on;

    //! `reuse` as the node runs it (2, applying the speculative pass), or off (0): with it off the only thing that
    //! runs a block again before a verdict is the cache's own check.
    explicit Twins(uint8_t reuse = 2, const Node::Tweak& tweak = {})
        : off{"pipe_off", false, reuse, tweak}, on{"pipe_on", true, reuse, tweak} {}

    //! A block calling the contract as `calls` say, sealed, with the state root the node computes for it (the first
    //! run of a block whose root is wrong says so, and says which root it computed instead).
    silkworm::Block make(const std::vector<Call>& calls) {
        silkworm::Block b = off.w.block(calls);
        seal(off.w, b);
        const auto dry = off.run(b);
        REQUIRE(dry.status == Status::kInvalid);
        REQUIRE(dry.validation_error == "state root mismatch");
        b.header.state_root = dry.state_root;
        return b;
    }

    //! The block is executed by both; both say VALID and the same things; both databases come out alike.
    void land(const silkworm::Block& b, const std::vector<Call>& calls) {
        const auto a = off.run(b);
        const auto o = on.run(b);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(o.status == Status::kValid);
        CHECK(a.state_root == o.state_root);
        CHECK(a.latest_valid_hash == o.latest_valid_hash);
        CHECK(a.witness_bytes == o.witness_bytes);
        CHECK_FALSE(a.reuse_fallback);
        CHECK_FALSE(o.reuse_fallback);
        off.w.landed(b, calls);
        on.w.landed(b, calls);
        compare(b.header.number);
    }

    void compare(uint64_t number) {
        REQUIRE(off.pipe.sync().has_value());
        REQUIRE(on.pipe.sync().has_value());
        off.w.check_slots();
        on.w.check_slots();
        auto ra = off.w.db->begin_read();
        auto rb = on.w.db->begin_read();
        REQUIRE(ra.has_value());
        REQUIRE(rb.has_value());
        CHECK(off.w.db->get_meta(*ra).head_hash == on.w.db->get_meta(*rb).head_hash);
        CHECK(off.w.db->get_meta(*ra).state_root == on.w.db->get_meta(*rb).state_root);
        const auto wa = off.w.db->get_witness(*ra, number);
        const auto wb = on.w.db->get_witness(*rb, number);
        REQUIRE(wa.has_value());
        REQUIRE(wb.has_value());
        CHECK(*wa == *wb);  // the MFBD: block hashes, ancestors, pre-state, all of it
    }

    //! The kept set is the head's and is what a fresh read gives.
    void check_kept() {
        REQUIRE(on.pipe.sync().has_value());
        const auto kept = on.pipe.ancestor_cache_for_test().get();
        REQUIRE(kept != nullptr);
        const auto head = on.pipe.head();
        CHECK(kept->head_number == head.number);
        CHECK(kept->head_hash == head.hash);
        const auto fresh = on.fresh_window();
        REQUIRE(fresh->chained);
        CHECK(kept->headers == fresh->headers);
        bool same = kept->hashes.size() == fresh->hashes.size();
        for (size_t i = 0; same && i < kept->hashes.size(); ++i) {
            same = kept->hashes[i].block_number == fresh->hashes[i].block_number && entry_hash(kept->hashes[i]) == entry_hash(fresh->hashes[i]);
        }
        CHECK(same);
    }
};

//! The calls of block number `j` of a run: twelve of them, the distances spread over, and a little past, the window.
std::vector<Call> calls_of(uint64_t j) {
    std::vector<Call> calls;
    for (size_t i = 0; i < kSenders; ++i) calls.push_back(Call{i, (j * 12 + i) * 23 % 259});
    return calls;
}

}  // namespace

TEST_CASE("BlockPipeline: blocks that ask for BLOCKHASH come out the same with the cache on and off",
          "[node][ancestors][pipeline]") {
    Twins t;
    for (uint64_t j = 0; j < 24; ++j) {
        CAPTURE(j);
        const auto calls = calls_of(j);
        const auto b = t.make(calls);
        t.land(b, calls);
        if (j >= 1) t.check_kept();  // the commit carried the set to the new head
    }
    // 24 blocks of 12 distances each reached 270 different slots' worth of positions: every one of them was checked.
    CHECK(t.on.w.slots.size() >= 200);
}

TEST_CASE("BlockPipeline: a reorg, an unwind and a block that lands on another head read the window again",
          "[node][ancestors][pipeline][reorg]") {
    Twins t;
    for (uint64_t j = 0; j < 8; ++j) {
        const auto calls = calls_of(j);
        t.land(t.make(calls), calls);
    }
    REQUIRE(t.on.pipe.head().number == kSeeded + 8);
    t.check_kept();

    // The CL reorgs to a branch from block 304: the engine unwinds the database, then the new branch's blocks come.
    t.off.unwind(kSeeded + 4);
    t.on.unwind(kSeeded + 4);
    CHECK(t.on.pipe.ancestor_cache_for_test().get()->head_number == kSeeded + 8);  // the set is of the old head...
    CHECK(t.on.pipe.head().number == kSeeded + 4);                                  // ...which is not the database's
    for (uint64_t j = 100; j < 106; ++j) {
        const auto calls = calls_of(j);
        const auto b = t.make(calls);
        t.land(b, calls);
        t.check_kept();
    }
    CHECK(t.on.pipe.head().number == kSeeded + 10);

    // An unwind that goes below the window's start in the database's own history, and a longer branch after it.
    t.off.unwind(kSeeded + 1);
    t.on.unwind(kSeeded + 1);
    for (uint64_t j = 200; j < 204; ++j) {
        const auto calls = calls_of(j);
        t.land(t.make(calls), calls);
    }
    t.check_kept();
}

TEST_CASE("BlockPipeline: a verdict of INVALID never rests on the cache", "[node][ancestors][pipeline][net]") {
    Twins t{0};
    for (uint64_t j = 0; j < 3; ++j) {
        const auto calls = calls_of(j);
        t.land(t.make(calls), calls);
    }
    t.check_kept();

    SECTION("hashes in the set that are wrong: the state root differs, and the block is run again from the database") {
        const auto calls = calls_of(50);
        const auto b = t.make(calls);
        const auto good = t.off.run(b);
        REQUIRE(good.status == Status::kValid);
        t.off.w.landed(b, calls);
        // Wrong hashes for every ancestor but the parent (so that the header check passes and the root check is what fails).
        auto& cache = t.on.pipe.ancestor_cache_for_test();
        auto bad = std::make_shared<AncestorSet>(*cache.get());
        for (size_t i = 0; i + 1 < bad->hashes.size(); ++i) bad->hashes[i].block_hash[0] ^= 0xFF;
        cache.set_for_test(bad);
        const auto o = t.on.run(b);
        CHECK(o.status == Status::kValid);
        CHECK(o.reuse_fallback);  // the re-run that the INVALID would have been
        CHECK(o.state_root == good.state_root);
        t.on.w.landed(b, calls);
        t.compare(b.header.number);
        t.check_kept();  // and what it holds now is what the database says
    }
    SECTION("a parent header in the set that is wrong: the header check fails, and the block is run again") {
        const auto calls = calls_of(51);
        const auto b = t.make(calls);
        const auto good = t.off.run(b);
        REQUIRE(good.status == Status::kValid);
        t.off.w.landed(b, calls);
        auto& cache = t.on.pipe.ancestor_cache_for_test();
        auto bad = std::make_shared<AncestorSet>(*cache.get());
        bad->headers.back().timestamp = b.header.timestamp + 1;  // the parent is "newer" than its child
        cache.set_for_test(bad);
        const auto o = t.on.run(b);
        CHECK(o.status == Status::kValid);
        CHECK(o.reuse_fallback);
        CHECK(o.state_root == good.state_root);
        t.on.w.landed(b, calls);
        t.compare(b.header.number);
        t.check_kept();
    }
    SECTION("a parent's state root in the set that is wrong: the fold has no root to start from, and the block is run again") {
        // Not a root that differs but nodes that are missing: the fold descends from a root the database does not have.
        const auto calls = calls_of(54);
        const auto b = t.make(calls);
        const auto good = t.off.run(b);
        REQUIRE(good.status == Status::kValid);
        t.off.w.landed(b, calls);
        auto& cache = t.on.pipe.ancestor_cache_for_test();
        auto bad = std::make_shared<AncestorSet>(*cache.get());
        bad->headers.back().state_root.bytes[0] ^= 0xFF;
        cache.set_for_test(bad);
        const auto o = t.on.run(b);
        CHECK(o.status == Status::kValid);
        CHECK(o.reuse_fallback);
        CHECK(o.state_root == good.state_root);
        t.on.w.landed(b, calls);
        t.compare(b.header.number);
        t.check_kept();
    }
    SECTION("a parent in the set that is not the stored one, in a way no check reads: the witness cannot be assembled, and the block is run again") {
        const auto calls = calls_of(55);
        const auto b = t.make(calls);
        const auto good = t.off.run(b);
        REQUIRE(good.status == Status::kValid);
        t.off.w.landed(b, calls);
        auto& cache = t.on.pipe.ancestor_cache_for_test();
        auto bad = std::make_shared<AncestorSet>(*cache.get());
        bad->headers.back().extra_data = Bytes{0x01, 0x02, 0x03};  // the parent's hash is no longer the block's parent hash
        cache.set_for_test(bad);
        const auto o = t.on.run(b);
        CHECK(o.status == Status::kValid);
        CHECK(o.reuse_fallback);
        CHECK(o.state_root == good.state_root);
        t.on.w.landed(b, calls);
        t.compare(b.header.number);
        t.check_kept();
    }
    SECTION("a block that really is invalid is INVALID after the second run, and the node goes on") {
        const auto calls = calls_of(52);
        auto b = t.make(calls);
        const evmc::bytes32 true_root = b.header.state_root;
        b.header.state_root.bytes[0] ^= 0x01;
        const auto o = t.on.run(b);
        CHECK(o.status == Status::kInvalid);
        CHECK(o.validation_error == "state root mismatch");
        CHECK(o.reuse_fallback);  // it was run again from the database before the verdict
        CHECK(o.state_root == true_root);
        // The same block with its true root lands, on both, as if nothing had happened.
        b.header.state_root = true_root;
        t.land(b, calls);
        t.check_kept();
    }
    SECTION("a block that is invalid after a rebuild is not run twice") {
        t.on.pipe.ancestor_cache_for_test().clear();
        const auto calls = calls_of(53);
        auto b = t.make(calls);
        b.header.state_root.bytes[0] ^= 0x01;
        const auto o = t.on.run(b);
        CHECK(o.status == Status::kInvalid);
        CHECK_FALSE(o.reuse_fallback);  // the window was read from the database for this very block
    }
}

// The absence filter is a cache of "not in the store": like the ancestor set and the flat cache, a
// false "absent" must never survive into the re-run that produces the verdict.
TEST_CASE("BlockPipeline: a verdict of INVALID never rests on the absence filter",
          "[node][ancestors][pipeline][absent]") {
    Twins t{0};
    for (uint64_t j = 0; j < 3; ++j) {
        const auto calls = calls_of(j);
        t.land(t.make(calls), calls);
    }
    t.check_kept();

    // kReady over zero bits: every account, slot and code probes "absent", though the store has the rows.
    auto bad = std::make_shared<AbsenceFilter>(AbsenceFilter::Mode::kOn);
    REQUIRE(bad->begin_build(*t.on.w.db));
    bad->finish_build();
    t.on.w.db->set_absent_filter(bad);

    const auto calls = calls_of(50);
    const auto b = t.make(calls);
    const auto good = t.off.run(b);
    REQUIRE(good.status == Status::kValid);
    t.off.w.landed(b, calls);
    // The ancestor set fails the first run's root check: the re-run is where the filter must not answer.
    auto& cache = t.on.pipe.ancestor_cache_for_test();
    auto wrong = std::make_shared<AncestorSet>(*cache.get());
    for (size_t i = 0; i + 1 < wrong->hashes.size(); ++i) wrong->hashes[i].block_hash[0] ^= 0xFF;
    cache.set_for_test(wrong);
    const auto o = t.on.run(b);
    bad->set_bypass(true);  // the store checks below must read the store, not the test's filter
    CHECK(o.status == Status::kValid);
    CHECK(o.reuse_fallback);  // the re-run read the store past the lying filter
    CHECK(o.state_root == good.state_root);
    t.on.w.landed(b, calls);
    t.compare(b.header.number);
    t.check_kept();
}

// The filter's own false "absent" is a re-run trigger by itself: no reuse, no flat hit, the window read
// from the database -- nothing else in the pipeline can be why this block runs twice.
TEST_CASE("BlockPipeline: a block that got an absent answer is run again from the database",
          "[node][ancestors][pipeline][absent]") {
    Twins t{0};
    for (uint64_t j = 0; j < 3; ++j) {
        const auto calls = calls_of(j);
        t.land(t.make(calls), calls);
    }
    t.check_kept();

    auto bad = std::make_shared<AbsenceFilter>(AbsenceFilter::Mode::kOn);
    REQUIRE(bad->begin_build(*t.on.w.db));
    bad->finish_build();
    t.on.w.db->set_absent_filter(bad);
    t.on.pipe.ancestor_cache_for_test().clear();  // the window is read from the database: not a kHit

    const auto calls = calls_of(50);
    const auto b = t.make(calls);
    const auto good = t.off.run(b);
    REQUIRE(good.status == Status::kValid);
    t.off.w.landed(b, calls);
    const auto o = t.on.run(b);
    bad->set_bypass(true);  // the store checks below must read the store, not the test's filter
    CHECK(o.status == Status::kValid);
    CHECK(o.reuse_fallback);  // the filter answered absent for this block, and the re-run read the store
    CHECK(o.state_root == good.state_root);
    t.on.w.landed(b, calls);
    t.compare(b.header.number);
    t.check_kept();
}

// ---------------------------------------------------------------------------------------------------------
// The pool's pre-warm
// ---------------------------------------------------------------------------------------------------------

namespace {

// A real secp256k1 signature, so that the pool's own recovery finds the sender (as txpool_test.cpp does).
using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

const evmone::crypto::secp256k1::AffinePoint& generator() {
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

struct Key {
    intx::uint256 d;
    evmc::address addr;
    explicit Key(uint64_t seed) {
        const std::string tag = "z6m ancestor test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes) % (Curve::ORDER - 1) + 1;
        addr = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), d)));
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
            if (sv > n / 2) {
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

//! A call of the contract from `key`, asking for BLOCKHASH(number - k).
TxPool::Submission pool_tx(const Key& key, uint64_t nonce, uint64_t k) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = intx::uint256{2'000'000'000u};
    tx.max_fee_per_gas = intx::uint256{20'000'000'000u};
    tx.gas_limit = 100'000;
    tx.to = contract_addr();
    Bytes d(32, 0);
    for (int i = 0; i < 8; ++i) d[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(k >> (8 * i));
    tx.set_data(std::move(d));
    key.sign(tx);
    TxPool::Submission sub;
    silkworm::rlp::encode(sub.rlp, tx, /*wrap_eip2718_into_string=*/false);
    return sub;
}

template <typename Pred>
bool wait_for(Pred&& p, std::chrono::milliseconds limit = std::chrono::milliseconds{15000}) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!p()) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return true;
}

}  // namespace

TEST_CASE("BlockPipeline: the pool's pre-warm runs on the cache's window and on the database's",
          "[node][ancestors][pipeline][pool]") {
    // The same pending transactions in front of two nodes: the one without a cache reads the head's header and its
    // window from the database for every round, the one with it takes both from the kept set, which the commit moved
    // to the new head. Rounds are speculation only and nothing of them is visible but their counts; what this
    // checks is that both complete, from the first block on, under the sanitizers too.
    auto twins = std::make_unique<Twins>(2, [](BlockPipeline::Config& c) {
        c.pool_prewarm_idle_ms = 10;
        c.pool_prewarm_threads = 2;
        c.pool_prewarm_window_ms = 120'000;
    });
    Twins& t = *twins;
    const Key key{1};
    t.off.w.fund(key.addr);
    t.on.w.fund(key.addr);
    TxPool::Config pc{};
    pc.chain_id = 1;
    pc.chain = &kChain;
    TxPool pool_off{*t.off.w.db, pc};
    TxPool pool_on{*t.on.w.db, pc};
    // The pipelines' threads use the pools: the pipelines (and their databases) go first.
    struct PipelinesFirst {
        std::unique_ptr<Twins>& t;
        ~PipelinesFirst() { t.reset(); }
    } pipelines_first{twins};
    const std::vector<TxPool::Submission> pending{pool_tx(key, 0, 3), pool_tx(key, 1, 200), pool_tx(key, 2, 256), pool_tx(key, 3, 9)};
    REQUIRE(pool_off.add(pending) == 4);
    REQUIRE(pool_on.add(pending) == 4);
    t.off.pipe.set_txpool(&pool_off);
    t.on.pipe.set_txpool(&pool_on);

    for (uint64_t j = 0; j < 3; ++j) {
        const auto calls = calls_of(j);
        t.land(t.make(calls), calls);
        // Each block's commit opens the window again, on a head the entries have not been warmed on.
        const auto want = j + 1;
        REQUIRE(wait_for([&] { return t.off.pipe.pool_prewarm_stats().rounds >= want && t.on.pipe.pool_prewarm_stats().rounds >= want; }));
    }
    const auto a = t.off.pipe.pool_prewarm_stats();
    const auto b = t.on.pipe.pool_prewarm_stats();
    CHECK(a.txs == b.txs);
    CHECK(a.positions == b.positions);  // the same keys are touched whatever BLOCKHASH answers
    CHECK(a.txs >= 12);
    CHECK(a.interrupted == 0);
    CHECK(b.interrupted == 0);
}

// ---------------------------------------------------------------------------------------------------------
// A random order of events
// ---------------------------------------------------------------------------------------------------------

namespace {

//! Between `lo` and `hi` calls: the distances spread over the window, its edges, and a little past it.
std::vector<Call> random_calls(std::mt19937_64& g, size_t lo, size_t hi) {
    static constexpr uint64_t kEdges[] = {0, 1, 2, 3, 254, 255, 256, 257, 258, 259};
    const size_t n = lo + g() % (hi - lo + 1);
    std::vector<Call> calls;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t k = g() % 3 == 0 ? kEdges[g() % std::size(kEdges)] : g() % 260;
        calls.push_back(Call{static_cast<size_t>(g() % kSenders), k});
    }
    return calls;
}

//! A call for every distance the window answers: a block that reads all of it.
std::vector<Call> all_distances() {
    std::vector<Call> calls;
    for (uint64_t k = 1; k <= 256; ++k) calls.push_back(Call{static_cast<size_t>(k % kSenders), k});
    return calls;
}

struct Landed {
    silkworm::Block block;
    std::vector<Call> calls;
};

bool same_hashes(const AncestorSet& a, const AncestorSet& b) {
    if (a.hashes.size() != b.hashes.size()) return false;
    for (size_t i = 0; i < a.hashes.size(); ++i) {
        if (a.hashes[i].block_number != b.hashes[i].block_number || entry_hash(a.hashes[i]) != entry_hash(b.hashes[i])) return false;
    }
    return true;
}

}  // namespace

TEST_CASE("BlockPipeline: events in a random order come out the same with the cache on and off",
          "[node][ancestors][pipeline][random]") {
    const uint64_t seed = GENERATE(1u, 2u, 3u, 4u, 5u, 6u);
    CAPTURE(seed);
    std::mt19937_64 g{seed * 7919 + 13};
    Twins t{seed % 3 == 0 ? uint8_t{0} : uint8_t{2}};  // with and without the speculative pass applying its captures
    std::vector<Landed> in_db;      // the blocks above the seeded ones that the databases hold, in order
    std::vector<Landed> unwound;    // what the last unwind removed, the first of which is the next to apply again
    unsigned forged = 0;

    // The kept set is one the next block will use (it is for the database's head) and its hashes are not the database's:
    // a forgery that no check has read yet. It stays in the set, and in every set carried forward from it, until a block
    // that reads the wrong place fails its root check and is run again from the database.
    const auto poisoned = [&] {
        REQUIRE(t.on.pipe.sync().has_value());
        const auto kept = t.on.pipe.ancestor_cache_for_test().get();
        const auto head = t.on.pipe.head();
        if (!kept || !kept->chained || kept->head_number != head.number || kept->head_hash != head.hash) return false;
        return !same_hashes(*kept, *t.on.fresh_window());
    };
    const auto same_state = [&] {
        REQUIRE(t.off.pipe.sync().has_value());
        REQUIRE(t.on.pipe.sync().has_value());
        const auto a = t.off.pipe.head();
        const auto b = t.on.pipe.head();
        CHECK(a.number == b.number);
        CHECK(a.hash == b.hash);
        CHECK(a.state_root == b.state_root);
        CHECK(a.number == kSeeded + in_db.size());
        t.off.w.check_slots();
        t.on.w.check_slots();
    };
    // Twins::land, except that the node with the cache needs a second run for a block that reads a forged entry.
    const auto land = [&](const silkworm::Block& b, const std::vector<Call>& calls) {
        const auto a = t.off.run(b);
        const bool forgery_in_the_set = poisoned();
        const auto o = t.on.run(b);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(o.status == Status::kValid);
        CHECK(a.state_root == o.state_root);
        CHECK(a.latest_valid_hash == o.latest_valid_hash);
        CHECK(a.witness_bytes == o.witness_bytes);
        CHECK_FALSE(a.reuse_fallback);
        if (o.reuse_fallback) CHECK(forgery_in_the_set);  // nothing else makes a block run twice here
        t.off.w.landed(b, calls);
        t.on.w.landed(b, calls);
        t.compare(b.header.number);
        in_db.push_back({b, calls});
    };

    for (int step = 0; step < 36; ++step) {
        const unsigned dice = static_cast<unsigned>(g() % 100);
        CAPTURE(step, dice, in_db.size());
        if (dice < 44) {  // a new block: on a new branch, if an unwind came before
            unwound.clear();
            const auto calls = random_calls(g, 1, 12);
            land(t.make(calls), calls);
            if (g() % 3 == 0 && !poisoned()) t.check_kept();
        } else if (dice < 58) {  // an unwind by 1 to 6 blocks
            if (in_db.empty()) continue;
            const size_t k = 1 + g() % std::min<size_t>(6, in_db.size());
            const uint64_t target = kSeeded + in_db.size() - k;
            t.off.unwind(target);
            t.on.unwind(target);
            unwound.assign(in_db.end() - static_cast<std::ptrdiff_t>(k), in_db.end());
            in_db.resize(in_db.size() - k);
            same_state();
        } else if (dice < 70) {  // some of the blocks the last unwind removed, applied again: the same hashes
            const size_t n = unwound.empty() ? 0 : 1 + g() % unwound.size();
            for (size_t i = 0; i < n; ++i) {
                const Landed again = unwound.front();
                unwound.erase(unwound.begin());
                land(again.block, again.calls);
            }
            same_state();
        } else if (dice < 78) {  // a block that is invalid: INVALID on both, and nothing changes
            const auto calls = random_calls(g, 1, 12);
            auto b = t.make(calls);
            const evmc::bytes32 true_root = b.header.state_root;
            b.header.state_root.bytes[g() % 32] ^= static_cast<uint8_t>(1 + g() % 255);
            const auto a = t.off.run(b);
            const auto o = t.on.run(b);
            CHECK(a.status == Status::kInvalid);
            CHECK(o.status == Status::kInvalid);
            CHECK(a.validation_error == "state root mismatch");
            CHECK(o.validation_error == "state root mismatch");
            CHECK(a.state_root == true_root);
            CHECK(o.state_root == true_root);
            same_state();
            if (g() % 2 == 0) {  // the same block with its true root lands as if nothing had happened
                b.header.state_root = true_root;
                unwound.clear();
                land(b, calls);
            }
        } else if (dice < 90) {  // the kept set forged, in each of the ways in turn
            const auto calls = random_calls(g, 1, 12);
            const auto b = t.make(calls);
            const auto good = t.off.run(b);
            REQUIRE(good.status == Status::kValid);
            t.off.w.landed(b, calls);
            REQUIRE(t.on.pipe.sync().has_value());
            auto& cache = t.on.pipe.ancestor_cache_for_test();
            const auto cur = cache.get();
            const auto head = t.on.pipe.head();
            const bool used = cur && cur->chained && cur->head_number == head.number && cur->head_hash == head.hash;
            bool must_run_twice = false;  // a forgery that a check always reads
            unsigned way = 99;
            if (cur) {
                auto bad = std::make_shared<AncestorSet>(*cur);
                way = static_cast<unsigned>((seed + forged++) % 8);
                switch (way) {
                    case 0:  // hashes that are wrong, the parent's not among them: read only by a block that asks for one of them
                        for (size_t i = 0; i + 1 < bad->hashes.size(); ++i) bad->hashes[i].block_hash[g() % 32] ^= 0x5A;
                        break;
                    case 1:  // the parent's state root
                        bad->headers.back().state_root.bytes[g() % 32] ^= 0x01;
                        must_run_twice = true;
                        break;
                    case 2:  // a parent that is newer than its child
                        bad->headers.back().timestamp = b.header.timestamp + 1 + g() % 100;
                        must_run_twice = true;
                        break;
                    case 3:  // a parent whose hash is no longer the block's parent hash
                        bad->headers.back().extra_data.push_back(0x07);
                        must_run_twice = true;
                        break;
                    case 4:  // not a chain: not used, the window is read again
                        bad->chained = false;
                        break;
                    case 5:  // another head: not used
                        bad->head_hash.bytes[g() % 32] ^= 0x80;
                        break;
                    case 6:  // no parent in the set
                        if (bad->headers.size() > 1) {
                            bad->headers.pop_back();
                            bad->hashes.pop_back();
                            must_run_twice = true;
                        }
                        break;
                    default:  // hashes in the wrong order: every header is kept under another's hash
                        std::reverse(bad->hashes.begin(), bad->hashes.end());
                        must_run_twice = true;
                        break;
                }
                cache.set_for_test(bad);
            }
            CAPTURE(way, used, must_run_twice);
            const auto o = t.on.run(b);
            REQUIRE(o.status == Status::kValid);
            CHECK(o.state_root == good.state_root);
            CHECK(o.latest_valid_hash == good.latest_valid_hash);
            CHECK(o.witness_bytes == good.witness_bytes);
            if (used && must_run_twice) CHECK(o.reuse_fallback);
            if (!used && way != 0) CHECK_FALSE(o.reuse_fallback);  // a set that is not used is not why a block runs twice
            t.on.w.landed(b, calls);
            in_db.push_back({b, calls});
            unwound.clear();
            t.compare(b.header.number);
            if (!poisoned()) t.check_kept();
        } else if (dice < 94) {  // the cache is forgotten
            t.on.pipe.ancestor_cache_for_test().clear();
        } else {
            same_state();
        }
    }
    same_state();
    if (poisoned()) {
        // A forged entry that no block has read yet: one that reads every distance finds it, and runs again.
        const auto calls = all_distances();
        const auto b = t.make(calls);
        const auto a = t.off.run(b);
        REQUIRE(a.status == Status::kValid);
        t.off.w.landed(b, calls);
        const auto o = t.on.run(b);
        REQUIRE(o.status == Status::kValid);
        CHECK(o.reuse_fallback);
        CHECK(o.state_root == a.state_root);
        t.on.w.landed(b, calls);
        in_db.push_back({b, calls});
        t.compare(b.header.number);
        t.check_kept();
    }
}
