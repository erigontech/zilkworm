// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// DirectState::get_block_hash() keeps the parent-hash walk of the header it was asked for and
// extends it on demand. Against the walk it replaced, repeated for every request: the same hash
// for every depth, in any order of requests, for headers that alternate, with headers inserted in
// between, and with a header missing from the chain, which sets ancestor_missing() exactly when
// the walk would.

#include <cstdint>
#include <map>
#include <span>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>

namespace {

using silkworm::BlockHeader;
using zilkworm::DirectState;

struct Rng {
    uint64_t s;
    uint64_t below(uint64_t n) {
        s = s * 6364136223846793005ull + 1442695040888963407ull;
        return (s >> 33) % n;
    }
};

// The headers a DirectState holds, as the walk before the cache read them.
struct Reference {
    std::map<evmc::bytes32, BlockHeader> headers;
    bool missing = false;

    evmc::bytes32 get(const BlockHeader& header, uint64_t n) {
        if (n >= header.number) return {};
        evmc::bytes32 hash = header.parent_hash;
        for (uint64_t child = header.number - 1; child > n; --child) {
            const auto it = headers.find(hash);
            if (it == headers.end()) {
                missing = true;
                return {};
            }
            hash = it->second.parent_hash;
        }
        return hash;
    }
};

}  // namespace

TEST_CASE("BLOCKHASH's kept ancestor walk answers as the walk from the header does", "[block_hash]") {
    // A chain of 300 headers from block 1000; the one at index `gap` is held back at first.
    constexpr uint64_t kFirst = 1000;
    constexpr size_t kCount = 300;
    std::vector<BlockHeader> chain(kCount);
    for (size_t i = 0; i < kCount; ++i) {
        chain[i].number = kFirst + i;
        chain[i].gas_limit = 30'000'000 + i;
        if (i > 0) chain[i].parent_hash = chain[i - 1].hash();
    }

    for (const size_t gap : {size_t{40}, size_t{150}, size_t{290}}) {
        Rng rng{0x5DEECE66Dull + gap};
        std::vector<uint8_t> blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState ds{std::span<uint8_t>{blob}};
        Reference ref;
        const auto insert = [&](const BlockHeader& h) {
            ds.insert_header(h);
            ref.headers[h.hash()] = h;
        };
        for (size_t i = 0; i < kCount; ++i)
            if (i != gap) insert(chain[i]);

        // The headers asked for: one past the chain's end (the block being run), two earlier ones and a
        // fork of the first, none of which the cache may answer for another.
        BlockHeader tip;
        tip.number = kFirst + kCount;
        tip.parent_hash = chain[kCount - 1].hash();
        // A fork of the tip: the same number, another parent, which only the parent hash tells apart.
        BlockHeader fork = tip;
        fork.parent_hash = chain[kCount - 3].hash();
        const BlockHeader* const asked[] = {&tip, &chain[kCount - 1], &chain[kCount / 2 + 7], &fork};

        for (int step = 0; step < 4000; ++step) {
            if (step == 2500) insert(chain[gap]);  // The gap closes: deeper walks succeed from here.
            const BlockHeader& h = *asked[rng.below(4) == 0 ? 1 + rng.below(3) : 0];
            // Depths around the chain's start and the gap, near the header and beyond it.
            uint64_t n;
            switch (rng.below(4)) {
            case 0: n = h.number - 1 - rng.below(8); break;
            case 1: n = kFirst + gap - 3 + rng.below(6); break;
            case 2: n = kFirst - 3 + rng.below(8); break;
            default: n = h.number + 2 - rng.below(h.number - kFirst + 10); break;
            }
            const evmc::bytes32 want = ref.get(h, n);
            REQUIRE(ds.get_block_hash(h, n) == want);
            REQUIRE(ds.ancestor_missing() == ref.missing);
        }
        CHECK(ref.missing);  // The walks below the chain's start always fail.
    }
}

// A store right after a snapshot import holds fewer than the 256 headers the window asks for, so the
// window (insert_block_hash(es)) covers only the newest few: a BLOCKHASH in the legal range -- anything
// within 256 of the block -- that it cannot answer used to come back as the spec's zero, silently, and
// execution computed a state root that could not be the header's. A miss in the legal range now sets
// ancestor_missing(), as the header walk's miss below does, so the caller can answer missing data; a
// number older than the 256 keeps the zero the spec itself asks for, with no flag.
TEST_CASE("BLOCKHASH below a short window is missing data, not the spec's zero", "[block_hash]") {
    const auto hash_of = [](uint64_t n) {
        evmc::bytes32 h{};
        h.bytes[0] = static_cast<uint8_t>(n & 0xff);
        h.bytes[1] = static_cast<uint8_t>((n >> 8) & 0xff);
        return h;
    };
    BlockHeader tip;
    tip.number = 100;
    tip.parent_hash = hash_of(99);

    // The headers-walk state, as the guest's (a window-less insert): a legal miss below its headers
    // flags, as it always did.
    {
        std::vector<uint8_t> blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState ds{std::span<uint8_t>{blob}};
        std::vector<BlockHeader> chain(5);
        for (size_t i = 0; i < chain.size(); ++i) {
            chain[i].number = 95 + i;
            chain[i].gas_limit = 30'000'000;
            if (i > 0) chain[i].parent_hash = chain[i - 1].hash();
            ds.insert_header(chain[i]);
        }
        tip.parent_hash = chain.back().hash();
        REQUIRE(ds.get_block_hash(tip, 99) == chain.back().hash());
        CHECK_FALSE(ds.ancestor_missing());
        // 50 deep: legal, no header at 94 and below.
        REQUIRE(ds.get_block_hash(tip, 50) == evmc::bytes32{});
        CHECK(ds.ancestor_missing());
    }
    // The window state: the node stamps a state that answers BLOCKHASH from its ancestors -- here the
    // last five of the chain only, as a fresh snapshot import's would be. A hit answers from it alone;
    // a miss inside the legal range is missing data; a miss outside it (the spec zero) is not.
    {
        tip.parent_hash = hash_of(99);
        std::vector<uint8_t> blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState ds{std::span<uint8_t>{blob}};
        for (uint64_t n = 95; n <= 99; ++n) ds.insert_block_hash(n, hash_of(n));
        CHECK(ds.get_block_hash(tip, 99) == hash_of(99));
        CHECK_FALSE(ds.ancestor_missing());
        CHECK(ds.get_block_hash(tip, 97) == hash_of(97));
        CHECK_FALSE(ds.ancestor_missing());
        // 50 deep: legal, below the window.
        REQUIRE(ds.get_block_hash(tip, 50) == evmc::bytes32{});
        CHECK(ds.ancestor_missing());
        ds.reset_witness_incomplete();
        // A shorter window under an older head, and the read older than the 256: the spec's zero, no
        // flag; then a hit, and a legal miss below the window.
        for (uint64_t n = 390; n <= 399; ++n) ds.insert_block_hash(n, hash_of(n));
        BlockHeader older;
        older.number = 400;
        older.parent_hash = hash_of(399);
        REQUIRE(ds.get_block_hash(older, 100) == evmc::bytes32{});  // 299 deep: the spec's zero
        CHECK_FALSE(ds.ancestor_missing());
        REQUIRE(ds.get_block_hash(older, 399) == hash_of(399));
        CHECK_FALSE(ds.ancestor_missing());
        REQUIRE(ds.get_block_hash(older, 389) == evmc::bytes32{});  // 10 deep: legal, below the window
        CHECK(ds.ancestor_missing());
    }
}

// The legal range's own edge: 256 blocks back is the last BLOCKHASH the spec gives a value for, and the
// window's miss at that depth is missing data; one deeper is the spec's zero, and flags nothing. The
// short-window test above asks at 50 and at 299 deep; this one asks at the edge itself.
TEST_CASE("BLOCKHASH's legal range ends at 255 deep: the edge flags, one past it does not", "[block_hash]") {
    const auto hash_of = [](uint64_t n) {
        evmc::bytes32 h{};
        h.bytes[0] = static_cast<uint8_t>(n & 0xff);
        h.bytes[1] = static_cast<uint8_t>((n >> 8) & 0xff);
        return h;
    };
    // A window of 390..399 under a head of 400, as a fresh snapshot import's is.
    std::vector<uint8_t> blob = DirectState::build_blob_from_accounts({}, {}, {});
    DirectState ds{std::span<uint8_t>{blob}};
    for (uint64_t n = 390; n <= 399; ++n) ds.insert_block_hash(n, hash_of(n));
    BlockHeader tip;
    tip.number = 400;
    tip.parent_hash = hash_of(399);

    // Depth 255 (block 144): the last number the spec answers, and the window has no header of it.
    REQUIRE(ds.get_block_hash(tip, 144) == evmc::bytes32{});
    CHECK(ds.ancestor_missing());
    CHECK(ds.ancestor_missing_number() == 144);
    ds.reset_witness_incomplete();
    // Depth 256 (block 143): the spec's zero, not a miss.
    REQUIRE(ds.get_block_hash(tip, 143) == evmc::bytes32{});
    CHECK_FALSE(ds.ancestor_missing());
    CHECK(ds.ancestor_missing_number() == 0);
    ds.reset_witness_incomplete();
    // Depth 254 (block 145), the other side of the edge on the legal range: a miss.
    REQUIRE(ds.get_block_hash(tip, 145) == evmc::bytes32{});
    CHECK(ds.ancestor_missing());
}
