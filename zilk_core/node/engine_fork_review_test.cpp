// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Adversarial tests of the fork handling (engine_api.cpp: side_payload_nolock, forkchoice_to_nolock; cl_fetch.cpp:
// slot_for_block), written by the reviewer of the F8-fork change. What the drafter's tests (engine_fork_test.cpp,
// cl_catchup_test.cpp) show for one fork at a time, these show for sequences nobody wrote down:
//   - forkchoiceUpdated flipping between two branches, many times, while the other branch is only ever kept in memory;
//   - the side chains too small to hold what a reorg takes off the chain and puts there at once, and too small to hold a branch;
//   - the canonical twin arriving after the sibling (the sibling is the head, the twin is ACCEPTED);
//   - a branch that fails when the side chains could not keep the chain the unwind took off: the node is left on the anchor,
//     consistent, and says so;
//   - a sibling at every depth of the undo window, and the first one past it;
//   - a random walk over a tree of valid and invalid blocks -- newPayload and forkchoiceUpdated in any order, repeated, out of
//     order, with the commit of the last block still landing -- checked against a model of what the Engine API says, and, every
//     few steps, against what the database, the witnesses, the node's reads and the state of the chain it is on must be; the
//     same with side chains of one to five blocks that are resized as it goes (what must hold whatever the cache keeps);
//   - four threads of payloads, forkchoice updates and body requests at once;
//   - slot_for_block against chains with random empty slots: it never names the wrong slot.
// The longer random walks are hidden (run them by name: "[walkmany]").
//
// Test names must not start with '-': catch_discover_tests hands each name to the binary as an argument, and Catch2 reads it as
// an option ("Unrecognised token") -- ctest would fail the test.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>

#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/side_chain.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using nlohmann::json;
using silkworm::Block;

namespace {

const std::vector<evmc::address>& universe() {
    static const std::vector<evmc::address> u{addr(1), addr(2), addr(3), addr(4), addr(5), addr(6), addr(7), addr(8)};
    return u;
}

//! What the node holds of a chain: the blocks, their hashes and parents, and the state a node that ran it holds.
struct Tree {
    std::map<evmc::bytes32, Block> blocks;  //!< every block of the tree, valid or not
    std::set<evmc::bytes32> bad;            //!< the blocks whose state root is wrong (their descendants are invalid too)
    evmc::bytes32 base{};                   //!< block 1, the database's first

    void add(const std::vector<Block>& chain) {
        for (const auto& b : chain) blocks.emplace(b.header.hash(), b);
    }
    void add_bad(const Block& b) {
        blocks.emplace(b.header.hash(), b);
        bad.insert(b.header.hash());
    }
    const Block& at(const evmc::bytes32& h) const { return blocks.at(h); }
    bool has(const evmc::bytes32& h) const { return blocks.contains(h); }
    //! The blocks from block 2 up to `h` (inclusive), oldest first.
    std::vector<Block> chain_to(const evmc::bytes32& h) const {
        std::vector<Block> out;
        evmc::bytes32 cur = h;
        while (cur != base) {
            const Block& b = at(cur);
            out.push_back(b);
            cur = b.header.parent_hash;
        }
        std::reverse(out.begin(), out.end());
        return out;
    }
    //! `h` is invalid, or built on an invalid block.
    bool invalid(const evmc::bytes32& h) const {
        evmc::bytes32 cur = h;
        while (cur != base) {
            if (bad.contains(cur)) return true;
            cur = at(cur).header.parent_hash;
        }
        return false;
    }
    //! The parent of the oldest invalid block on the way down from `h`: what the Engine API calls the latest valid hash.
    evmc::bytes32 lvh(const evmc::bytes32& h) const {
        evmc::bytes32 out{};
        evmc::bytes32 cur = h;
        while (cur != base) {
            if (bad.contains(cur)) out = at(cur).header.parent_hash;
            cur = at(cur).header.parent_hash;
        }
        return out;
    }
};

}  // namespace

TEST_CASE("review: forkchoiceUpdated flips between two three-block branches, again and again", "[node][engine][fork][review]") {
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});
    CAPTURE(async, keep);
    const auto common = common_chain();                                                     // blocks 2, 3, 4
    const auto x = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101), pay(6, 2, 102)});  // 5, 6, 7
    const auto y = build_branch(common, {pay(7, 3, 200), pay(8, 3, 201), pay(9, 3, 202)});  // 5', 6', 7'
    const Reference ref_x{cat(common, x)};
    const Reference ref_y{cat(common, y)};
    const std::string state_x = ref_x.node.state(universe());
    const std::string state_y = ref_y.node.state(universe());
    REQUIRE(state_x != state_y);

    Rig node{"flip", 8, async, keep};
    feed(node, cat(common, x));
    for (const auto& b : y) REQUIRE(node.np(b)["status"] == "ACCEPTED");
    CHECK(node.engine->side_chain_blocks() == 3);
    CoutCapture capture;

    for (int round = 0; round < 6; ++round) {
        CAPTURE(round);
        const auto& to = (round % 2 == 0) ? y : x;
        const auto& from = (round % 2 == 0) ? x : y;
        const auto& state_to = (round % 2 == 0) ? state_y : state_x;
        const json r = node.fcu(to.back().header.hash());
        INFO("answer " << r.dump());
        REQUIRE(r["status"] == "VALID");
        CHECK(r["latestValidHash"] == hex32(to.back().header.hash()));
        CHECK(node.head().hash == to.back().header.hash());
        CHECK(node.head().number == 7);
        node.settle();
        for (size_t i = 0; i < to.size(); ++i) {
            CHECK(*node.canonical(5 + i) == to[i].header.hash());
            CHECK(node.has_body(to[i].header.hash()));
            CHECK(node.indexed(to[i].header.hash()).value_or(0) == 5 + i);
            CHECK_FALSE(node.has_body(from[i].header.hash()));
            CHECK_FALSE(node.indexed(from[i].header.hash()).has_value());
        }
        CHECK(node.witness_of(7) == to[2].header.hash());
        CHECK(node.witness_of(6) == to[1].header.hash());
        CHECK(node.witness_of(5) == to[0].header.hash());
        CHECK(node.state(universe()) == state_to);
        CHECK(node.head().state_root == to.back().header.state_root);
        // The branch we left is the only thing kept: no growth from flipping.
        CHECK(node.engine->side_chain_blocks() == 3);
    }
    CHECK(node.engine->shallow_reorgs() == 6);
    // A bit of both: the middle of the branch we are not on, and then its tip along the blocks it already holds.
    REQUIRE(node.fcu(y[1].header.hash())["status"] == "VALID");  // head is x (6 flips: ends on x); y[1] is 2 deep on y
    CHECK(node.head().hash == y[1].header.hash());
    REQUIRE(node.fcu(y[2].header.hash())["status"] == "VALID");
    CHECK(node.head().hash == y[2].header.hash());
    REQUIRE(node.fcu(x[1].header.hash())["status"] == "VALID");
    CHECK(node.head().hash == x[1].header.hash());
    node.settle();
    CHECK(node.state(universe()) == Reference{cat(common, std::vector<Block>{x[0], x[1]})}.node.state(universe()));
    CHECK(node.witness_of(6) == x[1].header.hash());
}

TEST_CASE("review: a reorg that fills the side chains while it runs still finishes, and goes back", "[node][engine][fork][review]") {
    // Three blocks kept for the new branch, two taken off the chain, room for three: the unwind pushes the new branch's oldest
    // blocks out of the cache while the reorg is about to execute them (it holds them itself), and what it puts there goes
    // out again as the new branch's blocks are executed -- in both directions.
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();
    const auto x = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101)});                  // 5, 6: the node's
    const auto y = build_branch(common, {pay(7, 3, 200), pay(8, 3, 201), pay(9, 3, 202)});  // 5', 6', 7'
    const Reference ref_x{cat(common, x)};
    const Reference ref_y{cat(common, y)};
    Rig node{"evict", 8, async};
    feed(node, cat(common, x));
    node.engine->set_side_chain_limits(3, size_t{1} << 30);
    for (const auto& b : y) REQUIRE(node.np(b)["status"] == "ACCEPTED");
    REQUIRE(node.engine->side_chain_blocks() == 3);

    CoutCapture capture;
    for (int round = 0; round < 3; ++round) {
        CAPTURE(round);
        const json r = node.fcu(y.back().header.hash());
        INFO("answer " << r.dump());
        REQUIRE(r["status"] == "VALID");
        CHECK(node.head().hash == y.back().header.hash());
        node.settle();
        CHECK(node.state(universe()) == ref_y.node.state(universe()));
        CHECK(node.witness_of(7) == y[2].header.hash());
        CHECK(node.engine->side_chain_blocks() <= 3);
        // What the reorg took off the chain is what is kept now (the new branch is canonical and is not).
        CHECK(node.engine->side_chain_blocks() == 2);
        const json back = node.fcu(x.back().header.hash());
        INFO("answer " << back.dump());
        REQUIRE(back["status"] == "VALID");
        CHECK(node.head().hash == x.back().header.hash());
        node.settle();
        CHECK(node.state(universe()) == ref_x.node.state(universe()));
        CHECK(node.witness_of(6) == x[1].header.hash());
        CHECK(node.engine->side_chain_blocks() <= 3);
        CHECK(node.engine->side_chain_blocks() == 3);  // Y's blocks, taken off the chain by the way back
    }

    // Room for two blocks cannot hold a branch of three: the hole is a head the node does not hold, and it says SYNCING (for
    // the catch-up) -- it does not half execute the branch.
    node.engine->set_side_chain_limits(2, size_t{1} << 30);
    CHECK(node.fcu(y.back().header.hash())["status"] == "SYNCING");
    CHECK(node.head().hash == x.back().header.hash());
    node.settle();
    CHECK(node.state(universe()) == ref_x.node.state(universe()));
}

TEST_CASE("review: the sibling reaches the node first, and its canonical twin is the one that is ACCEPTED", "[node][engine][fork][review]") {
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto a2 = build_branch(cat(common, a), {pay(6, 4, 300)});
    const Reference ref{cat(cat(common, a), a2)};
    Rig node{"twin", 8, async};
    feed(node, common);

    // B extends the head, so it is executed (and is the head: the one case a payload moves it).
    REQUIRE(node.np(b[0])["status"] == "VALID");
    CHECK(node.head().hash == b[0].header.hash());
    // A is the CL's. It does not extend the head: ACCEPTED, and nothing moves.
    REQUIRE(node.np(a[0])["status"] == "ACCEPTED");
    CHECK(node.head().hash == b[0].header.hash());
    // A's child names A as its parent, which is kept: ACCEPTED too, still no move.
    REQUIRE(node.np(a2[0])["status"] == "ACCEPTED");
    CHECK(node.head().hash == b[0].header.hash());
    CHECK(node.engine->side_chain_blocks() == 2);
    // The CL's head: A's child. One reorg, two blocks executed.
    const json r = node.fcu(a2[0].header.hash());
    CHECK(r["status"] == "VALID");
    CHECK(node.head().hash == a2[0].header.hash());
    node.settle();
    CHECK(*node.canonical(5) == a[0].header.hash());
    CHECK(*node.canonical(6) == a2[0].header.hash());
    CHECK(node.state(universe()) == ref.node.state(universe()));
    CHECK(node.witness_of(5) == a[0].header.hash());
    CHECK(node.witness_of(6) == a2[0].header.hash());
    CHECK(node.engine->shallow_reorgs() == 1);
    // B, taken off, is kept: a CL that goes back to it is served.
    CHECK(node.engine->side_chain_blocks() == 1);
    CHECK(node.fcu(b[0].header.hash())["status"] == "VALID");
    CHECK(node.head().hash == b[0].header.hash());
}

namespace {

//! The tree the random walk runs over, and what a node that ran any valid tip of it holds. Built once: the blocks are the same
//! for every run.
struct Fixture {
    Tree tree;
    std::vector<Block> common;
    std::vector<evmc::bytes32> everything;
    std::map<evmc::bytes32, std::string> state_of;

    Fixture() {
        // Blocks 2, 3, 4 are common; X and Y go on from 4 (three each), Z from X's first block (two), W from block 3 (two); and
        // there are invalid blocks, one with a child, on X's first and on block 4.
        common = common_chain();
        tree.base = base_header().hash();
        tree.add(common);
        const auto x = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101), pay(6, 2, 102)});
        const auto y = build_branch(common, {pay(7, 3, 200), pay(8, 3, 201), pay(9, 3, 202)});
        const auto z = build_branch(cat(common, std::vector<Block>{x[0]}), {pay(10, 4, 300), pay(11, 4, 301)});
        const auto wb = build_branch(std::vector<Block>{common[0], common[1]}, {pay(12, 5, 400), pay(13, 5, 401)});
        tree.add(x);
        tree.add(y);
        tree.add(z);
        tree.add(wb);
        const Block bad_x = make_block(x[0].header, pay(30, 6, 7), word(0xbad1));            // block 6, on X's first
        const Block bad_x_child = make_block(bad_x.header, pay(31, 6, 8), word(0xbad2));     // block 7, on it
        const Block bad_c = make_block(common.back().header, pay(32, 7, 9), word(0xbad3));   // block 5, on block 4
        const Block bad_z = make_block(z[0].header, pay(33, 8, 3), word(0xbad4));             // block 7, on Z's first: a valid block, then it
        tree.add_bad(bad_x);
        tree.add_bad(bad_x_child);
        tree.add_bad(bad_c);
        tree.add_bad(bad_z);
        for (const auto& [h, b] : tree.blocks) {
            (void)b;
            everything.push_back(h);
            if (!tree.invalid(h)) state_of[h] = Reference{tree.chain_to(h)}.node.state(universe());
        }
    }
};

const Fixture& fixture() {
    static const Fixture f;
    return f;
}

//! What the database, the witnesses and the state of a node must be once it is on the chain of its head (and settled).
void check_node(Rig& node, const Fixture& fx, size_t keep) {
    const Tree& tree = fx.tree;
    node.settle();
    const auto head = node.head();
    const auto chain = tree.chain_to(head.hash);
    REQUIRE(head.number == 1 + chain.size());
    std::set<evmc::bytes32> canon{tree.base};
    for (size_t i = 0; i < chain.size(); ++i) {
        const uint64_t n = 2 + i;
        const auto h = chain[i].header.hash();
        canon.insert(h);
        REQUIRE(node.canonical(n).has_value());
        CHECK(*node.canonical(n) == h);
        CHECK(node.has_body(h));
        CHECK(node.indexed(h).value_or(0) == n);
        // The witnesses: the database's table keeps them all; a WitnessStore keeps the last few blocks it was given, in the
        // order it was given them, so only the head's is certain to be there.
        if (keep == 0 || n == head.number) {
            INFO("witness of block " << n << " (head " << head.number << "): got " << hex32(node.witness_of(n)).substr(0, 12)
                                     << " want " << hex32(h).substr(0, 12) << ", witness bytes " << node.witness(n).size());
            CHECK(node.witness_of(n) == h);
        }
    }
    CHECK_FALSE(node.canonical(head.number + 1).has_value());
    // The trie the node reads is the one on disk: no node read found a position holding another node, or none (the stale rows
    // of a branch that an unwind did not put back would show here, answered from the hash-keyed table that this database also
    // keeps: the node's own gate for dropping that table, "0 stale, 0 by hash" in its status line).
    const auto reads = node.engine->node_reads();
    CHECK(reads.path_bad == 0);
    CHECK(reads.hash_fallbacks == 0);
    CHECK(node.state(universe()) == fx.state_of.at(head.hash));
    CHECK(node.head().state_root == tree.at(head.hash).header.state_root);
    // Nothing else is indexed: a block of the tree that is not on the chain has no hash index and no body in the database,
    // and the witness served for its height is never its own.
    for (const auto& h : fx.everything) {
        if (canon.contains(h)) continue;
        CHECK_FALSE(node.indexed(h).has_value());
        CHECK_FALSE(node.has_body(h));
        CHECK(node.witness_of(tree.at(h).header.number) != h);
    }
}

//! One run of the random walk. Everything the node answers is checked against what the Engine API says it must.
void random_walk(uint64_t seed, bool async, size_t keep, int steps) {
    const Fixture& fx = fixture();
    const Tree& tree = fx.tree;
    const auto& common = fx.common;
    const auto& everything = fx.everything;

    Rig node{"walk", 8, async, keep};
    feed(node, common);
    std::mt19937_64 rng{seed};
    CoutCapture capture;  // the node's log lines: one per answer, and no use here

    std::set<evmc::bytes32> sent;                         // every block a payload was sent for: held, or executed
    std::map<evmc::bytes32, evmc::bytes32> discovered;    // blocks the node has found invalid -> the latest valid hash
    sent.insert(common[0].header.hash());
    sent.insert(common[1].header.hash());
    sent.insert(common[2].header.hash());

    // The canonical chain of the node: the hashes from block 2 to its head.
    auto canonical_chain = [&] {
        std::set<evmc::bytes32> s;
        s.insert(tree.base);
        for (const auto& b : tree.chain_to(node.head().hash)) s.insert(b.header.hash());
        return s;
    };
    // `h` connects to the node's chain through blocks it holds: the walk up from `h` meets the canonical chain (or the head)
    // with every block on the way sent. Sets `invalid_lvh` to the latest valid hash if a block on the way is known invalid.
    struct Walk {
        enum { kConnects, kMissing, kInvalid } how{kMissing};
        std::vector<evmc::bytes32> path;  // from the anchor's child to h, oldest first
        evmc::bytes32 lvh{};
        evmc::bytes32 anchor{};
    };
    auto walk = [&](const evmc::bytes32& h) {
        Walk out;
        const auto canon = canonical_chain();
        evmc::bytes32 cur = h;
        std::vector<evmc::bytes32> up;
        while (true) {
            if (canon.contains(cur)) {
                out.anchor = cur;
                out.how = Walk::kConnects;
                break;
            }
            if (const auto it = discovered.find(cur); it != discovered.end()) {
                out.how = Walk::kInvalid;
                out.lvh = it->second;
                return out;
            }
            if (!sent.contains(cur) || !tree.has(cur)) {
                out.how = Walk::kMissing;
                return out;
            }
            up.push_back(cur);
            cur = tree.at(cur).header.parent_hash;
        }
        std::reverse(up.begin(), up.end());
        out.path = up;
        return out;
    };

    auto check_database = [&] { check_node(node, fx, keep); };

    for (int step = 0; step < steps; ++step) {
        const auto before = node.head();
        const auto canon = canonical_chain();
        const bool do_payload = rng() % 100 < 55;
        const evmc::bytes32 pick = everything[rng() % everything.size()];
        std::string what;
        if (do_payload) {
            const Block& blk = tree.at(pick);
            const evmc::bytes32 parent = blk.header.parent_hash;
            what = "newPayload block " + std::to_string(blk.header.number) + " " + hex32(pick).substr(0, 10) +
                   (tree.bad.contains(pick) ? " (bad)" : "") + (tree.invalid(pick) && !tree.bad.contains(pick) ? " (on a bad)" : "");
            const json s = node.np(blk);
            INFO("step " << step << ": " << what << " -> " << s.dump());
            const std::string status = s["status"].get<std::string>();
            if (canon.contains(pick)) {
                REQUIRE(status == "VALID");
                REQUIRE(s["latestValidHash"] == hex32(pick));
                REQUIRE(node.head().hash == before.hash);
            } else if (parent == before.hash) {
                // It extends the head: executed.
                if (tree.bad.contains(pick)) {
                    REQUIRE(status == "INVALID");
                    REQUIRE(s["latestValidHash"] == hex32(before.hash));
                    discovered[pick] = before.hash;
                    REQUIRE(node.head().hash == before.hash);
                } else {
                    REQUIRE(status == "VALID");
                    REQUIRE(node.head().hash == pick);
                    sent.insert(pick);
                }
            } else {
                // It does not: whatever the answer, the head does not move.
                REQUIRE(node.head().hash == before.hash);
                const auto known = discovered.find(pick);
                const auto w = walk(parent);
                if (known != discovered.end()) {
                    REQUIRE(status == "INVALID");
                    REQUIRE(s["latestValidHash"] == hex32(known->second));
                } else if (w.how == Walk::kInvalid) {
                    REQUIRE(status == "INVALID");
                    REQUIRE(s["latestValidHash"] == hex32(w.lvh));
                    discovered[pick] = w.lvh;
                } else if (w.how == Walk::kConnects) {
                    REQUIRE(status == "ACCEPTED");
                    REQUIRE(s["latestValidHash"].is_null());
                    sent.insert(pick);
                } else {
                    REQUIRE(status == "SYNCING");
                    REQUIRE(s["latestValidHash"].is_null());
                    sent.insert(pick);
                }
            }
        } else {
            what = "forkchoiceUpdated " + hex32(pick).substr(0, 10);
            const json s = node.fcu(pick);
            INFO("step " << step << ": " << what << " (head " << before.number << " " << hex32(before.hash).substr(0, 10) << ") -> "
                         << s.dump());
            const std::string status = s["status"].get<std::string>();
            if (pick == before.hash || canon.contains(pick)) {
                REQUIRE(status == "VALID");
                REQUIRE(s["latestValidHash"] == hex32(pick));
                REQUIRE(node.head().hash == before.hash);  // an ancestor: the head stays
            } else if (const auto known = discovered.find(pick); known != discovered.end()) {
                REQUIRE(status == "INVALID");
                REQUIRE(s["latestValidHash"] == hex32(known->second));
                REQUIRE(node.head().hash == before.hash);
            } else {
                const auto w = walk(pick);
                if (w.how == Walk::kInvalid) {
                    REQUIRE(status == "INVALID");
                    REQUIRE(s["latestValidHash"] == hex32(w.lvh));
                    REQUIRE(node.head().hash == before.hash);
                } else if (w.how == Walk::kMissing) {
                    REQUIRE(status == "SYNCING");
                    REQUIRE(s["latestValidHash"].is_null());
                    REQUIRE(node.head().hash == before.hash);
                } else if (tree.invalid(pick)) {
                    // Some block on the way is invalid and not known to be: it is executed, and found out.
                    REQUIRE(status == "INVALID");
                    const auto expect = tree.lvh(pick);
                    REQUIRE(s["latestValidHash"] == hex32(expect));
                    // Everything from the oldest bad block down is... only that block is marked by the walk.
                    evmc::bytes32 first_bad{};
                    for (const auto& h : w.path) {
                        if (tree.bad.contains(h)) {
                            first_bad = h;
                            break;
                        }
                    }
                    REQUIRE(first_bad != evmc::bytes32{});
                    discovered[first_bad] = expect;
                    // The node is where the CL last had it: put back, whatever the reorg did on the way.
                    REQUIRE(node.head().hash == before.hash);
                } else {
                    REQUIRE(status == "VALID");
                    REQUIRE(s["latestValidHash"] == hex32(pick));
                    REQUIRE(node.head().hash == pick);
                }
            }
        }
        // The head only ever is a block of the tree that is valid.
        REQUIRE_FALSE(tree.invalid(node.head().hash));
        if (rng() % 5 == 0) check_database();
        if (rng() % 7 == 0) node.settle();
    }
    check_database();
    CHECK(node.engine->side_chain_blocks() <= SideChains::kDefaultBlocks);
}

}  // namespace

TEST_CASE("review: a random walk of payloads and forkchoice updates over a tree of valid and invalid blocks",
          "[node][engine][fork][review][walk]") {
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});
    const uint64_t seed = GENERATE(uint64_t{1}, uint64_t{2}, uint64_t{3}, uint64_t{4});
    CAPTURE(async, keep, seed);
    random_walk(seed * 0x9e3779b97f4a7c15ULL + (async ? 1 : 0), async, keep, 150);
}

TEST_CASE("review: the random walk, many more runs (hidden: run by name)", "[.][node][engine][fork][review][walkmany]") {
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});
    const uint64_t seed = static_cast<uint64_t>(GENERATE(Catch::Generators::range(100, 160)));
    CAPTURE(async, keep, seed);
    random_walk(seed * 0x9e3779b97f4a7c15ULL + (async ? 1 : 0), async, keep, 400);
}

TEST_CASE("review: payloads, forkchoice updates and body requests from four threads end on a consistent node",
          "[node][engine][fork][review][threads]") {
    // As the HTTP server's workers deliver them: any order, repeated, at once. Every answer must be one the Engine API allows
    // for that block (never INVALID for a valid block, never VALID for an invalid one), nothing may hang, and when it stops the
    // node is on the chain of its head, with that chain's database, witness and state.
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});
    CAPTURE(async, keep);
    const Fixture& fx = fixture();
    Rig node{"conc", 8, async, keep};
    feed(node, fx.common);
    node.engine->set_log_interval(std::chrono::hours{1});
    CoutCapture capture;

    std::mutex bad_mu;
    std::vector<std::string> bad;
    auto problem = [&](const std::string& p) {
        std::lock_guard lk{bad_mu};
        bad.push_back(p);
    };
    auto traffic = [&](uint64_t seed) {
        std::mt19937_64 rng{seed};
        for (int i = 0; i < 250; ++i) {
            const evmc::bytes32 pick = fx.everything[rng() % fx.everything.size()];
            const Block& blk = fx.tree.at(pick);
            const bool invalid = fx.tree.invalid(pick);
            const std::string name = std::to_string(blk.header.number) + " " + hex32(pick).substr(0, 10) + (invalid ? " (invalid)" : "");
            switch (rng() % 4) {
                case 0:
                case 1: {
                    const json r = json::parse(node.engine->handle(new_payload_request(blk).dump()));
                    if (!r.contains("result")) {
                        problem("newPayload " + name + ": " + r.dump());
                        break;
                    }
                    const std::string st = r["result"]["status"].get<std::string>();
                    if (st != "VALID" && st != "ACCEPTED" && st != "SYNCING" && st != "INVALID") problem("newPayload " + name + ": " + st);
                    if (invalid && st == "VALID") problem("newPayload " + name + " answered VALID");
                    if (!invalid && st == "INVALID") problem("newPayload " + name + " answered INVALID");
                    break;
                }
                case 2: {
                    const json r = json::parse(node.engine->handle(forkchoice_request(pick).dump()));
                    if (!r.contains("result")) {
                        problem("forkchoiceUpdated " + name + ": " + r.dump());
                        break;
                    }
                    const std::string st = r["result"]["payloadStatus"]["status"].get<std::string>();
                    if (st != "VALID" && st != "SYNCING" && st != "INVALID") problem("forkchoiceUpdated " + name + ": " + st);
                    if (invalid && st == "VALID") problem("forkchoiceUpdated " + name + " answered VALID");
                    if (!invalid && st == "INVALID") problem("forkchoiceUpdated " + name + " answered INVALID");
                    break;
                }
                default: {
                    const json r = json::parse(node.engine->handle(
                        json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_getPayloadBodiesByHashV1"},
                             {"params", json::array({json::array({hex32(pick), hex32(word(rng()))})})}}
                            .dump()));
                    if (!r.contains("result") || r["result"].size() != 2 || !r["result"][1].is_null()) problem("bodies " + name + ": " + r.dump());
                    (void)node.engine->handle(R"({"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]})");
                    break;
                }
            }
            if (rng() % 4 == 0) std::this_thread::sleep_for(std::chrono::microseconds(rng() % 500));
        }
    };
    std::vector<std::thread> threads;
    for (uint64_t t = 0; t < 4; ++t) threads.emplace_back(traffic, 0xc0ffee00ULL + t * 7919 + (async ? 1 : 0));
    for (auto& t : threads) t.join();
    {
        std::string all;
        for (const auto& b : bad) all += b + "; ";
        INFO("answers that should not have been given: " << all);
        CHECK(bad.empty());
    }
    check_node(node, fx, keep);
    CHECK(node.engine->side_chain_blocks() <= SideChains::kDefaultBlocks);
}

TEST_CASE("review: a sibling at every depth of the undo window, and the first one past it", "[node][engine][fork][review][window]") {
    // Retention 8, a chain of twelve blocks (2..13). A sibling whose parent is the canonical block `depth` behind the head:
    // unwind_to goes back `depth` blocks for depth up to 8 and refuses more. The hash index is one shorter than that (the
    // commit that made block 13 head pruned the index entry of block 5 with its undo record): newPayload does not recognise a
    // parent 8 back, and says SYNCING -- keeping the payload, so that the forkchoiceUpdated that names it, which looks at the
    // canonical row and not the index, still goes. Past 8 nothing can.
    const bool async = GENERATE(false, true);
    const int depth = GENERATE(1, 2, 7, 8, 9);
    CAPTURE(async, depth);
    std::vector<std::vector<silkworm::Withdrawal>> many;
    for (uint64_t i = 0; i < 12; ++i) many.push_back(pay(100 + i, 2, 1 + i));
    const auto chain = build_branch({}, many);  // blocks 2..13
    REQUIRE(chain.size() == 12);
    const uint64_t head_number = 13;
    // The sibling's parent is the block `depth` behind the head: block 13 - depth.
    const size_t parent_index = static_cast<size_t>(13 - depth - 2);  // chain[i] is block i + 2
    const std::vector<Block> prefix(chain.begin(), chain.begin() + static_cast<std::ptrdiff_t>(parent_index) + 1);
    const auto sib = build_branch(prefix, {pay(500, 5, 7)});
    REQUIRE(sib[0].header.number == head_number - static_cast<uint64_t>(depth) + 1);
    const Reference ref_chain{chain};
    const Reference ref_sib{cat(prefix, sib)};

    Rig node{"window", 8, async};
    feed(node, chain);
    REQUIRE(node.head().number == head_number);
    const auto s = node.np(sib[0]);
    INFO("answer " << s.dump());
    if (depth <= 7) {
        CHECK(s["status"] == "ACCEPTED");
    } else {
        CHECK(s["status"] == "SYNCING");
    }
    if (depth <= 8) {
        const json f = node.fcu(sib[0].header.hash());
        INFO("fcu " << f.dump());
        REQUIRE(f["status"] == "VALID");
        CHECK(node.head().hash == sib[0].header.hash());
        node.settle();
        CHECK(node.state(universe()) == ref_sib.node.state(universe()));
        CHECK(node.witness_of(sib[0].header.number) == sib[0].header.hash());
        // And back, executing `depth` blocks from what the unwind kept.
        const json back = node.fcu(chain.back().header.hash());
        INFO("back " << back.dump());
        REQUIRE(back["status"] == "VALID");
        CHECK(node.head().hash == chain.back().header.hash());
        node.settle();
        CHECK(node.state(universe()) == ref_chain.node.state(universe()));
        CHECK(node.witness_of(head_number) == chain.back().header.hash());
    } else {
        CHECK(node.fcu(sib[0].header.hash())["status"] == "SYNCING");
        CHECK(node.head().hash == chain.back().header.hash());
        node.settle();
        CHECK(node.state(universe()) == ref_chain.node.state(universe()));
    }
}

TEST_CASE("review: the boundary entry is ignored while the head's commit is in flight", "[node][engine][fork][review][window]") {
    // The window case's depth 8, pinned. The commit that made block 13 head deletes the index entry of block 5 with its
    // undo record; while it is still running a snapshot shows the entry, and newPayload read it as a parent inside the
    // window and said ACCEPTED -- which the settled node, the entry gone, contradicts with SYNCING. Settled, put the entry
    // back (what that snapshot showed) and the same payload must say the same thing with it as without it, and again once
    // the commit's phase has moved: the answer is the database's and the head's, not the commit's.
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    std::vector<std::vector<silkworm::Withdrawal>> many;
    for (uint64_t i = 0; i < 12; ++i) many.push_back(pay(100 + i, 2, 1 + i));
    const auto chain = build_branch({}, many);  // blocks 2..13
    REQUIRE(chain.size() == 12);
    const uint64_t depth = 8;
    const size_t parent_index = static_cast<size_t>(13 - depth - 2);   // chain[i] is block i + 2: the parent is block 5
    const std::vector<Block> prefix(chain.begin(), chain.begin() + static_cast<std::ptrdiff_t>(parent_index) + 1);
    const auto sib = build_branch(prefix, {pay(500, 5, 7)});           // block 6, on block 5: the boundary
    REQUIRE(sib[0].header.number == 13 - depth + 1);
    const auto shallow = build_branch(std::vector<Block>(chain.begin(), chain.begin() + 5), {pay(600, 6, 8)});  // 7', on block 6
    const Reference ref_chain{chain};
    const Reference ref_sib{cat(prefix, sib)};

    Rig node{"boundary", 8, async};
    feed(node, chain);
    REQUIRE(node.head().number == 13);
    node.settle();
    // Settled, the entry is gone: the parent is unknown, SYNCING.
    REQUIRE(node.np(sib[0])["status"] == "SYNCING");
    // What the pre-commit snapshot showed, restored: the same answer, not the ACCEPTED a raced read gave.
    {
        auto w = node.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(node.db->put_hash2num(*w, chain[3].header.hash(), 5).has_value());
        REQUIRE(w->commit().has_value());
    }
    const std::string first = node.np(sib[0])["status"];
    REQUIRE(first == "SYNCING");
    node.settle();
    REQUIRE(node.np(sib[0])["status"] == first);  // the answer the commit's phase cannot move
    // One block less deep is not the entry the commit deletes: still ACCEPTED, boundary entry back or not.
    REQUIRE(node.np(shallow[0])["status"] == "ACCEPTED");
    // The payload is kept, and the forkchoiceUpdated that names it still goes.
    const json f = node.fcu(sib[0].header.hash());
    INFO("fcu " << f.dump());
    REQUIRE(f["status"] == "VALID");
    CHECK(node.head().hash == sib[0].header.hash());
    node.settle();
    CHECK(node.state(universe()) == ref_sib.node.state(universe()));
    CHECK(node.witness_of(sib[0].header.number) == sib[0].header.hash());
    // And back, as the window case goes.
    const json back = node.fcu(chain.back().header.hash());
    INFO("back " << back.dump());
    REQUIRE(back["status"] == "VALID");
    CHECK(node.head().hash == chain.back().header.hash());
    node.settle();
    CHECK(node.state(universe()) == ref_chain.node.state(universe()));
    CHECK(node.witness_of(13) == chain.back().header.hash());
}

namespace {

//! The same traffic with side chains of one to five blocks that are resized as it goes, so that what a reorg needs is often
//! not there (and the answer is then SYNCING, whatever the model of an unbounded cache would say). What must hold whatever the
//! cache keeps: a payload that does not extend the head never moves it, no answer is INVALID for a valid block or VALID for an
//! invalid one, the head is a valid block that the node ran, and what the database holds is the head's chain.
void safety_walk(uint64_t seed, bool async, size_t keep, int steps) {
    const Fixture& fx = fixture();
    const Tree& tree = fx.tree;
    Rig node{"safety", 8, async, keep};
    feed(node, fx.common);
    std::mt19937_64 rng{seed};
    CoutCapture capture;
    size_t limit = SideChains::kDefaultBlocks;
    for (int step = 0; step < steps; ++step) {
        if (rng() % 6 == 0) {
            limit = 1 + rng() % 5;
            node.engine->set_side_chain_limits(limit, size_t{1} << 30);
        }
        const auto before = node.head();
        const evmc::bytes32 pick = fx.everything[rng() % fx.everything.size()];
        const Block& blk = tree.at(pick);
        const bool invalid = tree.invalid(pick);
        if (rng() % 100 < 55) {
            const json s = node.np(blk);
            INFO("step " << step << ": newPayload " << blk.header.number << " " << hex32(pick).substr(0, 10) << " -> " << s.dump());
            const std::string st = s["status"].get<std::string>();
            CHECK((st != "INVALID" || invalid));
            CHECK((st != "VALID" || !invalid));
            if (blk.header.parent_hash != before.hash) {
                REQUIRE(node.head().hash == before.hash);
            } else if (!invalid) {
                REQUIRE(st == "VALID");
                REQUIRE(node.head().hash == pick);
            }
        } else {
            const json s = node.fcu(pick);
            INFO("step " << step << ": forkchoiceUpdated " << blk.header.number << " " << hex32(pick).substr(0, 10) << " (head "
                         << before.number << ", side chains hold " << limit << ") -> " << s.dump());
            const std::string st = s["status"].get<std::string>();
            CHECK((st != "INVALID" || invalid));
            CHECK((st != "VALID" || !invalid));
            if (st == "SYNCING") {
                REQUIRE(node.head().hash == before.hash);
            } else if (st == "INVALID") {
                // The node is put back where the CL last had it -- if the blocks it was on could be kept (the unwind keeps
                // only what fits, and a reorg of this tree is at most four deep); if not it stays where the failed branch left
                // it, a valid block of its own chain (and the line says so).
                if (limit >= 4) REQUIRE(node.head().hash == before.hash);
            } else {
                // The head is the block, or the block is behind it on the chain.
                const auto chain = tree.chain_to(node.head().hash);
                bool on_chain = false;
                for (const auto& b : chain) on_chain = on_chain || b.header.hash() == pick;
                REQUIRE(on_chain);
            }
        }
        REQUIRE_FALSE(tree.invalid(node.head().hash));
        CHECK(node.engine->side_chain_blocks() <= limit);
        if (rng() % 5 == 0) check_node(node, fx, keep);
        if (rng() % 7 == 0) node.settle();
    }
    check_node(node, fx, keep);
}

}  // namespace

TEST_CASE("review: the random walk with side chains of one to five blocks", "[node][engine][fork][review][walk][small]") {
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});
    const uint64_t seed = GENERATE(uint64_t{11}, uint64_t{12}, uint64_t{13}, uint64_t{14});
    CAPTURE(async, keep, seed);
    safety_walk(seed * 0x9e3779b97f4a7c15ULL + (async ? 1 : 0), async, keep, 150);
}

TEST_CASE("review: the random walk with small side chains, many more runs (hidden: run by name)",
          "[.][node][engine][fork][review][walkmany][small]") {
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});
    const uint64_t seed = static_cast<uint64_t>(GENERATE(Catch::Generators::range(200, 260)));
    CAPTURE(async, keep, seed);
    safety_walk(seed * 0x9e3779b97f4a7c15ULL + (async ? 1 : 0), async, keep, 400);
}

namespace {

//! A consensus client that holds a chain with random empty slots: just enough of BeaconSource for slot_for_block.
struct SparseCl final : BeaconSource {
    std::map<uint64_t, uint64_t> number_at;  // slot -> block number (the canonical chain)
    uint64_t head_slot{0};
    size_t requests{0};
    int status_{0};

    ClPayload make(uint64_t slot) const {
        ClPayload cp;
        cp.number = number_at.at(slot);
        cp.slot = slot;
        cp.block_hash = word(cp.number);
        cp.parent_hash = word(cp.number - 1);
        cp.parent_beacon_block_root = word(0xB000 + cp.number - 1);
        cp.engine_json = "{}";
        return cp;
    }
    Result<std::optional<ClPayload>> head_payload() override {
        ++requests;
        status_ = 200;
        return std::optional<ClPayload>{make(head_slot)};
    }
    Result<std::optional<ClPayload>> payload_at_slot(uint64_t slot) override {
        ++requests;
        if (!number_at.contains(slot)) {
            status_ = 404;
            return std::optional<ClPayload>{};
        }
        status_ = 200;
        return std::optional<ClPayload>{make(slot)};
    }
    Result<std::optional<ClPayload>> payload_by_root(const evmc::bytes32&) override { return std::optional<ClPayload>{}; }
    int last_status() const noexcept override { return status_; }
};

}  // namespace

TEST_CASE("review: slot_for_block against a chain with random empty slots never names the wrong slot",
          "[node][clcatchup][review][slotfor]") {
    std::mt19937_64 rng{0x51075};
    size_t found = 0, errors = 0, beyond = 0, worst_requests = 0;
    for (int run = 0; run < 300; ++run) {
        SparseCl cl;
        const uint64_t first_number = 1000 + rng() % 1000;
        const uint64_t count = 20 + rng() % 400;
        uint64_t slot = 5'000'000 + rng() % 1000;
        const uint64_t miss_percent = rng() % 40;  // up to 40% of slots empty, in runs
        std::map<uint64_t, uint64_t> truth;        // number -> slot
        for (uint64_t i = 0; i < count; ++i) {
            // empty slots before this block: mostly none, sometimes a run (rarely a very long one)
            while (rng() % 100 < miss_percent && slot < 100'000'000) {
                ++slot;
                if (rng() % 2000 == 0) slot += 70 + rng() % 40;  // a run of empties longer than the search walks over
            }
            const uint64_t n = first_number + i;
            cl.number_at[slot] = n;
            truth[n] = slot;
            cl.head_slot = slot;
            ++slot;
        }
        for (int q = 0; q < 12; ++q) {
            const uint64_t n = first_number + rng() % (count + 3) - (rng() % 2);  // a few below the first and above the head
            cl.requests = 0;
            const auto r = cl.slot_for_block(n);
            worst_requests = std::max(worst_requests, cl.requests);
            if (!r) {
                ++errors;  // allowed: a run of empties it will not walk over, or probes exhausted -- an answer that is not one
                continue;
            }
            if (!r->has_value()) {
                ++beyond;
                CHECK(n > first_number + count - 1);  // "beyond the head" is only said past the head
                continue;
            }
            ++found;
            const auto it = truth.find(n);
            INFO("run " << run << " number " << n);
            REQUIRE(it != truth.end());
            CHECK(**r == it->second);
        }
    }
    INFO("found " << found << ", errors " << errors << ", beyond " << beyond << ", most requests for one search " << worst_requests);
    CHECK(found > 2000);
    // Errors are for the long runs only (and a few probes): the search does not give up on an ordinary chain.
    CHECK(errors < found / 10);
}

TEST_CASE("review: a failed branch that the side chains cannot put back leaves the node on the anchor, and says so",
          "[node][engine][fork][review]") {
    // Room for one block: the branch (one invalid block on block 4) fits, the two blocks an unwind takes off do not (an unwind
    // keeps nothing unless every block fits), so when the branch turns out invalid the original chain is gone. The node is left on
    // the last valid block (the anchor), consistent, the answer is INVALID with the anchor as the latest valid hash, and the
    // line says where the node stands. The CL's chain is then followed by the catch-up -- or, as here, by payloads that extend the
    // head.
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();                                      // blocks 2, 3, 4
    const auto x = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101)});    // blocks 5, 6: the node's
    const Block bad = make_block(common.back().header, pay(8, 3, 9), word(0xbad9));  // block 5', invalid
    const Reference ref_x{cat(common, x)};
    const Reference ref_c{common};
    Rig node{"unrestorable", 8, async};
    feed(node, cat(common, x));
    node.engine->set_side_chain_limits(1, size_t{1} << 30);
    REQUIRE(node.np(bad)["status"] == "ACCEPTED");
    REQUIRE(node.engine->side_chain_blocks() == 1);

    CoutCapture capture;
    const json r = node.fcu(bad.header.hash());
    INFO("answer " << r.dump());
    CHECK(r["status"] == "INVALID");
    CHECK(r["latestValidHash"] == hex32(common.back().header.hash()));
    const auto lines = capture.lines_with("\"reorg\":\"failed\"");
    REQUIRE(lines.size() == 1);
    const json line = json::parse(lines[0].substr(lines[0].find('{')));
    CHECK(line["restored"] == false);
    CHECK(line["on"] == "the anchor");
    CHECK(line["head"] == 4);
    // The node is on block 4, with that chain's database, witness and state.
    CHECK(node.head().hash == common.back().header.hash());
    node.settle();
    CHECK(*node.canonical(4) == common.back().header.hash());
    CHECK_FALSE(node.canonical(5).has_value());
    CHECK(node.witness_of(4) == common.back().header.hash());
    CHECK(node.state(universe()) == ref_c.node.state(universe()));
    // What it had run beyond block 4 is not held (the CL's forkchoiceUpdated for it is SYNCING)...
    CHECK(node.fcu(x.back().header.hash())["status"] == "SYNCING");
    CHECK(node.fcu(bad.header.hash())["status"] == "INVALID");  // the verdict is kept
    // ...and the blocks, sent again, extend the head and are executed: the node is back on that chain.
    CHECK(node.np(x[0])["status"] == "VALID");
    CHECK(node.np(x[1])["status"] == "VALID");
    CHECK(node.fcu(x.back().header.hash())["status"] == "VALID");
    node.settle();
    CHECK(node.head().hash == x.back().header.hash());
    CHECK(node.state(universe()) == ref_x.node.state(universe()));
    CHECK(node.witness_of(6) == x[1].header.hash());
}
