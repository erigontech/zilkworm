// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Forks through the Engine API.
//
// The scenario: the node executed block 26210446 (VALID), and the consensus client then sent engine_newPayload for a competing sibling
// 26210446. newPayload unwound the head to the parent and executed the sibling (the head moved with no forkchoiceUpdated), the chain
// went on from the first block, the unwind had deleted that block's hash index, body and undo record, and the node sat on the orphan.
// The Engine API does not ask for that: newPayload validates (a payload that does not extend the canonical chain is ACCEPTED) and
// forkchoiceUpdated moves the head. Shown here: a payload that does not extend the head never moves it; a forkchoiceUpdated naming a
// kept block does (unwinding to the fork point and executing the kept blocks, witnesses and all); a branch that fails leaves the node
// where the CL last had it; and that exact sequence.
//
// The blocks are real: each executes on the node, and a branch is built in a database of its own (fork_test_util.hpp).

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/side_chain.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using nlohmann::json;
using silkworm::Block;

namespace {

//! The accounts the branches pay to: which branch a node is on shows in their balances.
const std::vector<evmc::address>& universe() {
    static const std::vector<evmc::address> u{addr(1), addr(2), addr(3), addr(4), addr(5)};
    return u;
}

}  // namespace

TEST_CASE("side chains: a block costs what it holds, and the oldest go first", "[node][engine][fork][sidechain]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(common, {pay(6, 4, 300)});
    auto share = [](const Block& blk) { return std::make_shared<const Block>(blk); };

    SECTION("count bound: the oldest is the one that goes") {
        SideChains s{2, size_t{1} << 30};
        CHECK(s.put(share(a[0]), a[0].header.hash()) == SideChains::Put::kAdded);
        CHECK(s.put(share(b[0]), b[0].header.hash()) == SideChains::Put::kAdded);
        CHECK(s.put(share(b[0]), b[0].header.hash()) == SideChains::Put::kHeld);  // nothing changes
        CHECK(s.size() == 2);
        CHECK(s.put(share(c[0]), c[0].header.hash()) == SideChains::Put::kAdded);
        CHECK(s.size() == 2);
        CHECK(s.evicted() == 1);
        CHECK_FALSE(s.find(a[0].header.hash()).has_value());
        REQUIRE(s.find(b[0].header.hash()).has_value());
        REQUIRE(s.find(c[0].header.hash()).has_value());
        CHECK(s.find(c[0].header.hash())->number == c[0].header.number);
        CHECK(s.find(c[0].header.hash())->parent == c[0].header.parent_hash);
        // Holding a block again does not make it newer.
        CHECK(s.put(share(b[0]), b[0].header.hash()) == SideChains::Put::kHeld);
        CHECK(s.put(share(a[0]), a[0].header.hash()) == SideChains::Put::kAdded);
        CHECK_FALSE(s.find(b[0].header.hash()).has_value());  // b was older than c
        CHECK(s.find(c[0].header.hash()).has_value());
    }
    SECTION("byte bound, and a block larger than the bound alone is not kept") {
        const size_t one = SideChains::approx_bytes(a[0]);
        REQUIRE(one > 0);
        SideChains s{100, one * 2 + one / 2};  // two blocks and a half
        CHECK(s.put(share(a[0]), a[0].header.hash()) == SideChains::Put::kAdded);
        CHECK(s.put(share(b[0]), b[0].header.hash()) == SideChains::Put::kAdded);
        CHECK(s.bytes() == 2 * one);
        CHECK(s.put(share(c[0]), c[0].header.hash()) == SideChains::Put::kAdded);
        CHECK(s.size() == 2);
        CHECK(s.bytes() <= one * 2 + one / 2);
        CHECK_FALSE(s.find(a[0].header.hash()).has_value());
        SideChains tiny{100, one - 1};
        CHECK(tiny.put(share(a[0]), a[0].header.hash()) == SideChains::Put::kTooBig);
        CHECK(tiny.size() == 0);
        SideChains off{0, size_t{1} << 30};
        CHECK(off.put(share(a[0]), a[0].header.hash()) == SideChains::Put::kTooBig);
        CHECK(off.size() == 0);
    }
    SECTION("lowering the bounds drops what no longer fits, oldest first") {
        SideChains s{10, size_t{1} << 30};
        s.put(share(a[0]), a[0].header.hash());
        s.put(share(b[0]), b[0].header.hash());
        s.put(share(c[0]), c[0].header.hash());
        s.set_limits(1, size_t{1} << 30);
        CHECK(s.size() == 1);
        CHECK(s.find(c[0].header.hash()).has_value());
        CHECK(s.bytes() == SideChains::approx_bytes(c[0]));
        s.erase(c[0].header.hash());
        CHECK(s.size() == 0);
        CHECK(s.bytes() == 0);
    }
    SECTION("invalid blocks are remembered, with the latest valid hash above them, and the oldest verdicts go") {
        SideChains s;
        s.put(share(a[0]), a[0].header.hash());
        s.mark_bad(a[0].header.hash(), b[0].header.hash());
        CHECK_FALSE(s.find(a[0].header.hash()).has_value());  // an invalid block is not kept as a block
        REQUIRE(s.bad(a[0].header.hash()).has_value());
        CHECK(*s.bad(a[0].header.hash()) == b[0].header.hash());
        CHECK_FALSE(s.bad(b[0].header.hash()).has_value());
        s.mark_bad(a[0].header.hash(), c[0].header.hash());  // a later verdict replaces it
        CHECK(*s.bad(a[0].header.hash()) == c[0].header.hash());
        // A block that has been executed and is VALID since has no verdict against it any more.
        s.settled(a[0].header.hash());
        CHECK_FALSE(s.bad(a[0].header.hash()).has_value());
        s.mark_bad(a[0].header.hash(), c[0].header.hash());
        for (uint64_t i = 0; i < SideChains::kMaxBad + 5; ++i) s.mark_bad(word(i + 1000), word(1));
        CHECK_FALSE(s.bad(a[0].header.hash()).has_value());  // pushed out, as the oldest
        CHECK(s.bad(word(SideChains::kMaxBad + 1004)).has_value());
    }
}

TEST_CASE("a sibling payload is ACCEPTED and moves nothing", "[node][engine][fork]") {
    // Both ways the node runs: the commit of the block before has landed, or is still landing when the sibling arrives (what
    // it is in production, and what it was at 10:21).
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const Reference ref_a{cat(common, a)};
    REQUIRE(a[0].header.hash() != b[0].header.hash());
    REQUIRE(a[0].header.parent_hash == b[0].header.parent_hash);

    Rig node{"sibling", 8, async};
    feed(node, common);
    REQUIRE(node.np(a[0])["status"] == "VALID");
    const auto head_before = node.head();
    REQUIRE(head_before.number == 5);
    REQUIRE(head_before.hash == a[0].header.hash());

    json s;
    CoutCapture capture;
    s = node.np(b[0]);  // no settle in between: the commit of A may be landing
    INFO("answer " << s.dump());
    CHECK(s["status"] == "ACCEPTED");
    CHECK(s["latestValidHash"].is_null());
    CHECK(s["validationError"].is_null());
    CHECK(node.engine->payloads_accepted() == 1);
    CHECK(node.engine->shallow_reorgs() == 0);
    CHECK(node.engine->side_chain_blocks() == 1);
    CHECK(capture.lines_with("\"newPayload\":\"ACCEPTED\"").size() == 1);
    CHECK(capture.lines_with("\"reorg\"").empty());

    // Nothing moved: the head, the database, the state, the witness of the block that is canonical.
    const auto head_after = node.head();
    CHECK(head_after.number == head_before.number);
    CHECK(head_after.hash == head_before.hash);
    CHECK(head_after.state_root == head_before.state_root);
    node.settle();
    REQUIRE(node.canonical(5).has_value());
    CHECK(*node.canonical(5) == a[0].header.hash());
    CHECK(node.has_body(a[0].header.hash()));
    CHECK(node.indexed(a[0].header.hash()).value_or(0) == 5);
    CHECK_FALSE(node.has_body(b[0].header.hash()));  // it was not executed
    CHECK_FALSE(node.indexed(b[0].header.hash()).has_value());
    CHECK(node.state(universe()) == ref_a.node.state(universe()));
    CHECK(node.witness_of(5) == a[0].header.hash());
    CHECK_FALSE(node.witness(5).empty());

    // What the CL asks for when it has blinded the block it holds: its body. The incident's unwind had deleted it.
    const json bodies = node.call(json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_getPayloadBodiesByHashV1"},
                                       {"params", json::array({json::array({hex32(a[0].header.hash())})})}});
    REQUIRE(bodies.contains("result"));
    CHECK_FALSE(bodies["result"][0].is_null());

    // The sibling again is the same answer, and is not kept twice.
    CHECK(node.np(b[0])["status"] == "ACCEPTED");
    CHECK(node.engine->side_chain_blocks() == 1);
}

TEST_CASE("forkchoiceUpdated to the sibling reorgs onto it, and a second one goes back", "[node][engine][fork]") {
    const bool async = GENERATE(false, true);
    const size_t keep = GENERATE(size_t{0}, size_t{4});  // witnesses in the database, or in a WitnessStore as the node runs
    CAPTURE(async, keep);
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const Reference ref_a{cat(common, a)};
    const Reference ref_b{cat(common, b)};
    const std::string state_a = ref_a.node.state(universe());
    const std::string state_b = ref_b.node.state(universe());
    REQUIRE(state_a != state_b);

    Rig node{"reorg", 8, async, keep};
    feed(node, common);
    REQUIRE(node.np(a[0])["status"] == "VALID");
    REQUIRE(node.np(b[0])["status"] == "ACCEPTED");

    {
        CoutCapture capture;
        const json r = node.fcu(b[0].header.hash());
        INFO("answer " << r.dump());
        CHECK(r["status"] == "VALID");
        CHECK(r["latestValidHash"] == hex32(b[0].header.hash()));
        CHECK(node.engine->shallow_reorgs() == 1);
        const auto lines = capture.lines_with("\"reorg\":\"forkchoice\"");
        REQUIRE(lines.size() == 1);
        const json line = json::parse(lines[0].substr(lines[0].find('{')));
        CHECK(line["from"] == 5);
        CHECK(line["to"] == 5);
        CHECK(line["anchor"] == 4);
        CHECK(line["unwound"] == 1);
        CHECK(line["executed"] == 1);
        CHECK(line["from_hash"] == hex32(a[0].header.hash()));
        CHECK(line["to_hash"] == hex32(b[0].header.hash()));
        // The blocks a reorg executes are not payloads: no VALID line, whose figures the latency scripts read.
        CHECK(capture.lines_with("\"newPayload\":\"VALID\"").empty());
    }
    // The head is B: its state, its witness, its hash index and body; A's are gone from the database, and A is kept.
    CHECK(node.head().hash == b[0].header.hash());
    CHECK(node.head().number == 5);
    CHECK(node.head().state_root == b[0].header.state_root);
    node.settle();
    CHECK(*node.canonical(5) == b[0].header.hash());
    CHECK(node.has_body(b[0].header.hash()));
    CHECK(node.indexed(b[0].header.hash()).value_or(0) == 5);
    CHECK_FALSE(node.has_body(a[0].header.hash()));
    CHECK_FALSE(node.indexed(a[0].header.hash()).has_value());
    CHECK(node.state(universe()) == state_b);
    CHECK(node.witness_of(5) == b[0].header.hash());  // not A's, which this height had a moment ago
    CHECK(node.engine->side_chain_blocks() == 1);     // A: no payload needs to be sent again

    // A's body left the database with its block, but A is kept, and a CL that has blinded it can still be given the body; a
    // hash nobody holds is null.
    {
        const json bodies = node.call(json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_getPayloadBodiesByHashV1"},
                                           {"params", json::array({json::array({hex32(a[0].header.hash()), hex32(b[0].header.hash()),
                                                                                hex32(word(4242))})})}});
        REQUIRE(bodies.contains("result"));
        REQUIRE(bodies["result"].size() == 3);
        REQUIRE_FALSE(bodies["result"][0].is_null());  // A, from the side chains
        CHECK(bodies["result"][0]["transactions"].empty());
        REQUIRE(bodies["result"][0]["withdrawals"].size() == 1);
        CHECK(bodies["result"][0]["withdrawals"][0]["amount"] == "0x64");  // pay(4, 2, 100)
        REQUIRE_FALSE(bodies["result"][1].is_null());  // B, from the database
        CHECK(bodies["result"][1]["withdrawals"][0]["amount"] == "0xc8");  // pay(5, 3, 200)
        CHECK(bodies["result"][2].is_null());
    }

    // And back: the CL went back to the branch we left. A is executed from what was kept.
    {
        const json r = node.fcu(a[0].header.hash());
        CHECK(r["status"] == "VALID");
        CHECK(r["latestValidHash"] == hex32(a[0].header.hash()));
    }
    CHECK(node.engine->shallow_reorgs() == 2);
    CHECK(node.head().hash == a[0].header.hash());
    node.settle();
    CHECK(*node.canonical(5) == a[0].header.hash());
    CHECK(node.has_body(a[0].header.hash()));
    CHECK_FALSE(node.has_body(b[0].header.hash()));
    CHECK(node.state(universe()) == state_a);
    CHECK(node.witness_of(5) == a[0].header.hash());
    CHECK(node.head().state_root == a[0].header.state_root);
    CHECK(node.engine->side_chain_blocks() == 1);  // B, now

    // The head the CL names is the head: nothing to do.
    CHECK(node.fcu(a[0].header.hash())["status"] == "VALID");
    CHECK(node.engine->shallow_reorgs() == 2);
}

TEST_CASE("a side chain of three blocks is executed in order by one forkchoiceUpdated", "[node][engine][fork]") {
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = build_branch({}, {pay(1, 1, 10), pay(2, 1, 20)});  // blocks 2, 3
    const auto a = build_branch(common, {pay(3, 2, 100), pay(4, 2, 101)});  // 4, 5: the node's
    const auto b = build_branch(common, {pay(5, 3, 200), pay(6, 3, 201), pay(7, 3, 202)});  // 4', 5', 6'
    const Reference ref_a{cat(common, a)};
    const Reference ref_b{cat(common, b)};

    SECTION("to its tip: two blocks are unwound, three executed") {
        Rig node{"deep", 8, async};
        feed(node, cat(common, a));
        REQUIRE(node.head().number == 5);
        // Each payload's parent is a block we hold -- the fork point, then the one before it in the side chains.
        for (const auto& blk : b) CHECK(node.np(blk)["status"] == "ACCEPTED");
        CHECK(node.engine->side_chain_blocks() == 3);
        CHECK(node.head().hash == a[1].header.hash());

        CoutCapture capture;
        const json r = node.fcu(b[2].header.hash());
        CHECK(r["status"] == "VALID");
        CHECK(r["latestValidHash"] == hex32(b[2].header.hash()));
        const auto lines = capture.lines_with("\"reorg\":\"forkchoice\"");
        REQUIRE(lines.size() == 1);
        const json line = json::parse(lines[0].substr(lines[0].find('{')));
        CHECK(line["anchor"] == 3);
        CHECK(line["unwound"] == 2);
        CHECK(line["executed"] == 3);
        CHECK(node.head().number == 6);
        CHECK(node.head().hash == b[2].header.hash());
        node.settle();
        for (size_t i = 0; i < b.size(); ++i) {
            CHECK(*node.canonical(4 + i) == b[i].header.hash());
            CHECK(node.witness_of(4 + i) == b[i].header.hash());
            CHECK(node.has_body(b[i].header.hash()));
        }
        CHECK_FALSE(node.has_body(a[0].header.hash()));
        CHECK_FALSE(node.has_body(a[1].header.hash()));
        CHECK(node.state(universe()) == ref_b.node.state(universe()));
        CHECK(node.engine->side_chain_blocks() == 2);  // the two blocks the reorg took off: A's branch

        // Back to the old branch's tip, from what was kept: three unwound, two executed.
        CHECK(node.fcu(a[1].header.hash())["status"] == "VALID");
        CHECK(node.head().hash == a[1].header.hash());
        node.settle();
        CHECK(node.state(universe()) == ref_a.node.state(universe()));
        CHECK(node.witness_of(5) == a[1].header.hash());
        CHECK(node.engine->side_chain_blocks() == 3);
    }
    SECTION("to the middle of it, and then on along blocks it already holds") {
        Rig node{"middle", 8, async};
        feed(node, cat(common, a));
        for (const auto& blk : b) REQUIRE(node.np(blk)["status"] == "ACCEPTED");
        CHECK(node.fcu(b[1].header.hash())["status"] == "VALID");
        CHECK(node.head().hash == b[1].header.hash());
        CHECK(node.head().number == 5);
        CHECK(node.engine->shallow_reorgs() == 1);
        // b[2] sits on the head now: no unwind, one block executed, and it is not a second reorg.
        CoutCapture capture;
        CHECK(node.fcu(b[2].header.hash())["status"] == "VALID");
        CHECK(node.head().hash == b[2].header.hash());
        CHECK(node.engine->shallow_reorgs() == 1);
        CHECK(capture.lines_with("\"forkchoiceUpdated\":\"extended\"").size() == 1);
        CHECK(capture.lines_with("\"reorg\"").empty());
        node.settle();
        CHECK(node.state(universe()) == ref_b.node.state(universe()));
    }
}

TEST_CASE("a payload whose parent is unknown is SYNCING and kept, and used once its ancestry arrives", "[node][engine][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200), pay(6, 3, 201)});
    Rig node{"unknown", 8, false};
    feed(node, common);
    REQUIRE(node.np(a[0])["status"] == "VALID");

    CoutCapture capture;
    // b[1]'s parent, b[0], has not been sent.
    const json s = node.np(b[1]);
    CHECK(s["status"] == "SYNCING");
    CHECK(s["latestValidHash"].is_null());
    CHECK(node.engine->payloads_syncing() == 1);
    CHECK(node.engine->side_chain_blocks() == 1);
    const auto lines = capture.lines_with("\"newPayload\":\"SYNCING\"");
    REQUIRE(lines.size() == 1);
    CHECK(lines[0].find("\"why\":\"parent unknown\"") != std::string::npos);

    // A forkchoiceUpdated for it cannot be served yet, and the head stays.
    const json f = node.fcu(b[1].header.hash());
    CHECK(f["status"] == "SYNCING");
    CHECK(f["latestValidHash"].is_null());
    CHECK(node.head().hash == a[0].header.hash());
    CHECK(capture.lines_with("\"forkchoiceUpdated\":\"SYNCING\"").size() == 1);
    // ...nor one for a block that was never sent.
    CHECK(node.fcu(word(12345))["status"] == "SYNCING");

    // The ancestry arrives: b[0] is ACCEPTED, and now the kept b[1] can be reached.
    CHECK(node.np(b[0])["status"] == "ACCEPTED");
    CHECK(node.engine->side_chain_blocks() == 2);
    const json g = node.fcu(b[1].header.hash());
    CHECK(g["status"] == "VALID");
    CHECK(node.head().hash == b[1].header.hash());
    CHECK(node.head().number == 6);
    node.settle();
    CHECK(node.witness_of(6) == b[1].header.hash());
}

TEST_CASE("a payload below the undo window is SYNCING and is not kept", "[node][engine][fork]") {
    // retention 8: a fork from block 3 when the head is at 13 can never be unwound to.
    const auto common = build_branch({}, {pay(1, 1, 10), pay(2, 1, 10), pay(3, 1, 10), pay(4, 1, 10), pay(5, 1, 10),
                                          pay(6, 1, 10), pay(7, 1, 10), pay(8, 1, 10), pay(9, 1, 10), pay(10, 1, 10),
                                          pay(11, 1, 10), pay(12, 1, 10)});  // blocks 2..13
    const std::vector<Block> early{common[0], common[1]};                      // blocks 2, 3
    const auto fork = build_branch(early, {pay(20, 4, 99)});                   // block 4', off block 3
    Rig node{"window", 8, false};
    feed(node, common);
    REQUIRE(node.head().number == 13);
    const json s = node.np(fork[0]);
    CHECK(s["status"] == "SYNCING");
    CHECK(node.engine->side_chain_blocks() == 0);
    CHECK(node.fcu(fork[0].header.hash())["status"] == "SYNCING");
    CHECK(node.head().number == 13);
    // One inside the window is a side chain.
    const std::vector<Block> late(common.begin(), common.begin() + 10);  // blocks 2..11
    const auto inside = build_branch(late, {pay(21, 4, 77)});            // block 12', off block 11
    CHECK(node.np(inside[0])["status"] == "ACCEPTED");
}

TEST_CASE("a branch that fails leaves the node where the CL last had it", "[node][engine][fork]") {
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const Reference ref_a{cat(common, a)};
    const std::string state_a = ref_a.node.state(universe());

    SECTION("the second block of the side chain is invalid") {
        // Its hash is its own and its root is wrong: the payload is well formed, and cannot be known invalid until it runs.
        const Block bad = make_block(b[0].header, pay(6, 4, 300), word(0xdead));
        Rig node{"invalid2", 8, async};
        feed(node, common);
        REQUIRE(node.np(a[0])["status"] == "VALID");
        CHECK(node.np(b[0])["status"] == "ACCEPTED");
        CHECK(node.np(bad)["status"] == "ACCEPTED");

        CoutCapture capture;
        const json r = node.fcu(bad.header.hash());
        INFO("answer " << r.dump());
        CHECK(r["status"] == "INVALID");
        // The latest valid block of that branch: the one before the block that failed.
        CHECK(r["latestValidHash"] == hex32(b[0].header.hash()));
        CHECK(r["validationError"] == "state root mismatch");
        const auto lines = capture.lines_with("\"reorg\":\"failed\"");
        REQUIRE(lines.size() == 1);
        const json line = json::parse(lines[0].substr(lines[0].find('{')));
        CHECK(line["status"] == "INVALID");
        CHECK(line["restored"] == true);
        CHECK(line["head_hash"] == hex32(a[0].header.hash()));

        // The node is consistent, and on the branch the CL last had: A, with everything of A's.
        CHECK(node.head().hash == a[0].header.hash());
        CHECK(node.head().number == 5);
        CHECK(node.engine->shallow_reorgs() == 0);  // a reorg that did not happen is not one
        node.settle();
        CHECK(*node.canonical(5) == a[0].header.hash());
        CHECK(node.has_body(a[0].header.hash()));
        CHECK(node.indexed(a[0].header.hash()).value_or(0) == 5);
        CHECK_FALSE(node.has_body(b[0].header.hash()));
        CHECK(node.state(universe()) == state_a);
        CHECK(node.witness_of(5) == a[0].header.hash());
        CHECK(node.head().state_root == a[0].header.state_root);

        // What was valid on the other branch is still a head the CL can choose; the invalid block, and what is built on it,
        // are INVALID with the same latest valid hash.
        CHECK(node.np(bad)["status"] == "INVALID");
        const Block child = make_block(bad.header, pay(7, 5, 5), word(1));
        const json c = node.np(child);
        CHECK(c["status"] == "INVALID");
        CHECK(c["latestValidHash"] == hex32(b[0].header.hash()));
        const json fc = node.fcu(child.header.hash());  // not kept (nothing to execute), and still known to be invalid
        CHECK(fc["status"] == "INVALID");
        CHECK(fc["latestValidHash"] == hex32(b[0].header.hash()));
        CHECK(node.fcu(bad.header.hash())["status"] == "INVALID");
        CHECK(node.head().hash == a[0].header.hash());
        const json g = node.fcu(b[0].header.hash());
        CHECK(g["status"] == "VALID");
        CHECK(node.head().hash == b[0].header.hash());
        node.settle();
        CHECK(node.witness_of(5) == b[0].header.hash());
    }
    SECTION("the first block of the side chain is invalid: the latest valid hash is the fork point") {
        const Block bad = make_block(common.back().header, pay(8, 4, 123), word(0xbad));
        Rig node{"invalid1", 8, async};
        feed(node, common);
        REQUIRE(node.np(a[0])["status"] == "VALID");
        CHECK(node.np(bad)["status"] == "ACCEPTED");
        const json r = node.fcu(bad.header.hash());
        CHECK(r["status"] == "INVALID");
        CHECK(r["latestValidHash"] == hex32(common.back().header.hash()));
        CHECK(node.head().hash == a[0].header.hash());
        node.settle();
        CHECK(node.state(universe()) == state_a);
        CHECK(node.witness_of(5) == a[0].header.hash());
        CHECK(node.has_body(a[0].header.hash()));
    }
}

TEST_CASE("the sequence of 2026-10-17 10:21 ends on the chain the CL kept", "[node][engine][fork]") {
    // VALID A, newPayload for a sibling B of A, then forkchoiceUpdated for A's chain, then a newPayload for a child of A.
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    const Reference ref{cat(cat(common, a), c)};

    Rig node{"incident", 8, async};
    feed(node, common);
    CoutCapture capture;

    REQUIRE(node.np(a[0])["status"] == "VALID");  // 26210446
    const json sib = node.np(b[0]);               // the competing 26210446, with A's commit perhaps still landing
    CHECK(sib["status"] == "ACCEPTED");
    // The head did not move, and nothing was unwound: A's rows, body, witness and index are there.
    CHECK(node.head().hash == a[0].header.hash());
    node.settle();
    CHECK(node.has_body(a[0].header.hash()));
    CHECK(node.indexed(a[0].header.hash()).value_or(0) == 5);
    CHECK(*node.canonical(5) == a[0].header.hash());
    CHECK(node.witness_of(5) == a[0].header.hash());
    CHECK_FALSE(node.witness(5).empty());

    const json f = node.fcu(a[0].header.hash());  // the CL's head is A
    CHECK(f["status"] == "VALID");
    CHECK(f["latestValidHash"] == hex32(a[0].header.hash()));
    CHECK(node.head().hash == a[0].header.hash());

    const json next = node.np(c[0]);  // 26210447, a child of A
    CHECK(next["status"] == "VALID");
    CHECK(next["latestValidHash"] == hex32(c[0].header.hash()));
    CHECK(node.head().hash == c[0].header.hash());
    CHECK(node.head().number == 6);
    node.settle();
    CHECK(*node.canonical(5) == a[0].header.hash());  // A, never B
    CHECK(*node.canonical(6) == c[0].header.hash());
    CHECK(node.witness_of(6) == c[0].header.hash());
    CHECK(node.state(universe()) == ref.node.state(universe()));
    CHECK(node.engine->shallow_reorgs() == 0);
    CHECK(capture.lines_with("\"reorg\"").empty());
    CHECK(node.fcu(c[0].header.hash())["status"] == "VALID");
}

TEST_CASE("a payload for a block that is already canonical is VALID and unwinds nothing", "[node][engine][fork]") {
    // Lighthouse re-sends payloads for blocks behind the head; one whose parent is a known canonical block must not be taken for a
    // fork (it once unwound 32 valid blocks).
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101), pay(6, 2, 102)});  // blocks 5, 6, 7
    const Reference ref{cat(common, a)};
    Rig node{"known", 8, false};
    feed(node, cat(common, a));
    node.settle();
    REQUIRE(node.head().number == 7);
    const auto head_before = node.head();
    const Bytes witness7 = node.witness(7);
    const Bytes witness6 = node.witness(6);

    {
        CoutCapture capture;
        const json s = node.np(a[0]);  // block 5, two behind the head
        INFO("answer " << s.dump());
        CHECK(s["status"] == "VALID");
        CHECK(s["latestValidHash"] == hex32(a[0].header.hash()));
        CHECK(capture.lines_with("\"newPayload\":\"known\"").size() == 1);
        CHECK(capture.lines_with("\"reorg\"").empty());
    }
    CHECK(node.np(a[2])["status"] == "VALID");        // the head itself
    CHECK(node.np(common[1])["status"] == "VALID");   // an old block
    CHECK(node.np(common.back())["status"] == "VALID");
    // Nothing moved, nothing was deleted.
    CHECK(node.head().number == head_before.number);
    CHECK(node.head().hash == head_before.hash);
    CHECK(node.head().state_root == head_before.state_root);
    CHECK(node.engine->shallow_reorgs() == 0);
    CHECK(node.engine->side_chain_blocks() == 0);  // a block we already hold is not kept
    CHECK(*node.canonical(5) == a[0].header.hash());
    CHECK(*node.canonical(6) == a[1].header.hash());
    CHECK(*node.canonical(7) == a[2].header.hash());
    for (const auto& blk : a) {
        CHECK(node.has_body(blk.header.hash()));
        CHECK(node.indexed(blk.header.hash()).has_value());
    }
    CHECK(node.witness(7) == witness7);
    CHECK(node.witness(6) == witness6);
    CHECK(node.state(universe()) == ref.node.state(universe()));
    CHECK(node.engine->payloads_valid() == 6);  // the six executed (blocks 2..7), none of the repeats
}

TEST_CASE("forkchoiceUpdated to an ancestor of the head keeps the head", "[node][engine][fork]") {
    // The spec lets the EL skip such an update and answer VALID with the hash it was given. A CL that is behind sends them,
    // and unwinding for it would throw away valid blocks.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101)});  // blocks 5, 6
    Rig node{"ancestor", 8, false};
    feed(node, cat(common, a));
    node.settle();
    const auto before = node.head();
    const std::string state_before = node.state(universe());

    CoutCapture capture;
    const json r = node.fcu(a[0].header.hash());  // block 5, a block of our chain behind the head
    CHECK(r["status"] == "VALID");
    CHECK(r["latestValidHash"] == hex32(a[0].header.hash()));
    CHECK(capture.lines_with("an ancestor of our head").size() == 1);
    CHECK(node.fcu(common.back().header.hash())["status"] == "VALID");
    CHECK(node.head().hash == before.hash);
    CHECK(node.head().number == before.number);
    CHECK(node.engine->shallow_reorgs() == 0);
    CHECK(node.state(universe()) == state_before);
    CHECK(node.has_body(a[1].header.hash()));
    CHECK(node.witness_of(6) == a[1].header.hash());
    // A hash that is nobody's is SYNCING.
    CHECK(node.fcu(word(777))["status"] == "SYNCING");
}

TEST_CASE("a payload with the wrong number for its parent is INVALID", "[node][engine][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    Rig node{"number", 8, false};
    feed(node, cat(common, a));
    // Its parent is block 4, a canonical block inside the window; it claims to be block 6 (its hash is its own).
    Block skewed = make_block(common.back().header, pay(9, 4, 5), word(1));
    skewed.header.number = common.back().header.number + 2;
    const json s = node.np(skewed);
    CHECK(s["status"] == "INVALID");
    CHECK(s["latestValidHash"] == hex32(common.back().header.hash()));
    CHECK(node.engine->side_chain_blocks() == 0);
    CHECK(node.head().hash == a[0].header.hash());
}

TEST_CASE("the side chains are bounded, and a payload larger than the bound is answered but not kept",
          "[node][engine][fork][sidechain]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(common, {pay(6, 4, 300)});
    const auto d = build_branch(common, {pay(7, 5, 400)});
    Rig node{"bounds", 8, false};
    feed(node, cat(common, a));

    SECTION("by count") {
        node.engine->set_side_chain_limits(2, size_t{1} << 30);
        for (const auto* blk : {&b[0], &c[0], &d[0]}) CHECK(node.np(*blk)["status"] == "ACCEPTED");
        CHECK(node.engine->side_chain_blocks() == 2);
        // b, the oldest, is gone: a forkchoiceUpdated for it is a head we do not know. d is held.
        CHECK(node.fcu(b[0].header.hash())["status"] == "SYNCING");
        CHECK(node.head().hash == a[0].header.hash());
        CHECK(node.fcu(d[0].header.hash())["status"] == "VALID");
        CHECK(node.head().hash == d[0].header.hash());
    }
    SECTION("by bytes") {
        const size_t one = SideChains::approx_bytes(b[0]);
        node.engine->set_side_chain_limits(100, one + one / 2);
        CoutCapture capture;
        CHECK(node.np(b[0])["status"] == "ACCEPTED");
        CHECK(node.np(c[0])["status"] == "ACCEPTED");
        CHECK(node.engine->side_chain_blocks() == 1);
        CHECK(node.engine->side_chain_bytes() <= one + one / 2);
        // Smaller than one block: nothing fits. The answer stands (the hash is valid and the payload does not extend the
        // chain) but the block is not kept, and a forkchoiceUpdated for it says so.
        node.engine->set_side_chain_limits(100, one / 2);
        CHECK(node.engine->side_chain_blocks() == 0);
        CHECK(node.np(d[0])["status"] == "ACCEPTED");
        CHECK(node.engine->side_chain_blocks() == 0);
        CHECK(capture.lines_with("larger than the side-chain bound").size() == 1);
        CHECK(node.fcu(d[0].header.hash())["status"] == "SYNCING");
        CHECK(node.head().hash == a[0].header.hash());
    }
}

TEST_CASE("a reorg of more blocks than one call can take is left to the catch-up", "[node][engine][fork]") {
    // The call holds the engine's mutex and the CL times it out in seconds: 32 blocks, and then SYNCING and the head stays.
    constexpr size_t kLong = 40;
    const auto head_block = build_branch({}, {pay(1, 1, 10)});  // block 2
    std::vector<std::vector<silkworm::Withdrawal>> many;
    for (uint64_t i = 0; i < kLong; ++i) many.push_back(pay(100 + i, 2, 1 + i));
    const auto ext = build_branch(head_block, many);  // blocks 3..42
    Rig node{"long", 8, false};
    feed(node, head_block);
    // Tip first: each of these has a parent we do not hold (ext[0] is withheld).
    for (size_t i = kLong; i-- > 1;) CHECK(node.np(ext[i])["status"] == "SYNCING");
    CHECK(node.engine->side_chain_blocks() == kLong - 1);
    CHECK(node.fcu(ext.back().header.hash())["status"] == "SYNCING");  // ext[0] is missing
    CHECK(node.np(ext[0])["status"] == "VALID");                       // it extends the head
    CoutCapture capture;
    const json r = node.fcu(ext.back().header.hash());                 // 39 kept blocks above the head
    CHECK(r["status"] == "SYNCING");
    CHECK(capture.lines_with("is left to the catch-up").size() == 1);
    CHECK(node.head().hash == ext[0].header.hash());
    // A part of it that one call can take.
    CHECK(node.fcu(ext[20].header.hash())["status"] == "VALID");
    CHECK(node.head().hash == ext[20].header.hash());
    CHECK(node.head().number == ext[20].header.number);
}

TEST_CASE("unwind_if_head_locked refuses a decision about a head that has moved", "[node][engine][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    Rig node{"guard", 8, false};
    feed(node, cat(common, a));
    const auto fork_hash = common.back().header.hash();
    using U = EngineApi::UnwindIf;

    // The decision was taken about another head: a payload moved it since. Nothing is touched.
    CHECK(node.engine->unwind_if_head_locked(word(42), 4, fork_hash) == U::kHeadMoved);
    CHECK(node.head().hash == a[0].header.hash());
    // The head is the one, but the target is not what the decision said it was.
    CHECK(node.engine->unwind_if_head_locked(a[0].header.hash(), 4, word(42)) == U::kNotCanonical);
    CHECK(node.engine->unwind_if_head_locked(a[0].header.hash(), 5, a[0].header.hash()) == U::kNotCanonical);  // not behind
    CHECK(node.engine->unwind_if_head_locked(a[0].header.hash(), 99, fork_hash) == U::kNotCanonical);
    CHECK(node.head().hash == a[0].header.hash());
    // A payload lands between the decision and the unwind: the head is C's now, and A is not it.
    REQUIRE(node.np(c[0])["status"] == "VALID");
    CHECK(node.engine->unwind_if_head_locked(a[0].header.hash(), 4, fork_hash) == U::kHeadMoved);
    CHECK(node.head().hash == c[0].header.hash());
    // The right decision is carried out, and what it took off the chain is kept.
    CHECK(node.engine->unwind_if_head_locked(c[0].header.hash(), 4, fork_hash) == U::kUnwound);
    CHECK(node.head().hash == fork_hash);
    CHECK(node.head().number == 4);
    CHECK(node.engine->side_chain_blocks() == 2);
    node.settle();
    CHECK_FALSE(node.has_body(a[0].header.hash()));
    // ...so that a forkchoiceUpdated that goes back to it needs no payload.
    CHECK(node.fcu(c[0].header.hash())["status"] == "VALID");
    CHECK(node.head().hash == c[0].header.hash());
    node.settle();
    CHECK(node.has_body(a[0].header.hash()));
    CHECK(node.witness_of(5) == a[0].header.hash());
    CHECK(node.witness_of(6) == c[0].header.hash());
}

TEST_CASE("a payload that arrives while a range is applied is kept for later", "[node][engine][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    Rig node{"catching", 8, false};
    feed(node, common);
    node.engine->set_catching_up_for_test(true);
    CoutCapture capture;
    // mu_ is held by the range apply, and nothing here waits for it: SYNCING, and the payload is kept.
    const json s = node.np(a[0]);
    CHECK(s["status"] == "SYNCING");
    CHECK(node.engine->side_chain_blocks() == 1);
    CHECK(node.fcu(a[0].header.hash())["status"] == "SYNCING");
    CHECK(node.head().number == 4);
    CHECK(capture.lines_with("\"newPayload\":\"SYNCING\"").size() == 1);  // each answer is a line, so that a stuck node shows
    CHECK(capture.lines_with("\"forkchoiceUpdated\":\"SYNCING\"").size() == 1);
    CHECK(capture.lines_with("a range of blocks is being applied").size() == 2);
    node.engine->set_catching_up_for_test(false);
    // The head is near now: the payload that was kept extends it, and a forkchoiceUpdated executes it.
    const json f = node.fcu(a[0].header.hash());
    CHECK(f["status"] == "VALID");
    CHECK(node.head().hash == a[0].header.hash());
    CHECK(node.engine->side_chain_blocks() == 0);
    // A payload for the block after it arrives as usual.
    CHECK(node.np(b[0])["status"] == "ACCEPTED");
}

TEST_CASE("a block the catch-up executes is no longer kept as a side block", "[node][engine][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    Rig node{"settled", 8, false};
    feed(node, common);
    node.engine->set_catching_up_for_test(true);
    CHECK(node.np(a[0])["status"] == "SYNCING");  // kept
    CHECK(node.engine->side_chain_blocks() == 1);
    node.engine->set_catching_up_for_test(false);
    // The catch-up thread executes it through execute_locked, as it does the CL's blocks.
    silkworm::Block copy = a[0];
    const auto out = node.engine->execute_locked(std::move(copy));
    CHECK(out.status == BlockPipeline::Outcome::Status::kValid);
    CHECK(node.head().hash == a[0].header.hash());
    CHECK(node.engine->side_chain_blocks() == 0);
}

TEST_CASE("a reorg of blocks with transactions: what an unwind kept executes again, and the pool is told",
          "[node][engine][fork][txs]") {
    // The blocks above are withdrawals only. Real blocks hold transactions of every type, and an unwind reads a block back
    // from its header and its body RLP: what the CL asks for as a payload body, and what a reorg back executes again, must be
    // the transactions that were sent (a signature that did not survive would be a sender that is not the sender).
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const std::vector<Signer> signers{Signer{1}, Signer{2}, Signer{3}, Signer{4}};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    const auto funded = build_branch({}, {BlockSpec{fund, {}}});  // block 2: the senders have something to spend
    const auto a = build_branch(funded, {BlockSpec{{}, {transfer(signers[0], 0, addr(11), 1000),
                                                         transfer(signers[1], 0, addr(12), 2000, /*legacy=*/true)}}});
    const auto b = build_branch(funded, {BlockSpec{{}, {transfer(signers[2], 0, addr(13), 3000),
                                                         transfer(signers[3], 0, addr(14), 4000, /*legacy=*/true),
                                                         transfer(signers[2], 1, addr(15), 5000)}}});
    REQUIRE(a[0].transactions.size() == 2);
    REQUIRE(b[0].transactions.size() == 3);
    std::vector<evmc::address> universe{addr(11), addr(12), addr(13), addr(14), addr(15)};
    for (const auto& s : signers) universe.push_back(s.address);
    const Reference ref_a{cat(funded, a)};
    const Reference ref_b{cat(funded, b)};
    const std::string state_a = ref_a.node.state(universe);
    const std::string state_b = ref_b.node.state(universe);
    REQUIRE(state_a != state_b);

    Rig node{"txs", 8, async, 0, /*with_pool=*/true};
    feed(node, funded);
    node.settle();
    // The pool holds B's transactions (the node was sent them), and A, the other block, arrives first.
    std::vector<TxPool::Submission> subs;
    for (const auto& tx : b[0].transactions) {
        Bytes raw;
        silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
        subs.push_back(TxPool::Submission{std::move(raw), std::nullopt, 0});
    }
    REQUIRE(node.pool->add(subs) == b[0].transactions.size());
    REQUIRE(node.np(a[0])["status"] == "VALID");
    CHECK(node.pool->stats().pending == b[0].transactions.size());  // A holds none of them
    REQUIRE(node.np(b[0])["status"] == "ACCEPTED");

    auto bodies_of = [&](const silkworm::Block& blk) {
        return node.call(json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_getPayloadBodiesByHashV1"},
                              {"params", json::array({json::array({hex32(blk.header.hash())})})}})["result"][0];
    };
    auto raw_txs = [](const silkworm::Block& blk) {
        json out = json::array();
        for (const auto& tx : blk.transactions) {
            Bytes raw;
            silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
            out.push_back("0x" + silkworm::to_hex(raw));
        }
        return out;
    };
    // The body of the kept block B, as the CL asks for it, and of A, which the database holds.
    REQUIRE_FALSE(bodies_of(b[0]).is_null());
    CHECK(bodies_of(b[0])["transactions"] == raw_txs(b[0]));
    node.settle();
    CHECK(bodies_of(a[0])["transactions"] == raw_txs(a[0]));

    // The reorg: B is executed from the kept payload, A leaves the database -- and the pool is told what B included.
    REQUIRE(node.fcu(b[0].header.hash())["status"] == "VALID");
    CHECK(node.pool->stats().pending == 0);
    node.settle();
    CHECK(node.head().hash == b[0].header.hash());
    CHECK(node.state(universe) == state_b);
    CHECK(node.witness_of(3) == b[0].header.hash());
    CHECK_FALSE(node.has_body(a[0].header.hash()));
    CHECK(bodies_of(a[0])["transactions"] == raw_txs(a[0]));  // A is kept: what the unwind read out of the database

    // And back: A executes again from the block the unwind decoded out of its body, transactions and all.
    REQUIRE(node.fcu(a[0].header.hash())["status"] == "VALID");
    node.settle();
    CHECK(node.head().hash == a[0].header.hash());
    CHECK(node.state(universe) == state_a);
    CHECK(node.witness_of(3) == a[0].header.hash());
    CHECK(node.head().state_root == a[0].header.state_root);
    CHECK(bodies_of(a[0])["transactions"] == raw_txs(a[0]));  // from the database again
    // ...and to B once more, from what the second unwind read.
    REQUIRE(node.fcu(b[0].header.hash())["status"] == "VALID");
    node.settle();
    CHECK(node.state(universe) == state_b);
    CHECK(node.witness_of(3) == b[0].header.hash());
}

TEST_CASE("the VALID line reports the previous block's commit from the inside, and the witness write its figure stops short of",
          "[node][engine][fork][witness][commit]") {
    // "ms.prev_commit" is stamped as soon as the database holds the block, and the commit thread then goes on to write
    // the block's witness to the log on the witness volume -- a synchronous write, and on mainnet ~8 MB of it. Everything
    // beyond that figure has never appeared in the line, and the next block waits for it in its "sync": these eight figures
    // are what makes that time nameable. They follow the previous-block convention the commit's own figure uses, so which
    // block's commit they are of is part of what is being checked here, not just that they are printed.
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const std::vector<Signer> signers{Signer{1}, Signer{2}, Signer{3}};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<silkworm::Transaction> txs;
    std::vector<uint64_t> nonces(signers.size(), 0);
    for (uint64_t k = 0; k < 9; ++k) {
        const size_t s = k % signers.size();
        txs.push_back(transfer(signers[s], nonces[s]++, addr(21 + k), 1 + k));
    }
    const auto blocks = build_branch({}, {BlockSpec{fund, {}}, BlockSpec{{}, std::move(txs)}});
    REQUIRE(blocks.size() == 2);

    Rig node{"commit_phases", 8, async, /*keep_witness=*/8};
    CoutCapture capture;
    REQUIRE(node.np(blocks[0])["status"] == "VALID");
    REQUIRE(node.np(blocks[1])["status"] == "VALID");
    node.settle();  // before the capture goes away: the commit thread logs nothing, but it must not outlive it
    const auto lines = capture.lines_with("\"newPayload\":\"VALID\"");
    REQUIRE(lines.size() == 2);

    const auto line_of = [&](const size_t i) { return nlohmann::ordered_json::parse(lines[i].substr(lines[i].find('{'))); };
    const auto first = line_of(0), second = line_of(1);
    // Every block here has a witness, which is what the commit thread has to write.
    CHECK(first["witness_bytes"].get<uint64_t>() > 0);
    CHECK(second["witness_bytes"].get<uint64_t>() > 0);

    // The eight of them, in "parts", between the wait that joined the commit and the setup's figures,
    // then the commit thread's own faults and the block's dirty bytes (appended, so the eight keep their order).
    const std::vector<std::string> mine{"commit_begin_write", "commit_block", "commit_txn", "commit_shared",
                                        "commit_flat", "commit_after", "commit_persist", "commit_flush",
                                        "commit_majflt", "commit_bytes"};
    const auto parts = second["us"]["parts"];
    std::vector<std::string> keys;
    for (auto it = parts.begin(); it != parts.end(); ++it) keys.push_back(it.key());
    const auto at = std::find(keys.begin(), keys.end(), "commit_begin_write");
    REQUIRE(at != keys.end());
    REQUIRE(static_cast<size_t>(keys.end() - at) >= mine.size() + 1);
    CHECK(*(at - 1) == "refresh_head");
    CHECK(std::vector<std::string>(at, at + static_cast<std::ptrdiff_t>(mine.size())) == mine);
    CHECK(*(at + static_cast<std::ptrdiff_t>(mine.size())) == "begin_read");
    for (const auto& k : mine) CHECK(parts[k].is_number_unsigned());

    const auto commit_of = [](const nlohmann::ordered_json& p) {
        return p["commit_begin_write"].get<uint64_t>() + p["commit_block"].get<uint64_t>() + p["commit_txn"].get<uint64_t>() +
               p["commit_shared"].get<uint64_t>() + p["commit_flat"].get<uint64_t>() + p["commit_after"].get<uint64_t>();
    };
    if (async) {
        // As the node runs, VALID goes back before the commit has begun: the first block's line has no
        // finished commit behind it to report, and it is the second block's line that carries the
        // first's. A block reporting the commit that was still running as it answered -- what reading
        // these figures after the thread was started would give -- is the mistake to avoid here.
        for (const auto& k : mine) CHECK(first["us"]["parts"][k] == 0);
        CHECK(commit_of(first["us"]["parts"]) == 0);
    } else {
        // With the commit in the open there is no earlier one, so the block reports its own, as it
        // reported the old "prev_commit" member in that mode.
        CHECK(commit_of(first["us"]["parts"]) > 0);
    }
    // A commit that wrote a block of nine transactions took some time, however it was cut: the figures are
    // filled in, not printed from an outcome no one wrote.
    CHECK(commit_of(parts) > 0);
    // The witness write is outside the commit's own figure, which is the reason it has figures of its
    // own. Appending a witness is a checksum, two writes and a sync_file_range: it is never cut to nothing.
    CHECK(parts["commit_persist"].get<uint64_t>() > 0);
    // And the slow-block classifier as the line prints it: the old flag still says only what it said
    // (a window's revert guard compares it across runs), the commit's wait has its own name, and no
    // figure of the commit makes either of the old ones fire.
    CHECK(second["io_stall"] == (second["us"]["prefetch"].get<uint64_t>() / 1000 > 100 ||
                                         second["us"]["prewarm"].get<uint64_t>() / 1000 > 150
                                     ? 1
                                     : 0));
    CHECK(second["io_stall"] == std::max(second["io_stall_prefetch"].get<uint64_t>(),
                                         second["io_stall_prewarm"].get<uint64_t>()));
    CHECK(second["io_stall_commit"] == (second["us"]["sync"].get<uint64_t>() > 50'000 ? 1 : 0));
}

TEST_CASE("SYNCING, ACCEPTED and reorgs are logged once each, and a stuck node says so now and then",
          "[node][engine][fork][log]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(common, {pay(6, 4, 300)});
    const auto d = build_branch(common, {pay(7, 5, 400)});
    const auto e = build_branch(common, {pay(9, 5, 5)});                // a block that is never sent...
    const auto far = build_branch(cat(common, e), {pay(8, 5, 1)});      // ...so that this one's parent is unknown
    Rig node{"logs", 8, false};
    feed(node, cat(common, a));
    node.engine->set_log_interval(std::chrono::hours{1});

    CoutCapture capture;
    CHECK(node.np(b[0])["status"] == "ACCEPTED");
    CHECK(node.np(c[0])["status"] == "ACCEPTED");
    CHECK(node.np(d[0])["status"] == "ACCEPTED");
    CHECK(node.np(far[0])["status"] == "SYNCING");
    CHECK(node.np(far[0])["status"] == "SYNCING");
    // One line of each kind: the first. The rest are counted.
    CHECK(capture.lines_with("\"newPayload\":\"ACCEPTED\"").size() == 1);
    CHECK(capture.lines_with("\"newPayload\":\"SYNCING\"").size() == 1);
    CHECK(node.fcu(word(1))["status"] == "SYNCING");
    CHECK(node.fcu(word(2))["status"] == "SYNCING");
    CHECK(capture.lines_with("\"forkchoiceUpdated\":\"SYNCING\"").size() == 1);
    CHECK(node.fcu(b[0].header.hash())["status"] == "VALID");
    CHECK(node.fcu(a[0].header.hash())["status"] == "VALID");
    CHECK(capture.lines_with("\"reorg\":\"forkchoice\"").size() == 1);

    // Every line, and the ones that were left out are counted in the next.
    node.engine->set_log_interval(std::chrono::milliseconds{0});
    CHECK(node.np(c[0])["status"] == "ACCEPTED");
    const auto lines = capture.lines_with("\"newPayload\":\"ACCEPTED\"");
    REQUIRE(lines.size() == 2);
    const json last = json::parse(lines[1].substr(lines[1].find('{')));
    CHECK(last["suppressed"] == 2);
    CHECK(last["block"] == c[0].header.number);
    CHECK(last["hash"] == hex32(c[0].header.hash()));
    CHECK(last["parent"] == hex32(c[0].header.parent_hash));
    CHECK(last["head"] == node.head().number);
    const auto reorgs = capture.lines_with("\"reorg\":\"forkchoice\"");
    REQUIRE(reorgs.size() == 1);
    const json rl = json::parse(reorgs[0].substr(reorgs[0].find('{')));
    CHECK(rl.contains("from_hash"));
    CHECK(rl.contains("to_hash"));
    CHECK(rl.contains("ms"));
}

TEST_CASE("an unwind keeps what it takes off the chain, and a block without a body does not stop it",
          "[node][engine][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101)});
    Rig node{"keep", 8, false};
    feed(node, cat(common, a));
    node.settle();
    REQUIRE(node.engine->side_chain_blocks() == 0);
    REQUIRE(node.engine->unwind_locked(4).has_value());
    CHECK(node.head().number == 4);
    CHECK(node.engine->side_chain_blocks() == 2);
    CHECK(node.fcu(a[1].header.hash())["status"] == "VALID");  // both blocks executed again, from what was kept
    CHECK(node.head().number == 6);
    CHECK(node.engine->side_chain_blocks() == 0);
    node.settle();
    CHECK(node.witness_of(6) == a[1].header.hash());
    // Above the head is an error, as it always was, and keeps nothing.
    CHECK_FALSE(node.engine->unwind_locked(99).has_value());
    CHECK(node.engine->side_chain_blocks() == 0);
    CHECK(node.head().number == 6);

    // More blocks than the side chains can hold: a part of the chain connects to nothing, so none of it is kept -- and the
    // unwind goes on all the same.
    node.engine->set_side_chain_limits(1, size_t{1} << 30);
    REQUIRE(node.engine->unwind_locked(4).has_value());
    CHECK(node.head().number == 4);
    CHECK(node.engine->side_chain_blocks() == 0);
    CHECK(node.fcu(a[1].header.hash())["status"] == "SYNCING");  // nothing to go back to: the CL sends the blocks again
    CHECK(node.head().number == 4);
}

TEST_CASE("--note-after-reply: the reply leg still reaches the next block's line",
          "[node][engine][note][clside]") {
    // What live node A runs: the VALID line is the note worker's and prints after the
    // reply. The engine marks its block before it answers, so the HTTP server's write
    // is still handed to the next request's line -- through a real server here, since
    // that is the half that measures it.
    const auto blocks = build_branch({}, {pay(1, 1, 10), pay(2, 1, 20)});
    CoutCapture capture;  // after the oracle's own lines
    {
        Rig rig{"clside-reply", /*retention*/ 8, /*async_commit*/ false, /*keep_witness*/ 0, /*with_pool*/ false,
                 /*catchup_commit_batch*/ 1, /*catchup_commit_mem_bytes*/ 0, /*catchup_commit_mem_auto*/ false,
                 /*catchup_commit_batch_auto*/ false, /*front_overlap*/ false, /*witness_defer*/ false,
                 /*root_writes_only*/ false, BlockPipeline::Config::Bal::kOn, /*fixed_off_path*/ 0,
                 [](BlockPipeline::Config& pc) { pc.note_after_reply = true; }};
        ServerConfig sc{};
        sc.port = 0;
        sc.workers = 1;  // one connection, one worker: the stamps are its thread's
        sc.pin_first_byte = Knob::Random;  // --engine-pin-first-byte: the arm a POST draws is its own, logged
        sc.pin_engine_cpu = 0;
        HttpServer server{sc, [&rig](std::string_view body) { return rig.engine->handle(body); }};
        REQUIRE(server.start().has_value());

        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(fd >= 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(server.port());
        ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        timeval tv{};
        tv.tv_sec = 20;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        const auto exchange = [fd](const std::string& payload) {
            const std::string req = "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: " +
                                     std::to_string(payload.size()) + "\r\n\r\n" + payload;
            size_t sent = 0;
            while (sent < req.size()) {
                const ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
                if (n <= 0) return std::string{};
                sent += static_cast<size_t>(n);
            }
            std::string out;
            char buf[4096];
            while (true) {
                const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
                if (n <= 0) break;
                out.append(buf, static_cast<size_t>(n));
                if (const size_t hdr = out.find("\r\n\r\n"); hdr != std::string::npos) {
                    const size_t cl = out.find("Content-Length: ");
                    if (cl == std::string::npos) break;
                    if (out.size() - (hdr + 4) >= std::stoul(out.substr(cl + 16))) break;
                }
            }
            return out;
        };
        for (const auto& b : blocks) {
            const std::string reply = exchange(new_payload_request(b).dump());
            INFO("reply " << reply);
            CHECK(reply.starts_with("HTTP/1.1 200"));
            CHECK(reply.find(R"("status":"VALID")") != std::string::npos);
        }
        ::close(fd);
    }  // the server stops, then the engine's note worker drains: every line is printed

    const auto lines = capture.lines_with(R"("newPayload":"VALID")");
    INFO(capture.text());
    REQUIRE(lines.size() == blocks.size());
    const auto line_json = [](const std::string& l) { return json::parse(l.substr(l.find('{'))); };
    const json l1 = line_json(lines[0]);
    const json l2 = line_json(lines[1]);
    CHECK(l1["block"] == blocks[0].header.number);
    CHECK(l2["block"] == blocks[1].header.number);
    // The first reply written on this worker had no predecessor; the second's is the
    // first block's reply, and it took time.
    CHECK(l1["cl_us"]["reply"] == 0);
    CHECK(l1["cl_us"]["reply_block"] == 0);
    CHECK(l2["cl_us"]["reply_block"] == blocks[0].header.number);
    CHECK(l2["cl_us"]["reply"] > 0);
    // --engine-pin-first-byte random: each line logs the arm its own request's POST drew.
    CHECK(l1["pin_fb"] == (pin_first_byte_arm(0) ? 1 : 0));
    CHECK(l2["pin_fb"] == (pin_first_byte_arm(1) ? 1 : 0));
    CHECK(l1["cl_us"].contains("pin"));
}
