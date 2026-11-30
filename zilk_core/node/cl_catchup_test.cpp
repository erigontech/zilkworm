// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --catchup-cl against a fake consensus client (cl_catchup.hpp).
//
// What the 2026-10-17 stall was, and what is shown here:
//   - The node's head was a sibling of a block the CL kept. The loop looked for the fork point by asking the CL for the slot of
//     the node's own head number, and that search cannot find a block that sits before an empty slot: it stepped forward
//     over the empty slot, found a later block, corrected back to the same empty slot, and gave up after twelve probes.
//     Below, the old search is run on the same chain and fails, and the new one finds the block; and the whole loop, on that
//     chain, walks back by parent root, unwinds to the fork point and follows the CL to its head.
//   - What the CL could not serve (HTTP 500 for a block it keeps blinded: it asks its execution client for the body, which is
//     the node asking) was one line, "the CL is not answering", and then fourteen hours of silence. Below, the cause and the
//     remedy are named, once a minute, with the count of the lines left out; and the loop backs off.
//   - No wait holds the engine's lock, a head that moves while the CL is being asked is not undone by a decision made about
//     the head before, and past the CL's head the loop does not ask for slots that cannot exist.
//
// The test names say "cl-catchup", not "--catchup-cl" (the flag): catch_discover_tests hands each name to the binary as an
// argument, and a name that starts with "--" is read by Catch2 as an option ("Unrecognised token"), so ctest failed those tests.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <future>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>

#include <zilk_core/node/cl_catchup.hpp>
#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/rate_limit.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using nlohmann::json;
using silkworm::Block;
using namespace std::chrono_literals;

namespace {

//! The payload of a beacon block, as the catch-up reads it.
ClPayload cl_payload(const Block& b, uint64_t slot) {
    ClPayload cp;
    cp.engine_json = payload_of(b).dump();
    cp.parent_beacon_block_root = *b.header.parent_beacon_block_root;  // the beacon block's parent root
    cp.parent_hash = b.header.parent_hash;
    cp.block_hash = b.header.hash();
    cp.number = b.header.number;
    cp.slot = slot;
    return cp;
}

//! A consensus client that holds a chain of beacon blocks: the canonical ones by slot, every one it knows by root, and the
//! failures a real one gives.
struct FakeCl final : BeaconSource {
    std::map<uint64_t, ClPayload> slots;             //!< the canonical chain
    std::map<evmc::bytes32, ClPayload> roots;        //!< every block it holds, orphans too
    uint64_t head_slot{0};
    bool down{false};                                //!< connection refused
    std::set<uint64_t> slot_500;                     //!< HTTP 500 for these slots (blinded, and its EL cannot rebuild them)
    std::set<evmc::bytes32> root_500;                //!< ... and these roots
    std::set<evmc::bytes32> root_404;                //!< HTTP 404 for these roots (pruned)
    //! Gloas: a beacon block it holds whose payload the builder never revealed.
    //! The slot has a beacon block and no execution payload, so the block
    //! answers and the envelope 404s: payload_by_root gives the 404,
    //! beacon_parent_root gives this block's own parent_root.
    std::map<evmc::bytes32, evmc::bytes32> bodiless;  //!< the block's root -> its parent_root
    //! Which of the two routes a status came from. Set by the cases that model a
    //! CL reading block and payload envelope off one status; empty otherwise,
    //! which is how a source that reads no beacon block is described today.
    LastAnswer answer{};
    std::function<void(const std::string&)> hook;    //!< called at the start of every request
    std::vector<std::string> requests;               //!< "head", "slot", "root"
    int status_{0};

    void add(const Block& b, uint64_t slot, bool canonical = true) {
        const ClPayload cp = cl_payload(b, slot);
        roots[beacon_root(b.header)] = cp;
        if (canonical) {
            slots[slot] = cp;
            head_slot = std::max(head_slot, slot);
        }
    }
    //! A Gloas slot with a beacon block and no payload, sitting where the walk
    //! will pass it: the block's root, and the root of the block before it.
    void add_bodiless(const evmc::bytes32& root, const evmc::bytes32& parent_root) { bodiless[root] = parent_root; }
    size_t count(const std::string& what) const { return static_cast<size_t>(std::count(requests.begin(), requests.end(), what)); }

    bool refused(const std::string& what) {
        requests.push_back(what);
        if (hook) hook(what);
        if (down) status_ = 0;
        return down;
    }

    Result<std::optional<ClPayload>> head_payload() override {
        if (refused("head")) return std::unexpected(Error::kUpstream);
        if (slots.empty()) {
            status_ = 404;
            return std::optional<ClPayload>{};
        }
        status_ = 200;
        return std::optional<ClPayload>{slots.at(head_slot)};
    }
    Result<std::optional<ClPayload>> payload_at_slot(uint64_t slot) override {
        if (refused("slot")) return std::unexpected(Error::kUpstream);
        if (slot_500.contains(slot)) {
            status_ = 500;
            return std::unexpected(Error::kUpstream);
        }
        const auto it = slots.find(slot);
        if (it == slots.end()) {  // an empty slot: 404, and not an error, as ClFetch::fetch has it
            status_ = 404;
            return std::optional<ClPayload>{};
        }
        status_ = 200;
        return std::optional<ClPayload>{it->second};
    }
    Result<std::optional<ClPayload>> payload_by_root(const evmc::bytes32& root) override {
        if (refused("root")) return std::unexpected(Error::kUpstream);
        if (root_500.contains(root)) {
            status_ = 500;
            return std::unexpected(Error::kUpstream);
        }
        const auto ghost = bodiless.find(root);
        if (ghost != bodiless.end()) {  // the block is there; its envelope is not: 404, and no payload
            status_ = 404;
            return std::optional<ClPayload>{};
        }
        const auto it = roots.find(root);
        if (root_404.contains(root) || it == roots.end()) {
            status_ = 404;
            return std::optional<ClPayload>{};
        }
        status_ = 200;
        return std::optional<ClPayload>{it->second};
    }
    Result<std::optional<evmc::bytes32>> beacon_parent_root(const evmc::bytes32& root) override {
        if (refused("root")) return std::unexpected(Error::kUpstream);
        const auto it = bodiless.find(root);
        if (it == bodiless.end()) {
            status_ = 404;  // no such block, or one whose payload belongs in its body: not a step-over
            return std::optional<evmc::bytes32>{};
        }
        status_ = 200;
        return std::optional<evmc::bytes32>{it->second};
    }
    LastAnswer last_answer() const override { return answer; }
    int last_status() const noexcept override { return status_; }};

//! The catch-up's lines and clock, in the test's hands.
struct Harness {
    std::vector<std::string> out, err;
    RateLimiter::Clock::time_point now{RateLimiter::Clock::time_point{} + 1h};

    ClCatchup::Options options(uint32_t retention = 8) {
        ClCatchup::Options o;
        o.retention = retention;
        o.log_every = 1;
        o.cl_name = "the fake CL";
        o.out = [this](const std::string& l) { out.push_back(l); };
        o.err = [this](const std::string& l) { err.push_back(l); };
        o.now = [this] { return now; };
        return o;
    }
    static size_t with(const std::vector<std::string>& lines, const std::string& needle) {
        size_t n = 0;
        for (const auto& l : lines) {
            if (l.find(needle) != std::string::npos) ++n;
        }
        return n;
    }
};

//! Wait (bounded, by polling) for something the batch's OWN thread does: the parked loop only arms
//! the drain (EngineApi::arm_batch_landing), so a test that wants the landed state has to ask the
//! database until it says so. Only the loop's arming can land it -- a test that called
//! BlockPipeline::flush_batch() itself would arm the drain too and prove nothing. The cap is what a
//! two-block drain cannot miss; false means it never happened.
template <typename F>
bool wait_until(F pred, int timeout_ms = 10000) {
    for (int i = 0; i < timeout_ms / 10; ++i) {
        if (pred()) return true;
        std::this_thread::sleep_for(10ms);
    }
    return pred();
}

//! One pass of the REAL loop (ClCatchup::run), stopped before it sleeps: the run lands the batch on
//! the way into every park, which is the production shape (cl_catchup.cpp), and stop() is only asked
//! at the top of a pass and in the sleep -- so this is one step, the landing, and no sleeping. The
//! pass must already be a park: step() is what decides, and a step that executed a block does not
//! park and must not land (that is the batching the flag exists for).
inline void park_once(ClCatchup& cc) {
    int passes = 0;
    cc.run([&] { return passes++ >= 1; });
    // The stop predicate is asked at the top of the pass and again before each 250 ms slice, so this
    // is exactly one step, its landing if it parked, and no sleeping either way. That the step parked
    // is what the callers check, on the line the park wrote.
}

//! The old slot_for_block of cl_fetch.cpp, as it was before this change (the lines that were removed): the estimate is
//! corrected up and down, and an empty slot is stepped over FORWARD.
Result<std::optional<uint64_t>> old_slot_for_block(BeaconSource& cl, uint64_t number) {
    auto hs = cl.head_block_and_slot();
    if (!hs) return std::unexpected(hs.error());
    const auto [head_num, head_slot] = *hs;
    if (number > head_num) return std::optional<uint64_t>{};
    uint64_t slot = head_slot - (head_num - number);
    for (int probe = 0; probe < 12; ++probe) {
        auto got = cl.payload_at_slot(slot);
        if (!got) return std::unexpected(got.error());
        if (got->has_value()) {
            const uint64_t n = (*got)->number;
            if (n == number) return slot;
            if (n < number) {
                slot += number - n;
            } else {
                if (slot < n - number) return std::optional<uint64_t>{};
                slot -= n - number;
            }
            continue;
        }
        ++slot;
        if (slot > head_slot) return std::optional<uint64_t>{};
    }
    return std::unexpected(Error::kUpstream);
}

}  // namespace

TEST_CASE("RateLimiter: one line per key per interval, and the lines left out are counted", "[node][ratelimit]") {
    auto t = RateLimiter::Clock::time_point{} + 1h;
    RateLimiter limiter{30s, [&t] { return t; }};
    uint64_t dropped = 99;
    CHECK(limiter.allow("a", &dropped));
    CHECK(dropped == 0);
    CHECK_FALSE(limiter.allow("a", &dropped));
    t += 29s;
    CHECK_FALSE(limiter.allow("a", &dropped));
    CHECK(limiter.allow("b", &dropped));  // another kind has its own interval
    CHECK(dropped == 0);
    t += 1s;  // 30 s since the first line of "a"
    CHECK(limiter.allow("a", &dropped));
    CHECK(dropped == 2);
    CHECK_FALSE(limiter.allow("a", &dropped));
    limiter.set_interval(0ms);  // every line
    CHECK(limiter.allow("a", &dropped));
    CHECK(dropped == 1);
    CHECK(limiter.allow("a", &dropped));
    CHECK(dropped == 0);
    CHECK(limiter.allow("a"));  // the count is optional
}

TEST_CASE("slot_for_block finds a block that sits before an empty slot, where the old search gave up",
          "[node][clcatchup][fork]") {
    // The chain of the incident: the node's next block (our head + 1) is the CL's head; the block before it is at slot 103, the
    // slot in between (104, where the sibling was) is empty, and the search's first estimate is that empty slot.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    FakeCl cl;
    cl.add(common[0], 100);
    cl.add(common[1], 101);
    cl.add(common[2], 102);
    cl.add(a[0], 103);
    cl.add(c[0], 105);  // 104 is empty

    SECTION("the block before the empty slot") {
        // number 5: estimate = head_slot - (head - 5) = 105 - 1 = 104, empty
        const auto before = old_slot_for_block(cl, 5);
        CHECK_FALSE(before.has_value());  // twelve probes, and it was stepping forward and back over the same empty slot
        const auto now = cl.slot_for_block(5);
        REQUIRE(now.has_value());
        REQUIRE(now->has_value());
        CHECK(**now == 103);
    }
    SECTION("the head, a block behind it with nothing missing, one past it, and one below it") {
        CHECK(**cl.slot_for_block(6) == 105);
        CHECK(**cl.slot_for_block(4) == 102);
        CHECK(**cl.slot_for_block(2) == 100);
        const auto beyond = cl.slot_for_block(7);
        REQUIRE(beyond.has_value());
        CHECK_FALSE(beyond->has_value());  // past the CL's head: nothing yet
    }
    SECTION("several empty slots in a row, and in two places") {
        FakeCl sparse;
        sparse.add(common[0], 200);
        sparse.add(common[1], 207);  // six empty slots before it
        sparse.add(common[2], 208);
        sparse.add(a[0], 213);       // four empty slots
        sparse.add(c[0], 214);
        CHECK(**sparse.slot_for_block(5) == 213);
        CHECK(**sparse.slot_for_block(4) == 208);
        CHECK(**sparse.slot_for_block(3) == 207);
        CHECK(**sparse.slot_for_block(2) == 200);
    }
    SECTION("the CL fails") {
        cl.down = true;
        const auto r = cl.slot_for_block(5);
        CHECK_FALSE(r.has_value());
        cl.down = false;
        cl.slot_500.insert(103);
        const auto r2 = cl.slot_for_block(5);
        CHECK_FALSE(r2.has_value());
        CHECK(cl.last_status() == 500);
    }
}

TEST_CASE("cl-catchup follows the CL across a fork the node is on the wrong side of", "[node][clcatchup][fork]") {
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();                                 // blocks 2, 3, 4
    const auto a = build_branch(common, {pay(4, 2, 100)});               // block 5: the CL's
    const auto b = build_branch(common, {pay(5, 3, 200)});               // block 5': the node's, a sibling
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});       // block 6, on A
    const Reference ref{cat(cat(common, a), c)};

    Rig node{"cl_fork", 8, async};
    feed(node, cat(common, b));  // the node followed the sibling
    REQUIRE(node.head().hash == b[0].header.hash());
    FakeCl cl;
    cl.add(common[0], 100);
    cl.add(common[1], 101);
    cl.add(common[2], 102);
    cl.add(a[0], 103);
    cl.add(b[0], 104, /*canonical=*/false);  // the sibling's slot: empty on the CL's chain
    cl.add(c[0], 105);
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};

    int steps = 0;
    for (; steps < 30 && node.head().hash != c[0].header.hash(); ++steps) (void)cc.step();
    INFO("steps " << steps << ", " << h.out.size() << " lines out, " << h.err.size() << " lines err");
    REQUIRE(node.head().hash == c[0].header.hash());
    CHECK(steps <= 8);
    node.settle();
    CHECK(*node.canonical(5) == a[0].header.hash());
    CHECK(*node.canonical(6) == c[0].header.hash());
    CHECK(node.has_body(a[0].header.hash()));
    CHECK_FALSE(node.has_body(b[0].header.hash()));
    CHECK(node.witness_of(5) == a[0].header.hash());
    CHECK(node.witness_of(6) == c[0].header.hash());
    CHECK(node.state({addr(1), addr(2), addr(3), addr(4)}) == ref.node.state({addr(1), addr(2), addr(3), addr(4)}));
    CHECK(h.err.empty());  // nothing to complain of
    CHECK(Harness::with(h.out, "is at slot 105") == 1);
    CHECK(Harness::with(h.out, "unwound 1 blocks to 4, replaying 2 from the CL") == 1);
    // The node's own block went into the side chains when it was unwound: a forkchoiceUpdated back to it needs no payload.
    CHECK(node.engine->side_chain_blocks() == 1);
    // One fetch of the parent was all the walk needed.
    CHECK(cl.count("root") == 1);
    CHECK(node.engine->shallow_reorgs() == 0);  // the CL's reorg here is not a forkchoiceUpdated's
}

TEST_CASE("cl-catchup walks back several blocks, over empty slots, to the fork point", "[node][clcatchup][fork]") {
    const auto common = common_chain();                                                             // blocks 2, 3, 4
    const auto b = build_branch(common, {pay(5, 3, 200), pay(6, 3, 201), pay(7, 3, 202)});           // the node's: 5', 6', 7'
    const auto a = build_branch(common, {pay(8, 2, 100), pay(9, 2, 101), pay(10, 2, 102), pay(11, 2, 103)});  // the CL's: 5..8
    const Reference ref{cat(common, a)};
    Rig node{"cl_deep", 8, false};
    feed(node, cat(common, b));
    REQUIRE(node.head().number == 7);
    FakeCl cl;
    for (size_t i = 0; i < common.size(); ++i) cl.add(common[i], 100 + i);
    cl.add(a[0], 103);
    cl.add(a[1], 105);  // 104 empty
    cl.add(a[2], 106);
    cl.add(a[3], 109);  // 107, 108 empty
    cl.add(b[0], 104, false);
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    int steps = 0;
    for (; steps < 40 && node.head().hash != a[3].header.hash(); ++steps) (void)cc.step();
    INFO("steps " << steps);
    REQUIRE(node.head().hash == a[3].header.hash());
    CHECK(Harness::with(h.out, "unwound 3 blocks to 4, replaying 4 from the CL") == 1);
    CHECK(h.err.empty());
    // The walk fetched the three blocks above the fork point, once; the replay fetched nothing.
    CHECK(cl.count("root") == 3);
    node.settle();
    CHECK(node.state({addr(1), addr(2), addr(3)}) == ref.node.state({addr(1), addr(2), addr(3)}));
    for (size_t i = 0; i < a.size(); ++i) CHECK(node.witness_of(5 + i) == a[i].header.hash());
}

// A Gloas walk back has one shape the pre-Gloas one cannot meet: a beacon block
// on the CL's canonical chain with no execution payload in it. The builder
// reveals the payload in the envelope next to the block, and one that never
// revealed it leaves that slot with a beacon block and nothing to execute -- the
// spec's "Parent was EMPTY" (process_parent_execution_payload,
// gloas/beacon-chain.md: a bid whose parent_block_hash is not the previous bid's
// block_hash means the parent slot carried no payload, and
// process_execution_payload_bid asserts `bid.parent_block_hash ==
// state.latest_block_hash`, so the execution chain simply skips that slot: block
// N+1's execution parent is block N's payload, whichever beacon slots the two
// sit in). The walk does not need that slot's payload, only its place in the
// chain, which the block response gives it. A 404 for a root on a chain that
// names it is therefore two different things, and only one of them is a dead
// end: retrying "pruned, or not on its chain" forever waits on an answer that
// will never change.
TEST_CASE("cl-catchup walks back over a Gloas beacon block that carries no payload", "[node][clcatchup][fork]") {
    const auto common = common_chain();                                                             // blocks 2, 3, 4
    const auto b = build_branch(common, {pay(5, 3, 200), pay(6, 3, 201), pay(7, 3, 202)});           // the node's: 5', 6', 7'
    auto a = build_branch(common, {pay(8, 2, 100), pay(9, 2, 101), pay(10, 2, 102), pay(11, 2, 103)});  // the CL's: 5..8
    // The CL's chain: block 8 at slot 109, and the beacon block that sits under it
    // (slot 107) is one whose envelope was never revealed. Block 8's header names
    // THAT block as its beacon parent, while its execution parent is block 7 at
    // slot 106, two beacon blocks below it -- and since a header's parent beacon
    // block root is inside its hash, the gap is made on the block, before anything
    // reads a payload off it, so that the payload the CL serves still rebuilds to
    // the very block the walk comes back to. (This chain stops at Cancun, so the
    // root is not in the state: patching it moves the hash, not the execution.)
    const evmc::bytes32 bodied = word(0x77);  // the beacon block with no payload, by its root
    a[3].header.parent_beacon_block_root = bodied;
    const Reference ref{cat(common, a)};
    Rig node{"cl_bodiless", 8, false};
    feed(node, cat(common, b));
    REQUIRE(node.head().number == 7);

    FakeCl cl;
    for (size_t i = 0; i < common.size(); ++i) cl.add(common[i], 100 + i);
    cl.add(a[0], 103);
    cl.add(a[1], 105);
    cl.add(a[2], 106);
    cl.add(a[3], 109);
    cl.add_bodiless(bodied, beacon_root(a[2].header));  // it follows block 7's beacon block

    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    int steps = 0;
    for (; steps < 40 && node.head().hash != a[3].header.hash(); ++steps) (void)cc.step();
    INFO("steps " << steps << ", err: " << (h.err.empty() ? std::string{"<none>"} : h.err.back()));
    REQUIRE(node.head().hash == a[3].header.hash());
    CHECK(h.err.empty());  // an unrevealed payload on the way back is nothing to complain of
    CHECK(Harness::with(h.out, "unwound 3 blocks to 4, replaying 4 from the CL") == 1);
    CHECK(Harness::with(h.out, "1 beacon slot on the way carried no payload") == 1);  // the step-over, said
    // The walk fetched the three payloads above the fork point, the root that
    // turned out to carry no payload, and one more request to step over it: it
    // neither retried the 404 nor stopped at it. The replay fetched nothing.
    CHECK(cl.count("root") == 5);
    node.settle();
    for (size_t i = 0; i < a.size(); ++i) CHECK(*node.canonical(5 + i) == a[i].header.hash());
    CHECK(node.state({addr(1), addr(2), addr(3)}) == ref.node.state({addr(1), addr(2), addr(3)}));
}

TEST_CASE("cl-catchup: a block the CL cannot serve is named with its remedy, once a minute, and the loop backs off",
          "[node][clcatchup][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    Rig node{"cl_500", 8, false};
    feed(node, cat(common, b));
    FakeCl cl;
    cl.add(a[0], 103);
    cl.add(c[0], 105);
    cl.add(b[0], 104, false);
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};

    SECTION("the parent of the next block is blinded: HTTP 500 for its root") {
        cl.root_500.insert(beacon_root(a[0].header));
        // The waits double, from 15 s to the cap of 2 minutes, and never spin.
        const std::vector<std::chrono::seconds> waits{15s, 30s, 60s, 120s, 120s};
        for (const auto w : waits) {
            const auto s = cc.step();
            CHECK(s.wait == std::chrono::duration_cast<std::chrono::milliseconds>(w));
            CHECK_FALSE(s.executed);
            h.now += 1s;
        }
        // One line, naming the cause and what to do.
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("HTTP 500") != std::string::npos);
        CHECK(h.err[0].find("blinded") != std::string::npos);
        CHECK(h.err[0].find("CATCHUP=el") != std::string::npos);
        CHECK(h.err[0].find("--catchup-el") != std::string::npos);
        CHECK(h.err[0].find("block 6") != std::string::npos);  // what it was doing
        // ...and the node did not move: no unwind on a fork point nobody found.
        CHECK(node.head().hash == b[0].header.hash());
        node.settle();
        CHECK(*node.canonical(5) == b[0].header.hash());
        // A minute on, the same complaint again, with the number of those left out.
        h.now += 61s;
        (void)cc.step();
        REQUIRE(h.err.size() == 2);
        CHECK(h.err[1].find("4 like it left out since the last") != std::string::npos);
        // The CL is back: the loop gets there.
        cl.root_500.clear();
        h.now += 1s;
        for (int i = 0; i < 20 && node.head().hash != c[0].header.hash(); ++i) (void)cc.step();
        CHECK(node.head().hash == c[0].header.hash());
    }
    SECTION("the CL has no such block: HTTP 404 for its root") {
        cl.root_404.insert(beacon_root(a[0].header));
        const auto s = cc.step();
        CHECK(s.wait == 15s);
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("HTTP 404") != std::string::npos);
        CHECK(h.err[0].find("CATCHUP=el") != std::string::npos);
        CHECK(node.head().hash == b[0].header.hash());
    }
    SECTION("the block at a slot is blinded: HTTP 500 for the slot") {
        cl.slot_500.insert(105);
        const auto s = cc.step();
        CHECK(s.wait == 15s);
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("HTTP 500") != std::string::npos);
        CHECK(h.err[0].find("CATCHUP=el") != std::string::npos);
    }
    SECTION("the CL's blocks do not locate the one wanted: another cause, and no remedy that would not help") {
        // Its head is block 6 and below it is block 4: there is no block 5 on its chain.
        Rig behind{"cl_odd", 8, false};
        feed(behind, common);
        FakeCl odd;
        odd.add(common[0], 100);
        odd.add(common[1], 101);
        odd.add(common[2], 102);
        odd.add(c[0], 105);
        ClCatchup cc2{odd, *behind.engine, *behind.db, h.options()};
        const auto s = cc2.step();
        CHECK(s.wait == 4s);
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("do not add up") != std::string::npos);
        CHECK(h.err[0].find("CATCHUP=el") == std::string::npos);
        CHECK(h.err[0].find("block 5") != std::string::npos);
        CHECK(behind.head().number == 4);
    }
    SECTION("the CL is down: another cause, another back-off") {
        cl.down = true;
        const std::vector<std::chrono::seconds> waits{2s, 4s, 8s, 16s, 30s, 30s};
        for (const auto w : waits) {
            CHECK(cc.step().wait == std::chrono::duration_cast<std::chrono::milliseconds>(w));
            h.now += 1s;
        }
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("is not answering") != std::string::npos);
        CHECK(h.err[0].find("the fake CL") != std::string::npos);
        CHECK(h.err[0].find("CATCHUP=el") == std::string::npos);  // no remedy that would not help
        // A different cause is reported at once, whatever came before it.
        cl.down = false;
        cl.slot_500.insert(105);
        (void)cc.step();
        CHECK(h.err.size() == 2);
        CHECK(h.err[1].find("HTTP 500") != std::string::npos);
    }
}

// A consensus client that serves this fork's blocks and has no execution payload
// envelope route at all 404s for every envelope -- the same answer a builder that
// never revealed one payload gives, which is ordinary. Nothing in one slot tells
// the two apart (the spec does not distinguish them either: envelope_get.yaml has
// one 404 for both), but the line still has to say WHICH request failed: one
// shape is a slot the walk steps over, the other is the end of the catch-up, and
// "its blocks do not add up" sends the operator to a CL that answered both
// requests exactly as the spec has it.
TEST_CASE("cl-catchup: a Gloas CL with no envelope route is named for the envelope, not for its blocks",
          "[node][clcatchup][fork]") {
    const auto common = common_chain();
    Rig node{"cl_no_env", 8, false};
    feed(node, common);  // our head is block 4, and block 5 is what we are after
    FakeCl cl;           // it holds nothing at all
    cl.answer.version = "gloas";  // the block request answered; the envelope of that block is what 404ed
    cl.answer.on_envelope = true;
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    const auto s = cc.step();
    CHECK(s.wait == 4s);
    REQUIRE(h.err.size() == 1);
    INFO(h.err[0]);
    CHECK(h.err[0].find("execution payload envelope") != std::string::npos);
    CHECK(h.err[0].find("gloas") != std::string::npos);          // the label the CL's own response carried
    CHECK(h.err[0].find("the slot of block 5") != std::string::npos);  // what it was after
    CHECK(h.err[0].find("do not add up") == std::string::npos);  // and not a verdict on its chain
    CHECK(node.head().number == 4);                              // nothing moved
}

TEST_CASE("cl-catchup: a fork deeper than the undo records is said so, and nothing is unwound", "[node][clcatchup][fork]") {
    const auto first = build_branch({}, {pay(1, 1, 10)});  // block 2
    std::vector<std::vector<silkworm::Withdrawal>> ours, theirs;
    for (uint64_t i = 0; i < 12; ++i) ours.push_back(pay(100 + i, 2, 1 + i));
    for (uint64_t i = 0; i < 13; ++i) theirs.push_back(pay(200 + i, 3, 1 + i));
    const auto x = build_branch(first, ours);    // blocks 3..14: the node's
    const auto y = build_branch(first, theirs);  // blocks 3..15: the CL's
    Rig node{"cl_far", 8, false};
    feed(node, cat(first, x));
    REQUIRE(node.head().number == 14);
    FakeCl cl;
    for (size_t i = 0; i < y.size(); ++i) cl.add(y[i], 1000 + i);
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options(/*retention=*/8)};
    const auto s = cc.step();
    CHECK(s.wait == 30s);
    REQUIRE(h.err.size() == 1);
    CHECK(h.err[0].find("part ways more than 8 blocks back") != std::string::npos);
    CHECK(h.err[0].find("CATCHUP=el") != std::string::npos);
    // The walk stopped as soon as the answer was known: about as many fetches as the window is deep.
    CHECK(cl.count("root") <= 10);
    CHECK(node.head().hash == x.back().header.hash());
    (void)cc.step();
    CHECK(h.err.size() == 1);  // the same line is not repeated
}

TEST_CASE("cl-catchup: no wait holds the engine's lock", "[node][clcatchup][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    Rig node{"cl_lock", 8, false};
    feed(node, cat(common, b));
    FakeCl cl;
    cl.add(a[0], 103);
    cl.add(c[0], 105);
    cl.add(b[0], 104, false);
    // Every request to the CL asks, from another thread, for what the engine's lock guards. If this thread held it, the
    // other would wait for it, and nothing here would release it until the request returned.
    std::atomic<int> asked{0};
    cl.hook = [&](const std::string& what) {
        auto done = std::make_shared<std::promise<void>>();
        auto ready = done->get_future();
        std::thread t{[&node, done] {
            (void)node.engine->head_locked();
            done->set_value();
        }};
        if (ready.wait_for(5s) != std::future_status::ready) {
            t.detach();
            FAIL("the engine's lock is held during a request to the CL (" << what << ")");
        }
        t.join();
        ++asked;
    };
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    cl.root_500.insert(beacon_root(a[0].header));
    (void)cc.step();  // a failure that waits: the walk's request failed
    cl.root_500.clear();
    for (int i = 0; i < 20 && node.head().hash != c[0].header.hash(); ++i) (void)cc.step();
    CHECK(node.head().hash == c[0].header.hash());
    CHECK(asked.load() >= 5);  // head, slot and root requests were all made, and all of them were checked
    CHECK(cl.count("root") >= 2);
}

TEST_CASE("cl-catchup: a head that moves while the CL is being asked is not unwound by an older decision",
          "[node][clcatchup][fork]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    Rig node{"cl_moved", 8, false};
    feed(node, cat(common, b));
    FakeCl cl;
    cl.add(a[0], 103);
    cl.add(c[0], 105);
    cl.add(b[0], 104, false);
    // While the walk asks the CL for A, the CL's forkchoiceUpdated puts the node on A (payload, then forkchoice).
    bool fired = false;
    cl.hook = [&](const std::string& what) {
        if (what != "root" || fired) return;
        fired = true;
        REQUIRE(node.np(a[0])["status"] == "ACCEPTED");
        REQUIRE(node.fcu(a[0].header.hash())["status"] == "VALID");
    };
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    const auto first = cc.step();
    REQUIRE(fired);
    // The decision was about B, which is not the head any more: no unwind, and no wait either: look again.
    CHECK(first.wait == 0ms);
    CHECK(node.head().hash == a[0].header.hash());
    CHECK(h.err.empty());
    for (int i = 0; i < 20 && node.head().hash != c[0].header.hash(); ++i) (void)cc.step();
    CHECK(node.head().hash == c[0].header.hash());
    node.settle();
    CHECK(*node.canonical(5) == a[0].header.hash());  // A was never unwound
    CHECK(node.engine->shallow_reorgs() == 1);        // the forkchoiceUpdated's, and no other
    CHECK(h.err.empty());
}

TEST_CASE("cl-catchup: a block executed under the loop's feet is not a failure", "[node][clcatchup]") {
    // The head moves between the loop's read of it and its execution of the next block: execute says SYNCING (the parent is
    // not the head), which used to be "not valid" and ten seconds of sleep.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    Rig node{"cl_race", 8, false};
    feed(node, common);
    FakeCl cl;
    cl.add(a[0], 103);
    cl.add(c[0], 104);
    bool fired = false;
    cl.hook = [&](const std::string& what) {
        if (what != "slot" || fired) return;
        fired = true;
        REQUIRE(node.np(a[0])["status"] == "VALID");  // newPayload gets there first
    };
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    const auto s = cc.step();
    REQUIRE(fired);
    CHECK(s.wait == 0ms);
    CHECK_FALSE(s.executed);
    CHECK(h.err.empty());
    for (int i = 0; i < 10 && node.head().hash != c[0].header.hash(); ++i) (void)cc.step();
    CHECK(node.head().hash == c[0].header.hash());
    CHECK(h.err.empty());
}

TEST_CASE("cl-catchup: run() sleeps its waits in slices, so that a stop is seen at once", "[node][clcatchup]") {
    // A back-off of minutes must not hold up the node's shutdown for minutes.
    const auto common = common_chain();
    Rig node{"cl_stop", 8, false};
    feed(node, common);
    FakeCl cl;
    cl.down = true;  // every step fails and asks to wait 2 s, then 4 s...
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};
    std::atomic<bool> stop{false};
    std::thread stopper{[&] {
        std::this_thread::sleep_for(300ms);
        stop.store(true);
    }};
    const auto t0 = std::chrono::steady_clock::now();
    cc.run([&] { return stop.load(); });
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
    stopper.join();
    CHECK(took >= 250ms);
    CHECK(took < 1500ms);  // the first wait alone was 2 s
    CHECK(cl.count("head") == 1);  // and it did not ask again while it slept
    CHECK(h.err.size() == 1);
}

TEST_CASE("cl-catchup: at the CL's head it waits, and does not ask for slots that cannot exist", "[node][clcatchup]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    Rig node{"cl_tip", 8, false};
    feed(node, common);
    FakeCl cl;
    for (size_t i = 0; i < common.size(); ++i) cl.add(common[i], 100 + i);
    cl.add(a[0], 103);
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options()};

    // It executes the one block it is behind by...
    const auto s1 = cc.step();
    CHECK(s1.executed);
    CHECK(node.head().hash == a[0].header.hash());
    // ...and then, with the next slot past the CL's head, waits instead of walking on slot after slot. (Before: an HTTP 404
    // per slot, as fast as the CL said no, for as long as the node ran.)
    for (int i = 0; i < 50; ++i) {
        const size_t before = cl.requests.size();
        const auto s = cc.step();
        CHECK(s.wait >= 4s);
        CHECK_FALSE(s.executed);
        CHECK(cl.requests.size() - before <= 3);
        h.now += 12s;
    }
    CHECK(cl.count("slot") <= 60);
    // It says so, not once a block but once a minute.
    CHECK(Harness::with(h.err, "nothing past our head on the CL yet") <= 11);
    CHECK(Harness::with(h.err, "nothing past our head on the CL yet") >= 1);
    // A block arrives on the CL: it is followed.
    const auto d = build_branch(cat(common, a), {pay(6, 4, 300)});
    cl.add(d[0], 104);
    for (int i = 0; i < 5 && node.head().hash != d[0].header.hash(); ++i) (void)cc.step();
    CHECK(node.head().hash == d[0].header.hash());
}

TEST_CASE("cl-catchup and the Engine API's payloads race on one node, and it ends on the CL's chain",
          "[node][clcatchup][fork][threads]") {
    // Two threads are the CL's newPayload and forkchoiceUpdated traffic -- for the CL's branch and for the sibling branch, in any
    // order, repeated, out of order -- and the catch-up loop runs beside it, each of them taking the engine's lock as it
    // does in the node. Nothing here may be INVALID (every block is valid), nothing may hang, and when the traffic stops the
    // catch-up must bring the node to the CL's head, with the database, the witnesses and the state of that chain.
    const bool async = GENERATE(false, true);
    CAPTURE(async);
    const auto common = common_chain();                                                   // blocks 2, 3, 4
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 2, 101), pay(6, 2, 102), pay(7, 2, 103)});  // 5..8: the CL's
    const auto b = build_branch(common, {pay(8, 3, 200), pay(9, 3, 201), pay(10, 3, 202)});                 // 5'..7': a sibling branch
    const Reference ref{cat(common, a)};
    Rig node{"cl_threads", 16, async};
    feed(node, cat(common, b));  // the node starts on the wrong branch
    REQUIRE(node.head().hash == b.back().header.hash());

    FakeCl cl;
    for (size_t i = 0; i < common.size(); ++i) cl.add(common[i], 100 + i);
    for (size_t i = 0; i < a.size(); ++i) cl.add(a[i], 103 + i);
    for (size_t i = 0; i < b.size(); ++i) cl.add(b[i], 200 + i, /*canonical=*/false);
    Harness h;
    ClCatchup cc{cl, *node.engine, *node.db, h.options(/*retention=*/16)};

    // Two threads of traffic, as the HTTP server has workers: each takes the engine's lock as a request does.
    std::atomic<int> traffic_running{2};
    std::mutex bad_mu;
    std::vector<std::string> bad;  // the answers that should not have been given
    auto traffic_thread = [&](uint64_t seed) {
        std::mt19937_64 rng{seed};
        auto status_of = [&](const json& req, bool fork_choice) -> std::string {
            const json r = json::parse(node.engine->handle(req.dump()));
            if (!r.contains("result")) return "error " + r.dump();
            return fork_choice ? r["result"]["payloadStatus"]["status"].get<std::string>()
                               : r["result"]["status"].get<std::string>();
        };
        for (int i = 0; i < 100; ++i) {
            const bool on_a = rng() % 3 != 0;
            const auto& branch = on_a ? a : b;
            const Block& blk = branch[rng() % branch.size()];
            const bool fork_choice = rng() % 2 == 0;
            const std::string s = fork_choice ? status_of(forkchoice_request(blk.header.hash()), true)
                                              : status_of(new_payload_request(blk), false);
            if ((s != "VALID" && s != "ACCEPTED" && s != "SYNCING") || (fork_choice && s == "ACCEPTED")) {
                std::lock_guard lk{bad_mu};
                bad.push_back(std::string{fork_choice ? "forkchoiceUpdated " : "newPayload "} + s);
            }
            if (rng() % 4 == 0) std::this_thread::sleep_for(std::chrono::microseconds(rng() % 800));
        }
        traffic_running.fetch_sub(1);
    };
    std::thread traffic1{traffic_thread, 0x6c0ffeeULL};
    std::thread traffic2{traffic_thread, 0xbadc0deULL};
    auto traffic_done = [&] { return traffic_running.load() == 0; };

    int steps = 0, after = 0;
    while (steps < 20000 && after < 400) {
        (void)cc.step();
        ++steps;
        if (traffic_done()) {
            ++after;
            if (node.head().hash == a.back().header.hash()) break;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(300));
    }
    traffic1.join();
    traffic2.join();
    INFO("steps " << steps << ", after the traffic " << after);
    {
        std::string offenders;
        for (const auto& s : bad) offenders += s + "; ";
        INFO("answers that should not have been given: " << offenders);
        CHECK(bad.empty());
    }
    for (const auto& l : h.err) {
        CHECK(l.find("not valid") == std::string::npos);
        CHECK(l.find("did not rebuild") == std::string::npos);
        CHECK(l.find("cannot unwind") == std::string::npos);
    }
    REQUIRE(node.head().hash == a.back().header.hash());
    node.settle();
    for (size_t i = 0; i < a.size(); ++i) {
        CHECK(*node.canonical(5 + i) == a[i].header.hash());
        CHECK(node.witness_of(5 + i) == a[i].header.hash());
        CHECK(node.has_body(a[i].header.hash()));
        CHECK(node.indexed(a[i].header.hash()).value_or(0) == 5 + i);
    }
    for (const auto& blk : b) CHECK_FALSE(node.has_body(blk.header.hash()));
    CHECK(node.state({addr(1), addr(2), addr(3)}) == ref.node.state({addr(1), addr(2), addr(3)}));
    CHECK(node.head().state_root == a.back().header.state_root);
}

namespace {

//! The beacon API's JSON for a block: decimal strings, snake_case, the payload inside the body.
std::string beacon_json(const Block& b, uint64_t slot) {
    const auto& h = b.header;
    auto data = [](ByteView v) { return "0x" + silkworm::to_hex(v); };
    json ws = json::array();
    for (const auto& w : *b.withdrawals) {
        ws.push_back({{"index", std::to_string(w.index)},
                      {"validator_index", std::to_string(w.validator_index)},
                      {"address", data(ByteView{w.address.bytes, 20})},
                      {"amount", std::to_string(w.amount)}});
    }
    json payload{{"parent_hash", hex32(h.parent_hash)},
                 {"fee_recipient", data(ByteView{h.beneficiary.bytes, 20})},
                 {"state_root", hex32(h.state_root)},
                 {"receipts_root", hex32(h.receipts_root)},
                 {"logs_bloom", data(ByteView{h.logs_bloom.data(), h.logs_bloom.size()})},
                 {"prev_randao", hex32(h.prev_randao)},
                 {"block_number", std::to_string(h.number)},
                 {"gas_limit", std::to_string(h.gas_limit)},
                 {"gas_used", std::to_string(h.gas_used)},
                 {"timestamp", std::to_string(h.timestamp)},
                 {"extra_data", "0x"},
                 {"base_fee_per_gas", intx::to_string(*h.base_fee_per_gas)},
                 {"block_hash", hex32(h.hash())},
                 {"transactions", json::array()},
                 {"withdrawals", std::move(ws)},
                 {"blob_gas_used", std::to_string(*h.blob_gas_used)},
                 {"excess_blob_gas", std::to_string(*h.excess_blob_gas)}};
    // "version" is the fork the block body is served as: this file's blocks
    // are pre-Gloas ones (their payload rides the body, which is what the
    // catch-up reads), so "electra" -- the fork before Gloas moved it.
    return json{{"version", "electra"},
                {"data", {{"message", {{"slot", std::to_string(slot)},
                                       {"parent_root", hex32(*h.parent_beacon_block_root)},
                                       {"body", {{"execution_payload", std::move(payload)}}}}}}}}
        .dump();
}

}  // namespace

TEST_CASE("ClFetch reads blocks by head, slot and root over HTTP, and the catch-up runs on it", "[node][clcatchup][http]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});
    const auto c = build_branch(cat(common, a), {pay(6, 4, 300)});
    // A beacon API over HTTP: A at slot 103, slot 104 empty (the sibling's), C at 105; every block is also served by its root.
    std::map<std::string, std::string> by_id;
    auto serve = [&](const Block& blk, uint64_t slot, bool canonical) {
        const std::string body = beacon_json(blk, slot);
        by_id["0x" + silkworm::to_hex(ByteView{beacon_root(blk.header).bytes, 32})] = body;
        if (canonical) by_id[std::to_string(slot)] = body;
    };
    serve(common[0], 100, true);
    serve(common[1], 101, true);
    serve(common[2], 102, true);
    serve(a[0], 103, true);
    serve(b[0], 104, false);
    serve(c[0], 105, true);
    by_id["head"] = by_id["105"];

    ServerConfig sc{};
    sc.port = 0;
    sc.workers = 2;
    HttpServer server{sc, [](std::string_view) { return std::string{"{}"}; }};
    server.set_get_handler([&](std::string_view target) -> std::optional<GetReply> {
        const std::string prefix = "/eth/v2/beacon/blocks/";
        if (!target.starts_with(prefix)) return std::nullopt;
        const auto it = by_id.find(std::string{target.substr(prefix.size())});
        if (it == by_id.end()) return std::nullopt;  // 404: an empty slot, or a root it does not hold
        return GetReply{"application/json", it->second};
    });
    REQUIRE(server.start().has_value());

    HttpClient::Options ho{};
    ho.port = server.port();
    ho.io_timeout_s = 10;

    // The client holds its connection open (keep-alive) until it is gone, and stopping the server waits for it: so each
    // section's client is gone before the server is stopped.
    SECTION("what it reads") {
        ClFetch cl{ho};
        const auto head = cl.head_payload();
        REQUIRE(head.has_value());
        REQUIRE(head->has_value());
        CHECK((*head)->number == 6);
        CHECK((*head)->slot == 105);
        CHECK((*head)->block_hash == c[0].header.hash());
        CHECK((*head)->parent_hash == a[0].header.hash());
        CHECK((*head)->parent_beacon_block_root == beacon_root(a[0].header));
        // The payload it hands over rebuilds into the block, hash and all. The
        // blocks of this test's chain are Cancun ones: V3's read of the
        // payload, as the handler passes for them.
        evmc::bytes32 claimed{};
        bool hash_ok = false;
        auto blk = payload_to_block((*head)->engine_json, (*head)->parent_beacon_block_root,
                                    (*head)->requests_hash, claimed, nullptr, nullptr, &hash_ok,
                                    nullptr, /*version=*/3);
        REQUIRE(blk.has_value());
        CHECK(hash_ok);
        CHECK(claimed == c[0].header.hash());
        CHECK(blk->header.hash() == c[0].header.hash());

        const auto by_slot = cl.payload_at_slot(103);
        REQUIRE(by_slot.has_value());
        REQUIRE(by_slot->has_value());
        CHECK((*by_slot)->block_hash == a[0].header.hash());
        const auto empty = cl.payload_at_slot(104);
        REQUIRE(empty.has_value());  // an empty slot is an answer, not an error
        CHECK_FALSE(empty->has_value());
        CHECK(cl.last_status() == 404);

        const auto parent = cl.payload_by_root((*head)->parent_beacon_block_root);
        REQUIRE(parent.has_value());
        REQUIRE(parent->has_value());
        CHECK((*parent)->block_hash == a[0].header.hash());
        CHECK((*parent)->number == 5);
        CHECK(cl.last_status() == 200);
        const auto none = cl.payload_by_root(word(99));
        REQUIRE(none.has_value());
        CHECK_FALSE(none->has_value());
        CHECK(cl.last_status() == 404);

        const auto s5 = cl.slot_for_block(5);  // the block before the empty slot
        REQUIRE(s5.has_value());
        REQUIRE(s5->has_value());
        CHECK(**s5 == 103);
    }
    SECTION("a consensus client that has gone away is an error, not another empty slot") {
        ClFetch cl{ho};
        const auto empty = cl.payload_at_slot(104);  // 404: an empty slot
        REQUIRE(empty.has_value());
        CHECK_FALSE(empty->has_value());
        CHECK(cl.last_status() == 404);
        server.stop();  // the 404 closed the connection, so this does not wait for the client
        const auto gone = cl.payload_at_slot(104);
        // It used to be an empty slot again (the 404 of the request before was still the "last status"), and a loop that
        // walks forward over empty slots walked on, as fast as connections were refused.
        CHECK_FALSE(gone.has_value());
        CHECK(cl.last_status() == 0);
        CHECK_FALSE(cl.head_block_and_slot().has_value());
    }
    SECTION("the loop on it follows the CL across the fork") {
        ClFetch cl{ho};
        Rig node{"cl_http", 8, false};
        feed(node, cat(common, b));
        Harness h;
        ClCatchup cc{cl, *node.engine, *node.db, h.options()};
        for (int i = 0; i < 30 && node.head().hash != c[0].header.hash(); ++i) (void)cc.step();
        CHECK(node.head().hash == c[0].header.hash());
        CHECK(h.err.empty());
        node.settle();
        CHECK(node.witness_of(5) == a[0].header.hash());
    }
    server.stop();
}

// Amsterdam's payload fields and the mapping that carries them. A Gloas+
// beacon block does NOT keep its execution payload in the body (it rides the
// payload envelope, which the next-but-one test serves), so what is served here
// is the ExecutionPayload itself, from
// beacon-APIs types/gloas/execution_payload.yaml, inside a pre-Gloas block:
// block_access_list (the RLP-encoded BAL, a hex string, where it is required)
// and slot_number (a decimal string, beacon-APIs Uint64). to_engine_shape maps
// them to the Engine API's names, and the rebuilt block commits to both
// through its blockHash -- exactly what the catch-up's rebuild then executes
// once the payload is fetched.
TEST_CASE("ClFetch carries Amsterdam's payload fields into the rebuild", "[node][clcatchup][http]") {
    const auto z32 = [] { evmc::bytes32 h{}; return h; }();
    const auto hex32s = [](const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
    };
    const auto empty_bal = std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::Bytes{0xc0}));

    const auto beacon_body = [&](const evmc::bytes32& block_hash, bool with_fields,
                                 const char* version = "electra") {
        json payload{{"parent_hash", hex32s(z32)},
                     {"fee_recipient", "0x0000000000000000000000000000000000000000"},
                     {"state_root", hex32s(z32)},
                     {"receipts_root", hex32s(z32)},
                     {"logs_bloom", "0x" + std::string(512, '0')},
                     {"prev_randao", hex32s(z32)},
                     {"block_number", "1"},
                     {"gas_limit", "30000000"},
                     {"gas_used", "0"},
                     {"timestamp", "12"},
                     {"extra_data", "0x"},
                     {"base_fee_per_gas", "7"},
                     {"block_hash", hex32s(block_hash)},
                     {"transactions", json::array()},
                     {"withdrawals", json::array()},
                     {"blob_gas_used", "0"},
                     {"excess_blob_gas", "0"}};
        if (with_fields) {
            payload["block_access_list"] = "0xc0";
            payload["slot_number"] = "7";
        }
        return json{{"version", version},
                    {"data", {{"message",
                               {{"slot", "100"},
                                {"parent_root", hex32s(z32)},
                                {"body", {{"execution_payload", std::move(payload)}}}}}}}}
            .dump();
    };

    ServerConfig sc{};
    sc.port = 0;
    sc.workers = 2;
    std::map<std::string, std::string> by_id;
    HttpServer server{sc, [](std::string_view) { return std::string{"{}"}; }};
    server.set_get_handler([&](std::string_view target) -> std::optional<GetReply> {
        const std::string prefix = "/eth/v2/beacon/blocks/";
        if (!target.starts_with(prefix)) return std::nullopt;
        const auto it = by_id.find(std::string{target.substr(prefix.size())});
        if (it == by_id.end()) return std::nullopt;
        return GetReply{"application/json", it->second};
    });
    REQUIRE(server.start().has_value());

    HttpClient::Options ho{};
    ho.port = server.port();
    ho.io_timeout_s = 10;
    ClFetch cl{ho};

    // The block as the CL delivers it, before its blockHash is made to cover
    // the fields: an arbitrary 32-byte value keeps the shape well formed.
    by_id["head"] = beacon_body(std::bit_cast<evmc::bytes32>(silkworm::Hash{silkworm::Bytes(32, 0x11)}),
                               /*with_fields=*/true);
    const auto head = cl.head_payload();
    REQUIRE(head.has_value());
    REQUIRE(head->has_value());
    {
        const json shaped = json::parse((*head)->engine_json);
        CHECK(shaped["blockAccessList"] == "0xc0");
        CHECK(shaped["slotNumber"] == "0x7");  // the Engine API's hex form of the decimal 7

        // The rebuild reads both into the header: the BAL bytes are committed
        // by their keccak, the slot number by its own field.
        evmc::bytes32 claimed{};
        bool hash_ok = false;
        auto blk = payload_to_block((*head)->engine_json, (*head)->parent_beacon_block_root,
                                    (*head)->requests_hash, claimed, nullptr, nullptr, &hash_ok,
                                    nullptr, /*version=*/5);
        REQUIRE(blk.has_value());
        REQUIRE(blk->header.slot_number.has_value());
        CHECK(*blk->header.slot_number == 7);
        REQUIRE(blk->header.block_access_list_hash.has_value());
        CHECK(*blk->header.block_access_list_hash == empty_bal);
    }

    // With the blockHash made to cover the header the two fields land in, the
    // rebuild is hash-consistent -- the catch-up's go / no-go on executing it.
    {
        // Rebuild once, take the header's own hash, serve the block again with
        // that block_hash, and read it back: now hash_ok says the CL's block
        // hash commits to exactly what the rebuild built.
        evmc::bytes32 claimed{};
        bool pre_ok = false;
        auto first = payload_to_block(json::parse((*head)->engine_json), (*head)->parent_beacon_block_root,
                                      (*head)->requests_hash, claimed, nullptr, nullptr, &pre_ok,
                                      nullptr, /*version=*/5);
        // The block_hash here is the arbitrary shape value, so the rebuild
        // comes back with the verdict riding pre_ok: the block, not a failure.
        REQUIRE(first.has_value());
        CHECK_FALSE(pre_ok);
        by_id["head"] = beacon_body(first->header.hash(), /*with_fields=*/true);
        const auto head2 = cl.head_payload();
        REQUIRE(head2.has_value());
        REQUIRE(head2->has_value());
        evmc::bytes32 claimed2{};
        bool hash_ok = false;
        auto blk2 = payload_to_block((*head2)->engine_json, (*head2)->parent_beacon_block_root,
                                     (*head2)->requests_hash, claimed2, nullptr, nullptr, &hash_ok,
                                     nullptr, /*version=*/5);
        REQUIRE(blk2.has_value());
        CHECK(hash_ok);
        CHECK(blk2->header.hash() == claimed2);
    }
    // The pre-Amsterdam shape: without the two keys the payload keeps the
    // header it always built, with neither field.
    {
        by_id["head"] = beacon_body(z32, /*with_fields=*/false);
        const auto head3 = cl.head_payload();
        REQUIRE(head3.has_value());
        REQUIRE(head3->has_value());
        const json shaped = json::parse((*head3)->engine_json);
        CHECK_FALSE(shaped.contains("blockAccessList"));
        CHECK_FALSE(shaped.contains("slotNumber"));
        evmc::bytes32 claimed3{};
        bool hash_ok = false;
        // The keys are absent, so the version's read does not matter here;
        // V5's is passed, the one the Amsterdam fork this shape rides takes.
        auto blk3 = payload_to_block((*head3)->engine_json, (*head3)->parent_beacon_block_root,
                                     (*head3)->requests_hash, claimed3, nullptr, nullptr, &hash_ok,
                                     nullptr, /*version=*/5);
        REQUIRE(blk3.has_value());
        CHECK_FALSE(blk3->header.slot_number.has_value());
        CHECK_FALSE(blk3->header.block_access_list_hash.has_value());
    }
    server.stop();
}

// A Gloas (the CL's name; Amsterdam on the execution side) beacon block has no
// execution_payload in its body at all: under ePBS the block carries a
// signed_execution_payload_bid, and the payload with the execution requests that
// commit to it ride the builder's signed execution payload envelope, which the
// CL serves beside the block at
//   GET /eth/v1/beacon/execution_payload_envelopes/{block_id}
// (consensus-specs gloas/beacon-chain.md #executionpayloadenvelope; beacon-APIs
// apis/beacon/execution_payload/envelope_get.yaml, whose `data` is the
// SignedExecutionPayloadEnvelope, so the fields are under data.message). The
// fetch asks that endpoint with the same block_id it used for the block, maps
// the envelope's payload into the same Engine-API shape the catch-up already
// consumes, and takes the requests hash from the envelope's execution_requests.
//
// What the envelope's answer means, and what must never be confused with what:
//   * 404 -- the block answered 200, so the slot has a beacon block and the
//     builder's payload was never revealed: the spec's "Parent was EMPTY" case
//     (gloas/beacon-chain.md, process_parent_execution_payload). That is a slot
//     with no execution in it, and it gets the same answer an empty beacon slot
//     gets, which the catch-up steps over.
//   * an envelope that is not this block's is not an empty slot either: the
//     envelope names the beacon block it belongs to (beacon_block_root) and its
//     parent (parent_beacon_block_root), and either being wrong means the CL's
//     answers do not add up, which is a failure, never a step forward.
TEST_CASE("ClFetch fetches a Gloas payload from the execution payload envelope",
          "[node][clcatchup][http]") {
    const auto root_of = [](uint8_t b) {
        return std::bit_cast<evmc::bytes32>(silkworm::Hash{silkworm::Bytes(32, b)});
    };
    const auto hex32s = [](const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
    };
    const evmc::bytes32 zero{};
    const evmc::bytes32 parent_root = root_of(0x11);  // the beacon block's parent_root
    const evmc::bytes32 block_root = root_of(0x22);   // this beacon block's own root
    const evmc::bytes32 other_root = root_of(0x33);
    const std::string sig = "0x" + std::string(192, 'a');  // a BLSSignature as the JSON carries it

    // The Gloas beacon block response: the body the fork actually delivers -- a
    // signed bid, the parent's execution requests, and no execution_payload.
    // `bid_hash` is the block_hash the builder bid, which is the payload the
    // envelope for this block is allowed to carry (types/gloas/
    // execution_payload_bid.yaml requires block_hash; see the fetch's check).
    const auto block_json = [&](const std::string& slot, const evmc::bytes32& p_root,
                                const std::string& bid_hash, bool with_bid = true) {
        const json bid{{"parent_block_hash", hex32s(zero)},
                       {"parent_block_root", hex32s(zero)},
                       {"block_hash", bid_hash},
                       {"prev_randao", hex32s(zero)},
                       {"fee_recipient", "0x0000000000000000000000000000000000000000"},
                       {"gas_limit", "36000000"},
                       {"builder_index", "3"},
                       {"slot", "101"},
                       {"value", "1000000000"},
                       {"execution_payment", "0"},
                       {"blob_kzg_commitments", json::array()},
                       {"execution_requests_root", hex32s(zero)}};
        json body{{"parent_execution_requests", json::object()},
                  {"attestations", json::array()},
                  {"blob_kzg_commitments", json::array()}};
        if (with_bid) body["signed_execution_payload_bid"] = {{"message", bid}, {"signature", sig}};
        return json{{"version", "gloas"},
                    {"execution_optimistic", false},
                    {"finalized", false},
                    {"data",
                     {{"message",
                       {{"slot", slot},
                        {"proposer_index", "1234"},
                        {"parent_root", hex32s(p_root)},
                        {"state_root", hex32s(zero)},
                        {"body", std::move(body)}}}}}}
            .dump();
    };

    // The Gloas ExecutionPayload (beacon-APIs types/gloas/execution_payload.yaml:
    // the pre-Gloas fields plus the two the fork adds, block_access_list as raw
    // RLP and slot_number as a decimal Uint64).
    const auto envelope_payload = [&](const evmc::bytes32& block_hash) {
        return json{{"parent_hash", hex32s(zero)},
                    {"fee_recipient", "0x0000000000000000000000000000000000000000"},
                    {"state_root", hex32s(zero)},
                    {"receipts_root", hex32s(zero)},
                    {"logs_bloom", "0x" + std::string(512, '0')},
                    {"prev_randao", hex32s(zero)},
                    {"block_number", "1"},
                    {"gas_limit", "36000000"},
                    {"gas_used", "21000"},
                    {"timestamp", "12"},
                    {"extra_data", "0x"},
                    {"base_fee_per_gas", "7"},
                    {"block_hash", hex32s(block_hash)},
                    {"transactions", json::array()},
                    {"withdrawals", json::array()},
                    {"blob_gas_used", "0"},
                    {"excess_blob_gas", "0"},
                    {"block_access_list", "0xc0"},
                    {"slot_number", "100"}};
    };

    // The five execution-request lists, mainnet-shaped (types/gloas/
    // execution_requests.yaml: the three Prague ones plus EIP-8282's
    // builder_deposits and builder_exits). The commitments below are computed
    // independently of this code (eval/qwen/N2/genreq.py), so the request a
    // builder deposit is NOT a deposit request is pinned, not assumed.
    const auto execution_requests = [] {
        const std::string pk1 = "0x8b" + std::string(94, '0');
        const std::string pk2 = "0x91" + std::string(94, '0');
        const std::string bpk = "0xaf" + std::string(94, '0');
        const std::string wc = "0x0100cafe" + std::string(56, '0');
        const std::string bwc = "0x0100beef" + std::string(56, '0');
        const std::string s_ = "0xaa" + std::string(190, '0');
        const std::string bs_ = "0xbb" + std::string(190, '0');
        const std::string addr = "0x11" + std::string(38, '0');
        const std::string baddr = "0x22" + std::string(38, '0');
        // Each request spelled as its own json: a one-element json::array of an
        // inline object is ambiguous in this library (the object's fields read as
        // the array's elements), and a fixture that silently lost its fields
        // would commit to nothing.
        const json dep1{{"pubkey", pk1},
                        {"withdrawal_credentials", wc},
                        {"amount", "3200000000"},
                        {"signature", s_},
                        {"index", "7"}};
        const json dep2{{"pubkey", pk2},
                        {"withdrawal_credentials", wc},
                        {"amount", "1000000000"},
                        {"signature", s_},
                        {"index", "8"}};
        const json wdw{{"source_address", addr},
                       {"validator_pubkey", pk1},
                       {"amount", "1000000000"}};
        const json con{{"source_address", baddr},
                       {"source_pubkey", pk1},
                       {"target_pubkey", pk2}};
        const json bdep{{"pubkey", bpk},
                        {"withdrawal_credentials", bwc},
                        {"amount", "1500000000"},
                        {"signature", bs_}};
        const json bexi{{"source_address", baddr}, {"pubkey", bpk}};
        json er;
        er["deposits"] = json::array({dep1, dep2});
        er["withdrawals"] = json::array({wdw});
        er["consolidations"] = json::array({con});
        er["builder_deposits"] = json::array({bdep});
        er["builder_exits"] = json::array({bexi});
        return er;
    }();
    // sha256 over request_type ++ ssz(list) for the five lists, in the order
    // gloas/beacon-chain.md's get_execution_requests_list puts them.
    const std::string k_requests_hash =
        "0xb9918efa32446ec58a35b304e0697295577ccfc450d7d19dd973195eb09c3f45";
    // The same five lists with a deposit index appended to the builder deposit
    // (DepositRequest's five-field shape used where BuilderDepositRequest's four
    // belong), and the same three Prague lists alone: both negative controls, so
    // the value above is not one the code could produce by ignoring the new lists
    // or by reading them with the wrong layout.
    const std::string k_with_an_index =
        "0x17f7524a01560260e4a7e0194a0cd8c86ea8d210cf5766ae1f53edfc6fa94950";
    const std::string k_three_lists_only =
        "0x34b52245ad467d563b945c76e8a28e51582027cfdec683e5a69c7deda1bc9422";

    const auto envelope_json = [&](const evmc::bytes32& env_root, const evmc::bytes32& env_parent,
                                   const json& payload, const json& requests) {
        return json{{"version", "gloas"},
                    {"execution_optimistic", false},
                    {"finalized", false},
                    {"data",
                     {{"message",
                       {{"payload", payload},
                        {"execution_requests", requests},
                        {"builder_index", "3"},
                        {"beacon_block_root", hex32s(env_root)},
                        {"parent_beacon_block_root", hex32s(env_parent)}}},
                      {"signature", sig}}}}
            .dump();
    };

    ServerConfig sc{};
    sc.port = 0;
    sc.workers = 2;
    std::map<std::string, std::string> blocks, envelopes;
    int envelope_status = 200;
    size_t envelope_requests = 0;
    HttpServer server{sc, [](std::string_view) { return std::string{"{}"}; }};
    server.set_get_handler([&](std::string_view target) -> std::optional<GetReply> {
        const std::string bp = "/eth/v2/beacon/blocks/", ep = "/eth/v1/beacon/execution_payload_envelopes/";
        if (target.starts_with(bp)) {
            const auto it = blocks.find(std::string{target.substr(bp.size())});
            if (it == blocks.end()) return std::nullopt;
            return GetReply{"application/json", it->second};
        }
        if (target.starts_with(ep)) {
            ++envelope_requests;
            if (envelope_status != 200) return GetReply{"application/json", "{}", envelope_status};
            const auto it = envelopes.find(std::string{target.substr(ep.size())});
            if (it == envelopes.end()) return std::nullopt;  // the handler's nullopt is a 404
            return GetReply{"application/json", it->second};
        }
        return std::nullopt;
    });
    REQUIRE(server.start().has_value());

    HttpClient::Options ho{};
    ho.port = server.port();
    ho.io_timeout_s = 10;
    ClFetch cl{ho};

    const auto serve = [&](const std::string& id, const json& payload, const json& requests,
                           const evmc::bytes32& env_root, const evmc::bytes32& env_parent,
                           const std::optional<std::string>& bid_hash = std::nullopt) {
        // The block bids the payload its envelope carries, unless the case says
        // otherwise: the bid is what the envelope's payload is bound to, so an
        // honest fixture bids the hash of the payload it then serves.
        blocks[id] = block_json("100", parent_root, bid_hash.value_or(payload.value("block_hash", "")));
        envelopes[id] = envelope_json(env_root, env_parent, payload, requests);
    };

    // The block and its envelope, both asked for by the same id: the payload
    // arrives mapped into the shape the catch-up already feeds payload_to_block.
    const auto first_hash = root_of(0x55);
    serve("head", envelope_payload(first_hash), execution_requests, block_root, parent_root);
    const auto head = cl.head_payload();
    REQUIRE(head.has_value());
    REQUIRE(head->has_value());
    CHECK(envelope_requests == 1);
    CHECK(cl.last_status() == 200);
    {
        const json shaped = json::parse((*head)->engine_json);
        CHECK(shaped["blockNumber"] == "0x1");        // decimal -> QUANTITY hex, as before
        CHECK(shaped["gasUsed"] == "0x5208");
        CHECK(shaped["baseFeePerGas"] == "0x07");  // dec_to_hex256, as always, is the shortest big-endian hex
        CHECK(shaped["blockAccessList"] == "0xc0");   // Amsterdam's fields ride it
        CHECK(shaped["slotNumber"] == "0x64");
        CHECK(shaped["blobGasUsed"] == "0x0");
        CHECK_FALSE(shaped.contains("execution_requests"));  // the payload only, never the envelope
        CHECK((*head)->number == 1);
        CHECK((*head)->slot == 100);                  // the slot is the block's, not the payload's field
        CHECK((*head)->parent_hash == zero);
        CHECK((*head)->block_hash == first_hash);
        CHECK((*head)->parent_beacon_block_root == parent_root);
        REQUIRE((*head)->requests_hash.has_value());
        CHECK(hex32s(*(*head)->requests_hash) == k_requests_hash);
        CHECK(hex32s(*(*head)->requests_hash) != k_three_lists_only);  // the builder lists count
        CHECK(hex32s(*(*head)->requests_hash) != k_with_an_index);     // and count with four fields

        // The shape the catch-up rebuilds from, at Amsterdam's payload version.
        evmc::bytes32 claimed{};
        bool hash_ok = false;
        auto blk = payload_to_block((*head)->engine_json, (*head)->parent_beacon_block_root,
                                    (*head)->requests_hash, claimed, nullptr, nullptr, &hash_ok,
                                    nullptr, /*version=*/5);
        REQUIRE(blk.has_value());
        REQUIRE(blk->header.slot_number.has_value());
        CHECK(*blk->header.slot_number == 100);
        REQUIRE(blk->header.block_access_list_hash.has_value());
        CHECK(*blk->header.block_access_list_hash ==
              std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::Bytes{0xc0})));
        CHECK_FALSE(hash_ok);  // the block_hash served here is arbitrary, so the verdict is no
    }

    // Serve the envelope with the block_hash that does commit to what the rebuild
    // built: the catch-up's go / no-go on executing the block.
    {
        evmc::bytes32 claimed{};
        bool pre_ok = false;
        const auto first = payload_to_block(json::parse((*head)->engine_json),
                                            (*head)->parent_beacon_block_root,
                                            (*head)->requests_hash, claimed, nullptr, nullptr,
                                            &pre_ok, nullptr, /*version=*/5);
        REQUIRE(first.has_value());
        CHECK_FALSE(pre_ok);
        serve("head", envelope_payload(first->header.hash()), execution_requests, block_root,
              parent_root);
        const auto again = cl.head_payload();
        REQUIRE(again.has_value());
        REQUIRE(again->has_value());
        evmc::bytes32 claimed2{};
        bool hash_ok = false;
        const auto blk2 = payload_to_block((*again)->engine_json, (*again)->parent_beacon_block_root,
                                           (*again)->requests_hash, claimed2, nullptr, nullptr,
                                           &hash_ok, nullptr, /*version=*/5);
        REQUIRE(blk2.has_value());
        CHECK(hash_ok);
        CHECK(blk2->header.hash() == claimed2);
    }

    // The envelope the CL does not have: the builder never revealed, so the slot
    // has no execution payload. That is the empty-slot answer -- not an error,
    // and the caller steps over it -- and it is only available because the block
    // itself answered 200 above: the beacon block exists, the payload does not.
    envelopes.clear();
    const auto unrevealed = cl.head_payload();
    REQUIRE(unrevealed.has_value());
    CHECK_FALSE(unrevealed->has_value());

    // The CL refusing the envelope request is not that, and must never be read as
    // an empty slot: 500 is this stack's "I cannot rebuild this payload", and an
    // empty-slot answer there walks the probe budget out one slot at a time and
    // then reports being at the chain head.
    serve("head", envelope_payload(first_hash), execution_requests, block_root, parent_root);
    envelope_status = 500;
    const auto refused = cl.head_payload();
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == Error::kUpstream);
    CHECK(cl.last_status() == 500);
    envelope_status = 200;

    // An envelope for a different block is the CL's answers not adding up, and
    // not an empty slot: its parent root is the check that always holds, because
    // it has to be the block's own parent_root.
    serve("head", envelope_payload(first_hash), execution_requests, block_root, other_root);
    const auto wrong_parent = cl.head_payload();
    REQUIRE_FALSE(wrong_parent.has_value());
    CHECK(wrong_parent.error() == Error::kUpstream);

    // The payload also has to be the one this block's BID committed to. The two
    // roots pin the envelope to this position in the chain, and asked by root to
    // this block as well -- but a by-slot or by-head query never sees the
    // envelope's beacon_block_root, so ANOTHER payload for the same parent
    // passes both of them and is taken for this block's. The bid is what binds
    // them: the beacon chain treats the bid's hash as the execution head it
    // adopted (apply_parent_execution_payload ends with
    // `state.latest_block_hash = parent_bid.block_hash`, and
    // process_execution_payload_bid asserts the bid before that), so a payload
    // that is not the one bid is not the block the chain adopted, whatever its
    // own blockHash commits to. block_hash is a required field of the bid
    // (beacon-APIs types/gloas/execution_payload_bid.yaml).
    //
    // The envelope below is one the roots accept -- same parent, same beacon
    // block, and asked by head, where the beacon_block_root check does not run
    // -- and only its payload is somebody else's.
    serve("head", envelope_payload(root_of(0x66)), execution_requests, block_root, parent_root,
          hex32s(first_hash));
    const auto wrong_bid = cl.head_payload();
    REQUIRE_FALSE(wrong_bid.has_value());
    CHECK(wrong_bid.error() == Error::kUpstream);

    // A Gloas block whose body carries no bid is the CL's answer not parsing,
    // not a slot with nothing revealed: the bid is a required field of the body
    // (BeaconBlockBody, gloas/beacon-chain.md), and with no bid there is nothing
    // for any payload to be bound to.
    blocks["head"] = block_json("100", parent_root, hex32s(first_hash), /*with_bid=*/false);
    envelopes["head"] = envelope_json(block_root, parent_root, envelope_payload(first_hash), execution_requests);
    const auto no_bid = cl.head_payload();
    REQUIRE_FALSE(no_bid.has_value());
    CHECK(no_bid.error() == Error::kUpstream);

    // An envelope with no execution_requests is not an envelope: the field is
    // required (types/gloas/execution_payload_envelope.yaml), and the header's
    // requestsHash commits to those lists, so a payload taken without them could
    // not be rebuilt with the right header.
    serve("head", envelope_payload(first_hash), execution_requests, block_root, parent_root);
    {
        json doc = json::parse(envelope_json(block_root, parent_root, envelope_payload(first_hash),
                                             execution_requests));
        doc["data"]["message"].erase("execution_requests");
        envelopes["head"] = doc.dump();
    }
    const auto no_requests = cl.head_payload();
    REQUIRE_FALSE(no_requests.has_value());
    CHECK(no_requests.error() == Error::kUpstream);

    // By root: the root is both the block_id and the root the envelope's
    // beacon_block_root has to be. Asked by slot or head, no root for this block
    // is known, so only the parent root is checkable -- which is why the same
    // envelope with the wrong beacon_block_root passes there and fails here.
    const std::string root_id = hex32s(block_root);
    serve(root_id, envelope_payload(first_hash), execution_requests, block_root, parent_root);
    const auto by_root = cl.payload_by_root(block_root);
    REQUIRE(by_root.has_value());
    REQUIRE(by_root->has_value());
    CHECK((*by_root)->slot == 100);
    CHECK((*by_root)->requests_hash.has_value());
    serve(root_id, envelope_payload(first_hash), execution_requests, other_root, parent_root);
    const auto wrong_root = cl.payload_by_root(block_root);
    REQUIRE_FALSE(wrong_root.has_value());
    CHECK(wrong_root.error() == Error::kUpstream);
    serve("100", envelope_payload(first_hash), execution_requests, other_root, parent_root);
    const auto by_slot = cl.payload_at_slot(100);
    REQUIRE(by_slot.has_value());
    REQUIRE(by_slot->has_value());

    // And what the catch-up says when a Gloas block answers nothing usable: the
    // loop no longer refuses the fork it now reads (there is no "not supported
    // yet" line left to print), and an unrevealed head is the CL's answer not
    // locating the block, which is the failure it reports.
    blocks.clear();
    envelopes.clear();
    blocks["head"] = block_json("100", parent_root, hex32s(root_of(0x44)));
    {
        Rig node{"cl_gloas_env", 8, false};
        Harness h;
        ClCatchup cc{cl, *node.engine, *node.db, h.options()};
        for (int i = 0; i < 5 && h.err.empty(); ++i) (void)cc.step();
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("not supported yet") == std::string::npos);
        CHECK(h.err[0].find("the slot of block") != std::string::npos);
        // It names the request that 404ed, and not the block's own answer. The
        // block answered: "its blocks do not add up" would tell the operator to
        // distrust a CL that is serving exactly what the spec has it serve -- the
        // 404 is either the builder never revealing, or this CL having no
        // envelope route at all, and those two read the same for one slot.
        CHECK(h.err[0].find("execution payload envelope") != std::string::npos);
        CHECK(h.err[0].find("gloas") != std::string::npos);  // the label ITS response carried
        CHECK(h.err[0].find("do not add up") == std::string::npos);
    }
    server.stop();
}

// The version label is not the fetch's decision: the body's execution_payload
// is. The beacon-API's version field names the fork family (the spec's enum is
// phase0..gloas; a BPO-era block is served as "fulu", its fork family), so a
// refusal keyed on the label would misfire on every name the pre-Gloas list
// does not carry -- a future fork, a CL that labels its BPO forks differently --
// and on the chains that never merged: a phase0/altair body has no execution
// payload by design, and was getting the Gloas diagnosis (a retry-forever
// refusal) instead of the empty-slot answer.
// The body decides: a body carrying an execution payload is fetched whatever
// the label; a body without one is the empty-slot answer on phase0/altair, the
// CL's malformed answer on a merged pre-Gloas fork, and a payload envelope
// asked for on anything else (a Gloas+ body, whose payload rides it).
TEST_CASE("ClFetch fetches the body's payload whatever the version label says",
          "[node][clcatchup][http]") {
    const auto z32 = [] { evmc::bytes32 h{}; return h; }();
    const auto hex32s = [](const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
    };
    // A beacon block response with the label `version`, carrying an execution
    // payload iff with_payload (the ExecutionPayload itself, from beacon-APIs
    // types/gloas/execution_payload.yaml, inside a pre-Gloas block; the
    // Amsterdam keys ride it when amst_fields).
    const auto beacon = [&](const char* version, bool with_payload, bool amst_fields) {
        json payload{{"parent_hash", hex32s(z32)},
                     {"fee_recipient", "0x0000000000000000000000000000000000000000"},
                     {"state_root", hex32s(z32)},
                     {"receipts_root", hex32s(z32)},
                     {"logs_bloom", "0x" + std::string(512, '0')},
                     {"prev_randao", hex32s(z32)},
                     {"block_number", "1"},
                     {"gas_limit", "30000000"},
                     {"gas_used", "0"},
                     {"timestamp", "12"},
                     {"extra_data", "0x"},
                     {"base_fee_per_gas", "7"},
                     {"block_hash", hex32s(std::bit_cast<evmc::bytes32>(
                                        silkworm::Hash{silkworm::Bytes(32, 0x11)}))},
                     {"transactions", json::array()},
                     {"withdrawals", json::array()},
                     {"blob_gas_used", "0"},
                     {"excess_blob_gas", "0"}};
        if (amst_fields) {
            payload["block_access_list"] = "0xc0";
            payload["slot_number"] = "7";
        }
        json body = json::object();
        if (with_payload) body["execution_payload"] = std::move(payload);
        return json{{"version", version},
                    {"data", {{"message", {{"slot", "100"},
                                           {"parent_root", hex32s(z32)},
                                           {"body", std::move(body)}}}}}}
            .dump();
    };

    ServerConfig sc{};
    sc.port = 0;
    sc.workers = 2;
    std::map<std::string, std::string> by_id;
    HttpServer server{sc, [](std::string_view) { return std::string{"{}"}; }};
    server.set_get_handler([&](std::string_view target) -> std::optional<GetReply> {
        const std::string prefix = "/eth/v2/beacon/blocks/";
        if (!target.starts_with(prefix)) return std::nullopt;
        const auto it = by_id.find(std::string{target.substr(prefix.size())});
        if (it == by_id.end()) return std::nullopt;
        return GetReply{"application/json", it->second};
    });
    REQUIRE(server.start().has_value());

    HttpClient::Options ho{};
    ho.port = server.port();
    ho.io_timeout_s = 10;
    ClFetch cl{ho};

    // A label outside the pre-Gloas list, over a body that carries the
    // payload: fetched, mapped end to end -- whatever the label names. The
    // payload is the mainnet-shaped one (a BPO-era block: blob fields, no
    // Amsterdam keys), so the absent keys stay absent through the mapping.
    for (const char* label : {"bpo1", "bpo2", "fulu", "a_fork_after_gloas"}) {
        by_id["head"] = beacon(label, /*with_payload=*/true, /*amst_fields=*/false);
        auto got = cl.head_payload();
        CAPTURE(label);
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        const json shaped = json::parse((*got)->engine_json);
        CHECK(shaped["parentHash"] == hex32s(z32));
        CHECK(shaped["blobGasUsed"] == "0x0");
        CHECK(shaped["excessBlobGas"] == "0x0");
        CHECK_FALSE(shaped.contains("blockAccessList"));
        CHECK_FALSE(shaped.contains("slotNumber"));
    }

    // A body without the execution payload: the answer is the body's fork, not
    // the refusal.
    by_id["head"] = beacon("phase0", /*with_payload=*/false, /*amst_fields=*/false);
    auto got = cl.head_payload();
    REQUIRE(got.has_value());
    CHECK_FALSE(got->has_value());  // no payload to give: the empty-slot answer

    by_id["head"] = beacon("altair", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE(got.has_value());
    CHECK_FALSE(got->has_value());

    // A merged pre-Gloas body without its payload is the CL's malformed
    // answer, not an empty slot and not a Gloas block.
    by_id["head"] = beacon("capella", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE_FALSE(got.has_value());
    CHECK(got.error() == Error::kUpstream);

    // A real Gloas+ body (no payload in the body): the payload envelope is asked
    // for next. This server has no envelope route, and its 404 is the builder not
    // revealing -- the empty slot, not a refusal.
    by_id["head"] = beacon("gloas", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE(got.has_value());
    CHECK_FALSE(got->has_value());

    // A label outside both lists, over a body with no payload: also the envelope,
    // and the same answer from the same missing route.
    by_id["head"] = beacon("a_fork_after_gloas", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE(got.has_value());
    CHECK_FALSE(got->has_value());

    // bpo1 and bpo2 are in the pre-Gloas list now, so a BPO-era body that arrives
    // without its payload keeps the answer it always gave: the CL's answer not
    // adding up, and no envelope asked for (that fork's payload is in the body, so
    // there is nothing else to ask). List membership decides only this: with a
    // payload in the body the label is not read at all.
    for (const char* label : {"bpo1", "bpo2"}) {
        by_id["head"] = beacon(label, /*with_payload=*/false, /*amst_fields=*/false);
        auto bodiless = cl.head_payload();
        CAPTURE(label);
        REQUIRE_FALSE(bodiless.has_value());
        CHECK(bodiless.error() == Error::kUpstream);
        CHECK_FALSE(cl.last_answer().on_envelope);  // 500-worthy as it is, this was the BLOCK's answer
        CHECK(cl.last_answer().version == label);
    }

    // Which request a status belongs to, since one status now covers two of
    // them: the block answered 200 as a "gloas" block and the envelope route 404d
    // on it. A failure line that cannot tell the two apart tells the operator to
    // distrust a CL that answered both requests exactly as the spec has it.
    by_id["head"] = beacon("gloas", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE(got.has_value());
    CHECK_FALSE(got->has_value());
    CHECK(cl.last_answer().on_envelope);
    CHECK(cl.last_answer().version == "gloas");

    // The step-over ask, on the same shapes. A Gloas+ body with no payload gives
    // the block's own parent_root: the slot is empty of execution, not of chain,
    // and a caller walking back needs the place, not the payload. A body that
    // carries its payload is not a slot to step over (its payload is what was
    // wanted), and neither is a pre-Gloas body missing one -- that fork's payload
    // lives in the body, so a pre-Gloas CL's answers keep exactly the meaning
    // they had, including the "pruned, or not on its chain" line the walk gives
    // when nothing answers the step-over either.
    const auto serve_as = [&](const evmc::bytes32& root, const char* label, bool with_payload,
                              const std::optional<evmc::bytes32>& parent) {
        json doc = json::parse(beacon(label, with_payload, /*amst_fields=*/false));
        if (parent) doc["data"]["message"]["parent_root"] = hex32s(*parent);
        by_id[hex32s(root)] = doc.dump();
        return root;
    };
    const evmc::bytes32 empty_slot_parent = word(0x33);
    auto over = cl.beacon_parent_root(serve_as(word(0x51), "gloas", /*with_payload=*/false, empty_slot_parent));
    REQUIRE(over.has_value());
    REQUIRE(over->has_value());
    CHECK(**over == empty_slot_parent);  // message.parent_root, which is what the walk steps to
    CHECK(cl.last_status() == 200);

    auto carried = cl.beacon_parent_root(serve_as(word(0x52), "gloas", /*with_payload=*/true, empty_slot_parent));
    REQUIRE(carried.has_value());
    CHECK_FALSE(carried->has_value());  // a block with a payload is not a slot to walk past

    auto old_fork = cl.beacon_parent_root(serve_as(word(0x53), "deneb", /*with_payload=*/false, empty_slot_parent));
    REQUIRE(old_fork.has_value());
    CHECK_FALSE(old_fork->has_value());  // a pre-Gloas body without its payload: not a step-over either

    auto gone = cl.beacon_parent_root(word(0x54));  // a root this CL has not got at all
    REQUIRE(gone.has_value());
    CHECK_FALSE(gone->has_value());
    CHECK(cl.last_status() == 404);
    CHECK_FALSE(cl.last_answer().on_envelope);

    server.stop();
}

// The step-over reads a payload-less slot's block once, not twice: the payload
// request that found it payload-less already carried its parent_root, so the
// walk's step-over (beacon_parent_root) answers from that and asks no more. What
// it must not do is answer from a block it did not just read.
TEST_CASE("ClFetch steps over a payload-less Gloas slot on one block request", "[node][clcatchup][http]") {
    const auto hex32s = [](const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
    };
    const evmc::bytes32 root_a = word(0x61), root_b = word(0x62), parent_a = word(0x71), parent_b = word(0x72);
    const auto block_of = [&](const evmc::bytes32& parent) {
        return json{{"version", "gloas"},
                    {"data", {{"message", {{"slot", "100"},
                                           {"parent_root", hex32s(parent)},
                                           {"body", json::object()}}}}}}
            .dump();
    };
    std::map<std::string, std::string> by_id{{hex32s(root_a), block_of(parent_a)}, {hex32s(root_b), block_of(parent_b)}};
    std::atomic<int> block_requests{0};
    std::atomic<int> envelope_requests{0};

    ServerConfig sc{};
    sc.port = 0;
    sc.workers = 2;
    HttpServer server{sc, [](std::string_view) { return std::string{"{}"}; }};
    server.set_get_handler([&](std::string_view target) -> std::optional<GetReply> {
        const std::string prefix = "/eth/v2/beacon/blocks/";
        if (target.starts_with("/eth/v1/beacon/execution_payload_envelopes/")) {
            ++envelope_requests;  // never revealed: not served, so 404
            return std::nullopt;
        }
        if (!target.starts_with(prefix)) return std::nullopt;
        ++block_requests;
        const auto it = by_id.find(std::string{target.substr(prefix.size())});
        if (it == by_id.end()) return std::nullopt;
        return GetReply{"application/json", it->second};
    });
    REQUIRE(server.start().has_value());

    HttpClient::Options ho{};
    ho.port = server.port();
    ho.io_timeout_s = 10;
    ClFetch cl{ho};

    // The walk's pair of asks: one block request, one envelope request, and the step-over adds none.
    auto payload = cl.payload_by_root(root_a);
    REQUIRE(payload.has_value());
    CHECK_FALSE(payload->has_value());
    REQUIRE(block_requests == 1);
    REQUIRE(envelope_requests == 1);
    auto over = cl.beacon_parent_root(root_a);
    REQUIRE(over.has_value());
    REQUIRE(over->has_value());
    CHECK(**over == parent_a);
    CHECK(block_requests == 1);

    // It was used up: asking again is a request, and the answer is the same.
    over = cl.beacon_parent_root(root_a);
    REQUIRE(over.has_value());
    REQUIRE(over->has_value());
    CHECK(**over == parent_a);
    CHECK(block_requests == 2);

    // Another root than the one just read is never answered from it.
    payload = cl.payload_by_root(root_a);
    REQUIRE(payload.has_value());
    CHECK(block_requests == 3);
    over = cl.beacon_parent_root(root_b);
    REQUIRE(over.has_value());
    REQUIRE(over->has_value());
    CHECK(**over == parent_b);
    CHECK(block_requests == 4);

    // A later fetch drops it: root_a's payload was last asked for before root_b's.
    payload = cl.payload_by_root(root_a);
    REQUIRE(payload.has_value());
    payload = cl.payload_by_root(root_b);
    REQUIRE(payload.has_value());
    CHECK(block_requests == 6);
    over = cl.beacon_parent_root(root_a);
    REQUIRE(over.has_value());
    REQUIRE(over->has_value());
    CHECK(**over == parent_a);
    CHECK(block_requests == 7);

    // By slot no root is known to keep it for, so nothing is kept.
    by_id["100"] = block_of(parent_a);
    payload = cl.payload_at_slot(100);
    REQUIRE(payload.has_value());
    CHECK_FALSE(payload->has_value());
    CHECK(block_requests == 8);
    over = cl.beacon_parent_root(root_a);
    REQUIRE(over.has_value());
    CHECK(block_requests == 9);

    // A message with a parent_root and no body at all is no slot to step over, answered or not from what was read: the
    // payload request finds nothing (no payload, and the envelope 404s) and the step-over says nullopt, as it does when
    // it asks for the block itself.
    const evmc::bytes32 root_c = word(0x63);
    by_id[hex32s(root_c)] = json{{"version", "gloas"},
                                 {"data", {{"message", {{"slot", "100"}, {"parent_root", hex32s(word(0x73))}}}}}}
                                .dump();
    payload = cl.payload_by_root(root_c);
    REQUIRE(payload.has_value());
    CHECK_FALSE(payload->has_value());
    over = cl.beacon_parent_root(root_c);
    REQUIRE(over.has_value());
    CHECK_FALSE(over->has_value());
    CHECK(block_requests == 11);  // the payload ask's block request and the step-over's own: nothing was cached

    server.stop();
}

TEST_CASE("cl-catchup: a loop parked on an idle CL lands the batch, so a forkchoice inside it is answered",
          "[node][clcatchup][batch]") {
    // The batch has no idle trigger: the append trigger and the byte bound both need another block,
    // and the flush thread wakes on neither. A catch-up that ends below the cap therefore leaves the
    // batch pending forever -- and since the request handlers stopped landing it for the asking
    // (engine_api.cpp: a payload or forkchoiceUpdated below our head is answered from the DATABASE,
    // where a block the batch holds is simply not found), a CL that restarts onto a head inside the
    // batch is answered SYNCING by a node that will never land it. The park is what ends this: the
    // loop lands on the way to any sleep of a second or more (cl_catchup.cpp run()); before the fix
    // the parked loop only slept.
    const auto common = common_chain();                                            // blocks 2, 3, 4
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 3, 200)});          // blocks 5, 6
    Rig node{"cl_idle_land", 8, false, 0, false, /*catchup_commit_batch=*/4};
    feed(node, common);  // through newPayload: per-block commits, so the database is at 4
    REQUIRE(node.db_head() == 4);
    FakeCl cl;
    cl.add(a[0], 105);
    cl.add(a[1], 106);
    Harness h;
    auto o = h.options();
    o.batch_commit = true;  // --catchup-commit-batch: what the loop executes joins the batch
    ClCatchup cc{cl, *node.engine, *node.db, o};
    REQUIRE(cc.step().executed);  // block 5
    REQUIRE(cc.step().executed);  // block 6
    // 2 blocks pending under a cap of 4: nothing armed, nothing can land, and the head (6) is the
    // overlay's. The state at the park is exact -- no pause hook, no timing (and no byte bound:
    // three test blocks are nowhere near one, armed or not).
    REQUIRE(node.pipe->batch_pending_blocks() == 2);
    REQUIRE(node.head().number == 6);
    REQUIRE(node.db_head() == 4);  // the CL asking now would be answered from here
    // Past the CL's head: the loop goes idle, and on the way into that 4 s park it lands what it
    // holds. One pass of the real loop, stopped before it sleeps.
    park_once(cc);
    INFO("park err lines: " << (h.err.empty() ? std::string{"none"} : h.err.back()));
    CHECK(Harness::with(h.err, "nothing past our head") == 1);  // the step parked on being idle
    // The landing ARMS the drain and returns: the batch's own thread lands it (waiting for it here
    // would hold EngineApi::mu_ across the backlog -- EngineApi::arm_batch_landing).
    CHECK(wait_until([&] { return node.db_head() == 6; }));
    CHECK(node.pipe->batch_pending_blocks() == 0);
    // The CL restarts onto block 5, which the batch held: answered, not parked.
    const auto f = node.fcu(a[0].header.hash());
    INFO("fcu inside the batch -> " << f.dump());
    CHECK(f["status"] == "VALID");  // FAILS before the fix: SYNCING (block 5 was in no database)
    // The idle line itself is rate-limited chatter on the err stream (report() puts "idle" there);
    // what must be absent is the landing's own complaint.
    CHECK(Harness::with(h.err, "would not land") == 0);
}

TEST_CASE("cl-catchup: after a park landed the batch, a side payload on a block inside it is ACCEPTED",
          "[node][clcatchup][batch]") {
    // The same stall one step further: a side payload whose parent is a block the batch holds. The
    // side-payload answer reads the database and the kept chains (side_payload_nolock), so with the
    // parent only in the overlay it is "parent unknown" -> SYNCING, payload kept, retried forever
    // while the catch-up sits parked. Once the park has landed the batch, the parent is canonical and
    // the answer is ACCEPTED (a payload that does not extend our head is never executed by newPayload).
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 3, 200)});  // 5, 6
    const auto sibs = build_branch(cat(common, {a[0]}), {pay(7, 9, 50)});   // block 6 on 5, a sibling
    Rig node{"cl_idle_side", 8, false, 0, false, /*catchup_commit_batch=*/4};
    feed(node, common);
    FakeCl cl;
    cl.add(a[0], 105);
    cl.add(a[1], 106);
    Harness h;
    auto o = h.options();
    o.batch_commit = true;
    ClCatchup cc{cl, *node.engine, *node.db, o};
    for (int i = 0; i < 4 && node.head().number < 6; ++i) (void)cc.step();
    REQUIRE(node.head().number == 6);
    REQUIRE(node.pipe->batch_pending_blocks() == 2);  // nothing armed: 2 < the cap
    REQUIRE(node.db_head() == 4);
    const auto p_before = node.np(sibs[0]);
    INFO("side payload, batch pending -> " << p_before.dump());
    CHECK(p_before["status"] == "SYNCING");  // the parent is held nowhere the answer can read
    park_once(cc);                            // the park lands it, on the batch's own thread
    REQUIRE(wait_until([&] { return node.db_head() == 6; }));
    const auto p = node.np(sibs[0]);
    INFO("side payload, after the park's landing -> " << p.dump());
    CHECK(p["status"] == "ACCEPTED");
    CHECK(node.head().number == 6);  // a side payload does not choose the chain
}

TEST_CASE("cl-catchup: a loop parked on a failing CL lands the batch too, not only an idle one",
          "[node][clcatchup][batch]") {
    // The half the idle step never covered: the loop parks because the beacon API is failing, and the
    // engine API is perfectly alive to answer a forkchoiceUpdated that names a block inside the batch.
    // A CL down for 2 s, a blinded block for up to 2 minutes, a Gloas refusal FOREVER (a node on a
    // Gloas chain sat on its batch and answered SYNCING for it indefinitely), a CL whose answers do not
    // agree -- every one of those parks took the same route, so the landing lives in run(), where all
    // of them pass, and not in the idle branch. The CL failing is what the CL being past its head is
    // to the previous case: same shape, different reason.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 3, 200)});  // blocks 5, 6
    Rig node{"cl_park_clfail", 8, false, 0, false, /*catchup_commit_batch=*/4};
    feed(node, common);
    REQUIRE(node.db_head() == 4);
    FakeCl cl;
    cl.add(a[0], 105);
    cl.add(a[1], 106);
    Harness h;
    auto o = h.options();
    o.batch_commit = true;
    ClCatchup cc{cl, *node.engine, *node.db, o};
    REQUIRE(cc.step().executed);  // block 5
    REQUIRE(cc.step().executed);  // block 6
    REQUIRE(node.pipe->batch_pending_blocks() == 2);
    REQUIRE(node.db_head() == 4);
    cl.down = true;  // the CL stops answering: the step fails and parks the loop for 2 s
    park_once(cc);
    INFO("park err lines: " << (h.err.empty() ? std::string{"none"} : h.err.back()));
    CHECK(Harness::with(h.err, "not answering") == 1);  // the step parked on the CL, not on being idle
    CHECK(wait_until([&] { return node.db_head() == 6; }));  // FAILS before the fix: it stays 4
    const auto f = node.fcu(a[0].header.hash());
    INFO("fcu inside the batch, parked on a down CL -> " << f.dump());
    CHECK(f["status"] == "VALID");  // FAILS before the fix: SYNCING, for as long as the park lasts
    CHECK(Harness::with(h.err, "would not land") == 0);
}

TEST_CASE("cl-catchup: a batch whose flush failed is reaped by the park, not left standing forever",
          "[node][clcatchup][batch]") {
    // Arming alone would trade one stall for another here: a flush that fails sets its error and the
    // thread that failed it sleeps until someone takes it, and the taker is normally the next block's
    // start -- which a parked loop never has. Left standing, the pending stays pending (and unservable)
    // forever. The park therefore reaps what it finds: the batch is abandoned, the head goes back to
    // the database's and the catch-up re-executes from it. Before the fix this worked only in the
    // idle branch, through the waiting flush; a park on a failing CL left the error standing.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 3, 200)});  // blocks 5, 6
    Rig node{"cl_park_fail", 8, false, 0, false, /*catchup_commit_batch=*/4};
    feed(node, common);
    FakeCl cl;
    cl.add(a[0], 105);
    cl.add(a[1], 106);
    Harness h;
    auto o = h.options();
    o.batch_commit = true;
    ClCatchup cc{cl, *node.engine, *node.db, o};
    REQUIRE(cc.step().executed);
    REQUIRE(cc.step().executed);
    REQUIRE(node.pipe->batch_pending_blocks() == 2);
    REQUIRE(node.head().number == 6);  // the overlay's head: 6, which the database does not hold
    node.pipe->batch_fail_flush_for_test(Error::kDbIo);  // every chunk this drain takes will fail
    cl.down = true;
    // The first park arms the drain; the flush thread then fails on the doomed chunk and sleeps with
    // its error set, and a PARK is what reaps it. Park until it has been reaped (bounded) -- the loop
    // does this on its own every couple of seconds, and the fake CL parks it just as fast here. The
    // rate limiter says the line once per interval, so what matters is that it was said at all.
    for (int i = 0; i < 40 && node.head().number == 6; ++i) {
        park_once(cc);
        std::this_thread::sleep_for(50ms);
    }
    CHECK(Harness::with(h.err, "would not land") >= 1);
    INFO("park err lines: " << (h.err.empty() ? std::string{"none"} : h.err.back()));
    // And the batch is gone: nothing pending, the head the database's again, the blocks free to be
    // re-executed. A parked loop that only armed would leave all three of these as they were.
    CHECK(node.pipe->batch_pending_blocks() == 0);
    CHECK(node.head().number == 4);
    CHECK(node.db_head() == 4);
    node.pipe->batch_disarm_fail_for_test();
    cl.down = false;
    for (int i = 0; i < 6 && node.head().number < 6; ++i) (void)cc.step();
    CHECK(node.head().number == 6);  // the catch-up re-executed what the failed flush dropped
    CHECK(node.pipe->flush_batch().has_value());
    CHECK(node.db_head() == 6);
    const Reference ref{cat(common, a)};  // the same chain, block by block, no batching anywhere
    CHECK(node.state({addr(2), addr(3)}) == ref.node.state({addr(2), addr(3)}));
}

TEST_CASE("cl-catchup: the park's landing does not put the engine behind the backlog", "[node][clcatchup][batch]") {
    // What the batched catch-up costs the node when the parked loop LANDS it synchronously: the landing
    // takes EngineApi::mu_ and waits for the drain, so every newPayload and forkchoiceUpdated queues
    // behind the backlog's chunk commits -- 114-221 s of it for a 1024-block batch on bench2. The
    // backlog is held open here rather than made slow, so the two shapes differ by kind and not by
    // degree: a drain that cannot finish never releases a thread waiting for it, and never keeps a
    // thread that only armed it from going back to sleep. 5 s is the watchdog that makes the old shape
    // FAIL rather than hang; the hold is released whatever the verdict, so nothing is left blocked.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 3, 200)});  // blocks 5, 6: the batch
    const auto sibs = build_branch(cat(common, {a[0]}), {pay(7, 9, 50)});   // a sibling, on block 5
    Rig node{"cl_park_lock", 8, false, 0, false, /*catchup_commit_batch=*/4};
    feed(node, common);
    FakeCl cl;
    cl.add(a[0], 105);
    cl.add(a[1], 106);
    Harness h;
    auto o = h.options();
    o.batch_commit = true;
    ClCatchup cc{cl, *node.engine, *node.db, o};
    REQUIRE(cc.step().executed);  // block 5
    REQUIRE(cc.step().executed);  // block 6
    REQUIRE(node.pipe->batch_pending_blocks() == 2);
    REQUIRE(node.db_head() == 4);
    node.pipe->pause_batch_flush_for_test(true);  // the flush stops taking chunks; the drain cannot end
    std::atomic<bool> parked{false}, landing_returned{false};
    std::thread catcher{[&] {
        parked.store(true);
        park_once(cc);  // the idle park lands what the batch holds -- and then sleeps 4 s, which it never gets
        landing_returned.store(true);
    }};
    while (!parked.load()) std::this_thread::sleep_for(1ms);
    std::this_thread::sleep_for(300ms);  // long enough for a landing that means to hold mu_ to be holding it
    std::atomic<bool> answered{false};
    json reply;
    std::thread request{[&] {
        // newPayload of a block whose parent the batch holds. Called through handle() rather than
        // Rig::np, which ends in a REQUIRE: a REQUIRE does not belong on a worker thread.
        const auto r = node.call(new_payload_request(sibs[0]));
        reply = r.contains("result") ? r["result"] : json{};
        answered.store(true);
    }};
    const bool quick = wait_until([&] { return answered.load(); }, 5000);
    const bool returned_at_watchdog = landing_returned.load();  // as seen BEFORE the hold is released
    node.pipe->pause_batch_flush_for_test(false);
    if (request.joinable()) request.join();
    if (catcher.joinable()) catcher.join();
    INFO("answered within 5 s of the ask: " << (quick ? "yes" : "NO")
                                            << "; the landing had returned by then: "
                                            << (returned_at_watchdog ? "yes" : "no, it was inside the drain")
                                            << "; a landing that arms goes back to sleep, one that waits "
                                               "holds EngineApi::mu_ until the drain ends");
    CHECK(quick);  // FAILS before the fix: the request waits on mu_ for a drain that cannot end
    // Answered while the batch was still pending: the parent is unknown to the answer, so SYNCING with
    // the payload kept. On the old shape this reads ACCEPTED instead, and that is the same failure seen
    // twice -- the answer only arrived after the hold was released, by which time the waiting landing
    // had drained the batch and the parent had become canonical.
    CHECK(reply["status"] == "SYNCING");
    CHECK(wait_until([&] { return node.db_head() == 6; }));  // and the armed drain landed it unwatched
    CHECK(node.head().number == 6);
    CHECK(Harness::with(h.err, "would not land") == 0);
}
