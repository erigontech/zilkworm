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
        const auto it = roots.find(root);
        if (root_404.contains(root) || it == roots.end()) {
            status_ = 404;
            return std::optional<ClPayload>{};
        }
        status_ = 200;
        return std::optional<ClPayload>{it->second};
    }
    int last_status() const noexcept override { return status_; }
};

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
// payload envelope, an endpoint the catch-up does not fetch -- the next test),
// so what is served here is the ExecutionPayload itself, from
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

// A Gloas+ beacon block is refused, not read as an empty slot: its execution
// payload rides the payload envelope (/eth/v1/beacon/execution_payload_envelopes),
// an endpoint the catch-up does not fetch -- fetching it is its own task. The
// refusal is the Gloas-shaped body: no execution payload in it, over a label
// that is not a pre-Gloas fork name (or none at all) -- the body is the
// decision, the label only tells a pre-Gloas fork from one that is not. The
// CL's error line carries it, word for word what the fetch's refusal says.
TEST_CASE("ClFetch refuses a Gloas block with an explicit error", "[node][clcatchup][http]") {
    const auto z32 = [] { evmc::bytes32 h{}; return h; }();
    const auto hex32s = [](const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
    };
    const auto gloas_body = [&](bool with_version) {
        json body{{"slot", "100"}, {"parent_root", hex32s(z32)}};
        if (with_version) body["execution_payload"] = json::object();
        return json{{"version", "gloas"},
                    {"data", {{"message", {{"slot", "100"},
                                           {"parent_root", hex32s(z32)},
                                           {"body", std::move(body)}}}}}}
            .dump();
    };
    const auto bodiless = json{{"data",
                                {{"message", {{"slot", "100"}, {"parent_root", hex32s(z32)},
                                              {"body", json::object()}}}}}}
                             .dump();  // a version-less body without the execution payload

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

    // Every Gloas shape is the refusal -- a block that exists is never the
    // empty-slot nullopt, which would walk the probe budget out one slot at a
    // time and claim the chain head. The one body that does carry the payload
    // is not this answer whatever its label says: a "gloas" label over a body
    // payload is a contradiction a real CL cannot serve, and the synthetic
    // shape fails on its own empty payload (kUpstream), not on the label.
    by_id["head"] = gloas_body(/*with_version=*/true);
    auto refused = cl.head_payload();
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == Error::kUpstream);
    by_id["head"] = gloas_body(/*with_version=*/false);
    refused = cl.head_payload();
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == Error::kGloasNotSupported);
    by_id["head"] = bodiless;
    refused = cl.head_payload();
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == Error::kGloasNotSupported);

    // And the catch-up's own line names the refusal: the payload envelope, not
    // supported yet, with the slot it was reading.
    {
        Rig node{"cl_gloas", 8, false};
        Harness h;
        ClCatchup cc{cl, *node.engine, *node.db, h.options()};
        for (int i = 0; i < 5 && h.err.empty(); ++i) (void)cc.step();
        REQUIRE(h.err.size() == 1);
        CHECK(h.err[0].find("Gloas block 100: the execution payload is in the payload envelope "
                            "(/eth/v1/beacon/execution_payload_envelopes), not supported yet") !=
              std::string::npos);
    }
    server.stop();
}

// The version label is not the fetch's decision: the body's execution_payload
// is. The beacon-API's version field names the fork family (the spec's enum is
// phase0..gloas; a BPO-era block is served as "fulu", its fork family), so a
// refusal keyed on the label would misfire on every name the seven-entry
// pre-Gloas list does not carry -- a future pre-Gloas fork, a CL that labels
// its BPO forks differently -- and on the chains that never merged: a
// phase0/altair body has no execution payload by design, and was getting the
// Gloas diagnosis (a retry-forever refusal) instead of the empty-slot answer.
// The body decides: a body carrying an execution payload is fetched whatever
// the label; a body without one is the empty-slot answer on phase0/altair, the
// CL's malformed answer on a merged pre-Gloas fork, and the Gloas refusal only
// for a real Gloas+ body (its payload rides the payload envelope).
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
        CHECK(cl.last_gloas_slot() == 0);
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

    // A real Gloas+ body (no payload in the body, its slot named): the refusal,
    // and the slot rides with it.
    by_id["head"] = beacon("gloas", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE_FALSE(got.has_value());
    CHECK(got.error() == Error::kGloasNotSupported);
    CHECK(cl.last_gloas_slot() == 100);

    // And an answer that is not that refusal leaves no stale slot behind.
    by_id["head"] = beacon("phase0", /*with_payload=*/false, /*amst_fields=*/false);
    got = cl.head_payload();
    REQUIRE(got.has_value());
    CHECK(cl.last_gloas_slot() == 0);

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

TEST_CASE("cl-catchup: the parked loop's landing does not put the engine behind the backlog",
          "[node][clcatchup][batch]") {
    // The cost of landing it the obvious way: EngineApi::flush_batch takes mu_ and waits for the whole
    // drain, so a parked catch-up held the engine's lock for every chunk commit of the backlog --
    // 114-221 s of it for a 1024-block batch on bench2 -- while every newPayload and
    // forkchoiceUpdated queued behind. Here the backlog cannot finish at all (the flush is held), so
    // the two shapes differ absolutely: arming answers the request in milliseconds, waiting never
    // answers it. The watchdog bounds the wait so the case FAILS before the fix instead of hanging,
    // and the pause is released whatever the verdict -- nothing here may be left blocked.
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 3, 200)});         // blocks 5, 6
    const auto sibs = build_branch(cat(common, {a[0]}), {pay(7, 9, 50)});          // a sibling on 5
    Rig node{"cl_park_lock", 8, false, 0, false, /*catchup_commit_batch=*/4};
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
    node.pipe->pause_batch_flush_for_test(true);  // the drain cannot finish: the hold is unbounded
    // The loop parks on its own thread, because what is under test is whether it holds a lock.
    std::atomic<bool> landed{false};
    std::thread catcher{[&] {
        park_once(cc);
        landed.store(true);
    }};
    std::this_thread::sleep_for(200ms);  // long enough for a landing that means to hold mu_ to have it
    std::atomic<bool> answered{false};
    json reply;
    std::thread request{[&] {
        reply = json::parse(node.engine->handle(new_payload_request(sibs[0]).dump()));  // no REQUIRE off-thread
        answered.store(true);
    }};
    const bool quick = wait_until([&] { return answered.load(); }, 5000);
    node.pipe->pause_batch_flush_for_test(false);
    if (request.joinable()) request.join();
    if (catcher.joinable()) catcher.join();
    INFO("the newPayload was still queued after 5 s: the parked loop's landing held the engine's lock "
         "(its landing had returned by then: "
         << (landed.load() ? "yes" : "no") << ")");
    CHECK(quick);  // FAILS before the fix: the request waits for a drain that cannot end
    CHECK(reply["result"]["status"] == "SYNCING");  // the batch is held, and held up: parent unknown
    // And the landing did land it, once the flush was let go, with no waiter of any kind in between.
    CHECK(wait_until([&] { return node.db_head() == 6; }));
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
    node.pipe->pause_batch_flush_for_test(false);
    if (request.joinable()) request.join();
    if (catcher.joinable()) catcher.join();
    INFO("the newPayload was " << (answered.load() ? "answered" : "never answered")
                               << "; the landing had returned before the hold was released: "
                               << (landing_returned.load() ? "yes" : "no (it was inside the drain)"));
    CHECK(quick);  // FAILS before the fix: the request waits on mu_ for a drain that cannot end
    CHECK(reply["status"] == "SYNCING");  // the parent is still held in the batch, which is held up
    CHECK(wait_until([&] { return node.db_head() == 6; }));  // and the armed drain landed it unwatched
    CHECK(node.head().number == 6);
    CHECK(Harness::with(h.err, "would not land") == 0);
}
