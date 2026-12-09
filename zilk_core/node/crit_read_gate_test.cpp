// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The critical-read gate (crit_read_gate.hpp): the counting, the wait and the meter, driven
// directly. The pipeline-level identity (the gate on changes no root) is the node tests'.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

#include <zilk_core/node/crit_read_gate.hpp>
#include <zilk_core/node/fork_test_util.hpp>  // Rig, build_branch, feed

using namespace zilkworm::host;

using namespace std::chrono_literals;

namespace zilkworm::host::fork_test {

TEST_CASE("crit-read-gate: the same blocks with the gate on land the same roots and witnesses",
          "[warm][crit-read-gate][pipeline]") {
    const Signer a{11}, b{12};
    std::vector<BlockSpec> specs;
    specs.push_back(BlockSpec{{{0, 1000, a.address, 1'000'000'000}, {1, 1001, b.address, 1'000'000'000}}, {}});
    specs.push_back(BlockSpec{{}, {transfer(a, 0, b.address, 1'000), transfer(b, 0, a.address, 2'000)}});
    specs.push_back(BlockSpec{{}, {transfer(a, 1, b.address, 3'000)}});
    const auto blocks = build_branch({}, specs);
    const auto tune = [](unsigned gate) {
        return [gate](BlockPipeline::Config& pc) {
            pc.crit_read_gate = gate;
            pc.flat_cache_bytes = 8u << 20;  // the misses still reach mdbx: the reads the gate orders
            pc.prewarm_threads = 4;
            pc.prefetch_threads = 4;
            pc.reuse_mode = 2;
            pc.warm_width = 4;  // background units at the width
        };
    };
    Rig off{"critgate_off", 8, false, 0, false, 1, 0, false, false, false, false, false,
             BlockPipeline::Config::Bal::kOn, 0, tune(0)};
    Rig on{"critgate_on", 8, false, 0, false, 1, 0, false, false, false, false, false,
            BlockPipeline::Config::Bal::kOn, 0, tune(1)};
    CHECK(off.pipe->config().crit_read_gate == 0);
    CHECK(on.pipe->config().crit_read_gate == 1);
    feed(off, blocks);
    feed(on, blocks);
    off.settle();
    on.settle();
    CHECK(off.head().number == on.head().number);
    CHECK(off.head().hash == on.head().hash);
    CHECK(off.head().state_root == on.head().state_root);
    for (const auto& blk : blocks) CHECK(off.witness(blk.header.number) == on.witness(blk.header.number));
}

}  // namespace zilkworm::host::fork_test

namespace {

//! Spins until `pred` or 2 s: a gate bug then fails the CHECK instead of hanging the suite.
template <class Pred>
bool wait_until(Pred pred) {
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline) return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

TEST_CASE("crit-read-gate: off is one load and nothing else", "[warm][crit-read-gate]") {
    CritReadGate gate{0};
    {
        const CritReadGate::ReadScope critical{&gate, CritReadGate::Role::kEngine};
        CHECK(gate.critical_count() == 0);  // off: even the critical count stays unwritten
        const CritReadGate::ReadScope unit{&gate, CritReadGate::Role::kBackground};
        CHECK(gate.inflight_count() == 0);
    }
    const auto m = gate.meters();
    CHECK(m.held == 0);
    CHECK(m.samples == 0);
    CHECK(gate.width() == 0);
}

TEST_CASE("crit-read-gate: a null gate is inert", "[warm][crit-read-gate]") {
    const CritReadGate::ReadScope critical{nullptr, CritReadGate::Role::kEngine};
    const CritReadGate::ReadScope unit{nullptr, CritReadGate::Role::kBackground};
}

TEST_CASE("crit-read-gate: critical scopes count and give back", "[warm][crit-read-gate]") {
    CritReadGate gate{8};
    {
        const CritReadGate::ReadScope a{&gate, CritReadGate::Role::kEngine};
        CHECK(gate.critical_count() == 1);
        const CritReadGate::ReadScope b{&gate, CritReadGate::Role::kCritical};
        CHECK(gate.critical_count() == 2);
    }
    CHECK(gate.critical_count() == 0);
    const CritReadGate::ReadScope none{&gate, CritReadGate::Role::kNone};
    CHECK(gate.critical_count() == 0);
}

TEST_CASE("crit-read-gate: background holds at the width while the engine reads", "[warm][crit-read-gate]") {
    CritReadGate gate{1};
    std::atomic<bool> release{false};
    std::thread engine{[&] {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
        while (!release.load()) std::this_thread::sleep_for(1ms);
    }};
    REQUIRE(wait_until([&] { return gate.critical_count() == 1; }));
    std::atomic<bool> second_started{false}, second_finished{false};
    std::thread other;
    // One place out: the first unit starts, the second must wait.
    {
        const CritReadGate::ReadScope first{&gate, CritReadGate::Role::kBackground};
        CHECK(gate.inflight_count() == 1);
        other = std::thread{[&] {
            const CritReadGate::ReadScope second{&gate, CritReadGate::Role::kBackground};
            second_started = true;
            second_finished = true;
        }};
        std::this_thread::sleep_for(20ms);
        CHECK(second_started == false);  // held before its lookup
    }
    // Giving the place back lets it start, still under the critical read.
    REQUIRE(wait_until([&] { return second_finished.load(); }));
    CHECK(gate.critical_count() == 1);
    other.join();
    release = true;
    engine.join();
    const auto m = gate.meters();
    CHECK(m.held >= 1);
    CHECK(m.held_ns > 0);
    CHECK(gate.critical_count() == 0);
    CHECK(gate.inflight_count() == 0);
}

TEST_CASE("crit-read-gate: the engine never waits for background units", "[warm][crit-read-gate]") {
    CritReadGate gate{1};
    std::vector<std::thread> units;
    std::atomic<unsigned> started{0};
    std::atomic<bool> release{false};
    for (unsigned i = 0; i < 8; ++i) {
        units.emplace_back([&] {
            const CritReadGate::ReadScope unit{&gate, CritReadGate::Role::kBackground};
            ++started;
            while (!release.load()) std::this_thread::sleep_for(1ms);
        });
    }
    REQUIRE(wait_until([&] { return started == 8; }));
    std::atomic<bool> engine_done{false};
    std::thread engine{[&] {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
        engine_done = true;
    }};
    CHECK(wait_until([&] { return engine_done.load(); }));  // eight units out, no wait
    engine.join();
    release = true;
    for (auto& t : units) t.join();
}

TEST_CASE("crit-read-gate: a storm of units stays inside the width", "[warm][crit-read-gate]") {
    CritReadGate gate{3};
    std::atomic<bool> release{false};
    std::thread engine{[&] {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
        while (!release.load()) std::this_thread::sleep_for(1ms);
    }};
    REQUIRE(wait_until([&] { return gate.critical_count() == 1; }));
    std::atomic<unsigned> concurrent{0}, peak{0};
    std::vector<std::thread> units;
    for (unsigned i = 0; i < 6; ++i) {
        units.emplace_back([&] {
            const CritReadGate::ReadScope unit{&gate, CritReadGate::Role::kBackground};
            const unsigned now = ++concurrent;
            for (unsigned p = peak.load(); p < now && !peak.compare_exchange_weak(p, now);) {
            }
            std::this_thread::sleep_for(2ms);
            --concurrent;
        });
    }
    for (auto& t : units) t.join();
    release = true;
    engine.join();
    CHECK(peak <= 3);
    CHECK(gate.meters().held >= 1);  // six units, three places: the rest waited
}

TEST_CASE("crit-read-gate: a scout thread's critical backend reads as background", "[warm][crit-read-gate]") {
    CritReadGate gate{1};
    std::atomic<bool> release{false};
    std::thread engine{[&] {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
        while (!release.load()) std::this_thread::sleep_for(1ms);
    }};
    REQUIRE(wait_until([&] { return gate.critical_count() == 1; }));
    const CritReadGate::ReadScope place{&gate, CritReadGate::Role::kBackground};  // the width's one place
    std::atomic<bool> done{false};
    std::thread scout{[&] {
        const CritReadGate::BackgroundThread bg{&gate};
        const CritReadGate::ReadScope read{&gate, CritReadGate::Role::kCritical};  // forced background
        done = true;
    }};
    std::this_thread::sleep_for(20ms);
    CHECK(done == false);
    release = true;   // the engine leaves: the forced-background read wakes
    engine.join();
    scout.join();
    CHECK(done == true);
}

TEST_CASE("crit-read-gate: the meter samples one engine lookup in sixteen", "[warm][crit-read-gate]") {
    CritReadGate gate{1};
    gate.set_inflight_for_test(5);  // the 5-8 bucket
    for (unsigned i = 0; i < 16; ++i) {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
    }
    auto m = gate.meters();
    CHECK(m.samples == 1);
    CHECK(m.inflight[3] == 1);
    for (unsigned i = 0; i < 16; ++i) {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kCritical};  // not the engine's: no sample
    }
    m = gate.meters();
    CHECK(m.samples == 1);
    for (unsigned i = 0; i < 16; ++i) {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
    }
    m = gate.meters();
    CHECK(m.samples == 2);
    CHECK(m.inflight[3] == 2);
}

}  // namespace
