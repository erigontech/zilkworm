// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The critical-read gate (crit_read_gate.hpp): the counting, the wait and the meter, driven
// directly. The pipeline-level identity (the gate on changes no root) is the node tests'.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>

#include <unistd.h>

#include <zilk_core/node/crit_read_gate.hpp>
#include <zilk_core/node/fork_test_util.hpp>  // Rig, build_branch, feed

using namespace zilkworm::host;

using namespace std::chrono_literals;

namespace zilkworm::host::fork_test {

//! The identity run's probe: the first engine lookup sleeps, so background units pile up behind it.
static std::atomic<bool> slow_first_engine{false};

//! `"<key>":N` in a VALID line, summed over the node's blocks; 0 when absent.
static uint64_t line_field(const std::string& line, const char* key) {
    const std::string k{key};
    const auto at = line.find(k);
    if (at == std::string::npos) return 0;
    return std::strtoull(line.c_str() + at + k.size(), nullptr, 10);
}

TEST_CASE("crit-read-gate: the same blocks with the gate on land the same roots and witnesses",
          "[warm][crit-read-gate][pipeline]") {
    const Signer a{11}, b{12};
    std::vector<BlockSpec> specs;
    specs.push_back(BlockSpec{{{0, 1000, a.address, 1'000'000'000}, {1, 1001, b.address, 1'000'000'000}}, {}});
    specs.push_back(BlockSpec{{}, {transfer(a, 0, b.address, 1'000), transfer(a, 1, b.address, 2'000),
                               transfer(b, 0, a.address, 3'000), transfer(b, 1, a.address, 4'000)}});
    specs.push_back(BlockSpec{{}, {transfer(a, 2, b.address, 5'000), transfer(a, 3, b.address, 6'000),
                               transfer(b, 2, a.address, 7'000), transfer(b, 3, a.address, 8'000)}});
    const auto blocks = build_branch({}, specs);
    const auto tune = [](unsigned gate) {
        return [gate](BlockPipeline::Config& pc) {
            pc.crit_read_gate = gate;
            pc.flat_cache_bytes = 0;  // every read reaches mdbx, so the gate has reads to order
            pc.prewarm_threads = 4;
            pc.prefetch_threads = 4;
            pc.reuse_mode = 2;
            pc.warm_width = 4;  // background units at the width
            pc.chain_warm = true;  // warm-only runs beside the serial pass: background units
            pc.chain_warm_min_gas = 0;
            pc.chain_warm_chain_gas = 0;
        };
    };
    Rig off{"critgate_off", 8, false, 0, false, 1, 0, false, false, false, false, false,
             BlockPipeline::Config::Bal::kOn, 0, tune(0)};
    Rig on{"critgate_on", 8, false, 0, false, 1, 0, false, false, false, false, false,
            BlockPipeline::Config::Bal::kOn, 0, tune(1)};
    CHECK(off.pipe->config().crit_read_gate == 0);
    CHECK(on.pipe->config().crit_read_gate == 1);
    feed(off, blocks);
    // The first engine lookup sleeps, and each background unit holds its place a while, so
    // chain-warm units reach the gate while the engine is in a call and wait at the width.
    slow_first_engine.store(false);
    on.pipe->crit_gate_for_test().read_probe_for_test = [](CritReadGate::Role role) {
        if (role == CritReadGate::Role::kEngine) {
            if (!slow_first_engine.exchange(true)) std::this_thread::sleep_for(50ms);
        } else if (role == CritReadGate::Role::kBackground) {
            std::this_thread::sleep_for(5ms);
        }
    };
    uint64_t held = 0, chain_warm_txs = 0, gate_seen = 0;
    for (const auto& blk : blocks) {
        std::ostringstream buf;
        std::streambuf* const old = std::cout.rdbuf(buf.rdbuf());
        const json s = on.np(blk);
        std::cout.rdbuf(old);
        REQUIRE(s["status"] == "VALID");
        held += line_field(buf.str(), "\"crit_held\":");
        chain_warm_txs += line_field(buf.str(), "\"chain_warm_txs\":");
        gate_seen += line_field(buf.str(), "\"crit_gate\":");
    }
    off.settle();
    on.settle();
    CHECK(off.head().number == on.head().number);
    CHECK(off.head().hash == on.head().hash);
    CHECK(off.head().state_root == on.head().state_root);
    for (const auto& blk : blocks) CHECK(off.witness(blk.header.number) == on.witness(blk.header.number));
    CHECK(slow_first_engine.load());  // the engine's probe ran
    CHECK(chain_warm_txs > 0);        // the background run happened
    CHECK(gate_seen > 0);             // the on rig printed the gate's members
    CHECK(held > 0);  // the gate actually held background units behind the engine's reads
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

TEST_CASE("crit-read-gate: the (n+1)th unit waits while a critical reader is in and starts on 1->0",
          "[warm][crit-read-gate]") {
    CritReadGate gate{1};
    std::atomic<bool> release{false};
    std::thread engine{[&] {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
        while (!release.load()) std::this_thread::sleep_for(1ms);
    }};
    REQUIRE(wait_until([&] { return gate.critical_count() == 1; }));
    std::atomic<bool> second_done{false};
    std::thread other;
    // One place out: the first unit starts, the second must wait.
    {
        const CritReadGate::ReadScope first{&gate, CritReadGate::Role::kBackground};
        CHECK(gate.inflight_count() == 1);
        other = std::thread{[&] {
            const CritReadGate::ReadScope second{&gate, CritReadGate::Role::kBackground};
            second_done = true;
        }};
        std::this_thread::sleep_for(20ms);
        CHECK(second_done == false);  // held before its lookup
        // The last lookup ends: every held unit starts, the place is still out.
        release = true;
        engine.join();
        REQUIRE(wait_until([&] { return second_done.load(); }));
        CHECK(gate.critical_count() == 0);
    }
    other.join();
    CHECK(gate.inflight_count() == 0);
    const auto m = gate.meters();
    CHECK(m.held >= 1);
    CHECK(m.held_ns > 0);
}

TEST_CASE("crit-read-gate: with no critical reader, more units than the width run at once",
          "[warm][crit-read-gate]") {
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
    REQUIRE(wait_until([&] { return started == 8; }));  // free admission: no critical reader in
    CHECK(gate.inflight_count() == 8);
    CHECK(gate.meters().held == 0);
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
        done = true;  // a critical role would not wait: the TLS force is what holds it
    }};
    std::this_thread::sleep_for(20ms);
    CHECK(done == false);
    release = true;  // the last lookup ends: the forced-background read wakes even with the place out
    engine.join();
    scout.join();
    CHECK(done == true);
    CHECK(gate.meters().held == 1);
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

TEST_CASE("crit-read-gate: a nested background read rides the outer unit's place", "[warm][crit-read-gate]") {
    CritReadGate gate{1};
    std::atomic<bool> holding{false}, release{false}, nested_done{false};
    std::thread walker{[&] {
        const CritReadGate::ReadScope walk{&gate, CritReadGate::Role::kBackground};  // the width's one place
        const CritReadGate::ReadScope read{&gate, CritReadGate::Role::kBackground};  // inside the walk
        holding = true;
        while (!release.load()) std::this_thread::sleep_for(1ms);
        nested_done = true;
    }};
    // Without the pass-through the inner read would wait on the place its own thread holds.
    REQUIRE(wait_until([&] { return holding.load(); }));
    CHECK(gate.inflight_count() == 1);  // one place, not two
    release = true;
    walker.join();
    CHECK(nested_done == true);
    CHECK(gate.inflight_count() == 0);
    CHECK(gate.meters().held == 0);  // neither scope waited
}

TEST_CASE("crit-read-gate: the meter reads the device file at one in sixteen", "[warm][crit-read-gate]") {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("z6m_critgate_" + std::to_string(::getpid()) + "_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    const auto path = dir / "inflight";
    {
        std::ofstream f{path};
        f << "7 0\n";  // reads in flight, writes in flight
    }
    CritReadGate gate{1};
    gate.open_meter(path.string(), std::string{});
    gate.set_inflight_for_test(-1);  // read the file
    for (unsigned i = 0; i < 16; ++i) {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
    }
    auto m = gate.meters();
    CHECK(m.samples == 1);
    CHECK(m.inflight[3] == 1);  // 7 is in the 5-8 bucket
    {
        std::ofstream f{path};
        f << "0 0\n";
    }
    for (unsigned i = 0; i < 16; ++i) {
        const CritReadGate::ReadScope scope{&gate, CritReadGate::Role::kEngine};
    }
    m = gate.meters();
    CHECK(m.samples == 2);
    CHECK(m.inflight[0] == 1);
    std::filesystem::remove_all(dir, ec);
}

}  // namespace
