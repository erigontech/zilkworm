// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

#include <zilk_core/node/witness_recorder.hpp>  // before the sink: it brings FlatHashMap into the namespace
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/commit_runner.hpp>

using namespace zilkworm::host;

namespace {
struct Flag {
    std::atomic<int>* dtors;
    ~Flag() { dtors->fetch_add(1); }
};
}  // namespace

TEST_CASE("CommitRunner: join waits for the job and its captures, parked or not", "[pipeline][commitrunner]") {
    CommitRunner c;
    std::atomic<int> dtors{0};
    int seen = 0;  // plain: join is the hand-over
    for (int i = 0; i < 200; ++i) {
        const bool parked = (i % 3) != 0;
        REQUIRE_FALSE(c.joinable());
        std::unique_ptr<Flag> f{new Flag{&dtors}};
        c.run([&seen, i, f = std::move(f)]() mutable {
            if (i % 7 == 0) std::this_thread::sleep_for(std::chrono::microseconds{200});
            seen = i;
        }, parked);
        REQUIRE(c.joinable());
        c.join();
        REQUIRE_FALSE(c.joinable());
        REQUIRE(seen == i);
        REQUIRE(dtors.load() == i + 1);
    }
}

TEST_CASE("CommitRunner: destroyed with a parked job pending runs it first", "[pipeline][commitrunner]") {
    std::atomic<bool> ran{false};
    {
        CommitRunner c;
        c.run([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
            ran = true;
        }, true);
    }
    REQUIRE(ran.load());
}

namespace {
evmc::bytes32 h32(uint64_t n) {
    evmc::bytes32 h{};
    for (int i = 0; i < 8; ++i) h.bytes[i] = static_cast<uint8_t>(n >> (8 * i));
    h.bytes[31] = 0x5a;
    return h;
}
evmc::address a20(uint64_t n) {
    evmc::address a{};
    for (int i = 0; i < 8; ++i) a.bytes[i] = static_cast<uint8_t>(n >> (8 * i));
    return a;
}
// About one mainnet block's recorder and sink (plan4 §1: ~2.3 k first touches, ~8 MB of nodes and code).
void fill(WitnessRecorder& r, CollectingNodeSink& s) {
    const Bytes node(320, 0xab), code(12'000, 0x60);
    for (uint64_t i = 0; i < 800; ++i) {
        r.note_account(a20(i), zilkworm::Account{});
        r.note_storage(a20(i), h32(i), h32(i + 1));
        r.note_storage(a20(i), h32(i + 7), h32(i + 2));
    }
    for (uint64_t i = 0; i < 300; ++i) r.note_code(h32(1'000'000 + i), code);
    for (uint64_t i = 0; i < 14'000; ++i) r.note_node(h32(2'000'000 + i), node);
    const uint8_t path[8]{1, 2, 3, 4, 5, 6, 7, 8};
    const Bytes put(200, 0xcd);
    for (uint64_t i = 0; i < 6'000; ++i) {
        s.put(h32(i % 300), std::span<const uint8_t>{path, 1 + i % 8}, h32(3'000'000 + i), put);
    }
}
}  // namespace

TEST_CASE("fixed-off-path bench: engine-side cost of commit join and recorder reset", "[.][fixed-bench]") {
    using clock = std::chrono::steady_clock;
    constexpr int kRounds = 200;
    const auto us = [](clock::duration d) { return std::chrono::duration<double, std::micro>(d).count(); };
    for (const bool parked : {false, true}) {
        CommitRunner c;
        double join_us = 0, reset_us = 0;
        WitnessRecorder r;
        CollectingNodeSink s;
        std::vector<std::unique_ptr<std::pair<WitnessRecorder, CollectingNodeSink>>> retired;
        for (int i = 0; i < kRounds; ++i) {
            fill(r, s);
            // Engine: block start. The commit finished long ago; join, then reset.
            const auto t0 = clock::now();
            c.join();
            const auto t1 = clock::now();
            if (parked) {
                auto old = std::make_unique<std::pair<WitnessRecorder, CollectingNodeSink>>();
                std::swap(r, old->first);
                std::swap(s, old->second);
                retired.push_back(std::move(old));
            } else {
                r.reset();
                s.reset();
            }
            const auto t2 = clock::now();
            join_us += us(t1 - t0);
            reset_us += us(t2 - t1);
            // Engine: end of block, the commit job starts; it frees the retired recorders (off the engine).
            c.run([v = std::move(retired)]() mutable { v.clear(); }, parked);
            retired = {};
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        c.join();
        std::printf("fixed-bench parked=%d rounds=%d commit_wait %.1f us reset %.1f us sum %.1f us\n", parked, kRounds,
                    join_us / kRounds, reset_us / kRounds, (join_us + reset_us) / kRounds);
    }
}
