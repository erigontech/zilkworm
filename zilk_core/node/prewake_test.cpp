// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --prewake (prewake.hpp): the per-request arm, the stamp the block line reads, and
// the wake an idle pool's waiter sees.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/prewake.hpp>
#include <zilk_core/node/thread_pool.hpp>

using namespace zilkworm::host;

TEST_CASE("Prewake: on wakes every attached waiter and stamps the request", "[node][prewake][pool]") {
    Prewake pw{Prewake::Mode::kOn, /*engine_cpu=*/ -1};  // no engine-core thread
    std::mutex mu;
    std::condition_variable cv;
    pw.attach(cv, 1);
    std::atomic<int> spins{0};
    std::atomic<bool> stop{false};
    std::thread waiter{[&] {
        uint64_t seen = 0;
        while (!stop.load()) {
            {
                std::unique_lock lk{mu};
                cv.wait(lk, [&] { return stop.load() || pw.nudged(seen); });
            }
            if (stop.load()) return;
            seen = pw.epoch();
            ++spins;
        }
    }};
    bool stamps_ok = true;
    for (int i = 1; i <= 3; ++i) {
        prewake_stamp = {};
        pw.request_start();
        stamps_ok = stamps_ok && prewake_stamp.mode == 1 && prewake_stamp.on == 1 &&
                    prewake_stamp.woken == 1;  // the attached pool, no engine core
        // A wake is a nudge, not a counted token: the epoch moves outside the waiter's
        // mutex, so a notify can be missed by design (the pools' own wait is synchronized
        // by their generation, not by this nudge). Let it land.
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    stop = true;
    cv.notify_all();
    waiter.join();
    CHECK(stamps_ok);
    CHECK(spins.load() >= 1);  // at least one wake reached the waiter (not a no-op)
    CHECK(spins.load() <= 3);  // one spin per wake at most
}

TEST_CASE("Prewake random: a per-request coin, both arms over 64 requests", "[node][prewake][pool]") {
    Prewake pw{Prewake::Mode::kRandom, /*engine_cpu=*/ -1};
    std::condition_variable cv;
    pw.attach(cv, 2);  // no waiter: the draw and the stamp are what this case checks
    int on = 0;
    for (int i = 0; i < 64; ++i) {
        prewake_stamp = {};
        pw.request_start();
        CHECK(prewake_stamp.mode == 2);
        if (prewake_stamp.on == 0) {
            CHECK(prewake_stamp.woken == 0);
        } else {
            ++on;
            CHECK(prewake_stamp.woken == 2);
        }
    }
    CHECK(on > 0);
    CHECK(on < 64);
}

TEST_CASE("Prewake off: request_start does nothing", "[node][prewake][pool]") {
    Prewake pw{Prewake::Mode::kOff, /*engine_cpu=*/ -1};
    prewake_stamp = {};
    pw.request_start();
    CHECK(prewake_stamp.mode == 0);
    CHECK(prewake_stamp.on == 0);
    CHECK(prewake_stamp.woken == 0);
}

TEST_CASE("Prewake: a woken pool runs its next batch", "[node][prewake][pool]") {
    Prewake pw{Prewake::Mode::kOn, /*engine_cpu=*/ -1};
    ThreadPool pool{2, &pw};
    pw.request_start();
    std::atomic<unsigned> ran{0};
    pool.parallel_for(2, [&](unsigned) { ++ran; });
    CHECK(ran == 2);
    std::this_thread::sleep_for(std::chrono::milliseconds(2));  // let the spins end
    pw.request_start();
    pool.parallel_for(2, [&](unsigned) { ++ran; });
    CHECK(ran == 4);
}

// Timing tight enough to fail a spin that does not poll, so no [pool]: TSan's retiming
// would only measure TSan. The bound still separates the two modes 10x (a spin that ignored
// the publish would hold the batch most of its 200 us).
TEST_CASE("Prewake: a batch published mid-spin starts in < 50 us, not after the spin", "[node][prewake]") {
    Prewake pw{Prewake::Mode::kOn, /*engine_cpu=*/ -1};
    ThreadPool pool{1, &pw};
    pool.parallel_for(1, [](unsigned) {});  // the worker is up and parked
    long long worst_us = 0;
    int fast = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const uint64_t spins0 = pw.spin_count();
        pw.request_start();  // the worker wakes into its spin
        // Publish only once the worker is inside the spin: a never-spun worker fails here.
        const auto wait_end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (pw.spin_count() == spins0 && std::chrono::steady_clock::now() < wait_end) {
            std::this_thread::sleep_for(std::chrono::microseconds(20));
            pw.request_start();  // a wake that lands while the worker still ends the last batch is dropped by design (thread_pool.hpp:229): ask again
        }
        REQUIRE(pw.spin_count() > spins0);
        std::atomic<long long> ran_us{-1};
        const auto t0 = std::chrono::steady_clock::now();
        pool.parallel_for(1, [&](unsigned) {
            ran_us.store(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0).count());
        });
        REQUIRE(ran_us.load() >= 0);
        worst_us = std::max(worst_us, ran_us.load());
        if (ran_us.load() < 50) ++fast;
    }
    INFO("worst of 5 " << worst_us << " us");
    // 3 of 5, not 5 of 5: a starved box delays single publications (1177 us seen beside 140 busy cores), while a spin
    // that ignored the publish holds every attempt most of its 200 us.
    CHECK(fast >= 3);
}
