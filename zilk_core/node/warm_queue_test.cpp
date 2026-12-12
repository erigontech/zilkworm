// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The speculative workers' shared trie-path warming: WarmQueue (warm_queue.hpp) and the use BlockPipeline makes of it.
//
// The first half drives the queue alone, with a warm function that records what it was asked and, where it matters, takes
// a while. What has to hold is what the pipeline relies on:
//   - a path a producer has published can be warmed before that producer, or any other, has finished;
//   - a path that several producers publish is warmed once;
//   - a thread that drains does not stop while a producer may still publish, and does not stop before the queue is empty:
//     no path is lost to the order in which it looks at the one and at the other;
//   - once the stop flag is set no thread begins another path, a thread that waits for paths stops (with a wake-up at
//     once, without one within the backstop), and nothing runs after the threads have been joined;
//   - --warm-yield: a switch ends the drains at the path in hand (the rest of the chunk goes back to the queue), a
//     thread that waits for paths or a place leaves at once, and a later drain, once the switch is cleared, warms what
//     was left; no drain waits on the switch, so no exit path can hang on it;
//   - with a width, no more threads than that are inside the warm function at once, every one of them is used, a thread
//     that goes on from one chunk to the next keeps its place and one that waits for a place holds none, a throw or a
//     stop gives the place back, and every wake-up a waiter relies on is sent (the tests that say so give the queue a
//     backstop of seconds, which a lost wake-up would have to wait out).
// The second half runs whole blocks through BlockPipeline::execute with the shared queue (the node's schedule of the
// speculative workers: sender chains, spec_chains_test.cpp): the
// state root, the witness and the paths warmed must not differ (the storage slots a contract's transactions touch too,
// which a worker publishes as its recorder grows), the figures on the VALID line must add up and sit where they were
// meant to (after the older parts and before the serial meter's, with us, majflt and io still last), a worker
// that touched many slow paths (the test's hook makes them slow, as a cold read is) must no longer set how long the join
// waits, a worker must publish after each transaction (not only when it is done), and a block that is answered before its
// workers are done must not wait for them, or be touched by them later. The ways a thread can leave without having
// finished must leave nothing waiting for it: a warm that throws, a worker that finds no reader slot, a stop at any moment;
// and the pool, which must hold a thread for every worker, is tried at exactly that size. A width (Config::warm_width) is
// held by the pipeline too: the paths warmed at once, as the VALID line counts them, never exceed it, and a block answers,
// is stopped, and agrees with the other arms at a width of 2.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <evmone_precompiles/secp256k1.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <iostream>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/spec_buckets.hpp>
#include <zilk_core/node/warm_queue.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::prefetch;
using zilkworm::DirectState;
using silkworm::cmd::state_transition::RootChecker;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::microseconds;
using std::chrono::milliseconds;

evmc::bytes32 word(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    return h;
}
evmc::address addr(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xA1;
    return a;
}

//! The n-th path: a different one for every n, in both of its halves.
PathJob job(uint64_t n) { return PathJob{word(n / 7), word(n)}; }
uint64_t number_of(const PathJob& j) {
    uint64_t n = 0;
    for (size_t i = 0; i < 8; ++i) n |= uint64_t{j.second.bytes[31 - i]} << (8 * i);
    return n;
}
std::vector<PathJob> jobs_of(std::initializer_list<uint64_t> ns) {
    std::vector<PathJob> v;
    for (const uint64_t n : ns) v.push_back(job(n));
    return v;
}

//! What a warm function was asked, from many threads.
struct Seen {
    std::mutex mu;
    std::vector<uint64_t> ids;
    void add(uint64_t id) {
        std::lock_guard lk{mu};
        ids.push_back(id);
    }
    size_t size() {
        std::lock_guard lk{mu};
        return ids.size();
    }
    std::vector<uint64_t> sorted() {
        std::lock_guard lk{mu};
        auto v = ids;
        std::sort(v.begin(), v.end());
        return v;
    }
};

//! Waits up to `limit` for `pred`.
template <class Pred>
bool eventually(Pred pred, milliseconds limit = milliseconds{5000}) {
    const auto end = Clock::now() + limit;
    while (!pred()) {
        if (Clock::now() > end) return false;
        std::this_thread::sleep_for(microseconds{200});
    }
    return true;
}

}  // namespace

// ------------------------------------------------------------------------------------------------- the queue alone

TEST_CASE("WarmQueue: a path that several producers publish is queued, and warmed, once", "[node][warm][queue]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{2, 1, &cancel};
    CHECK(q.publish(jobs_of({1, 2, 3})) == 3);
    CHECK(q.publish(jobs_of({2, 3, 4, 4})) == 1);  // 2 and 3 are known; the second 4 repeats the first
    CHECK(q.publish({}) == 0);
    q.producer_done();
    q.producer_done();
    CHECK(q.offered() == 7);
    CHECK(q.distinct() == 4);
    Seen seen;
    const size_t positions = q.drain([&](const PathJob& j) {
        seen.add(number_of(j));
        return size_t{2};
    });
    CHECK(positions == 8);  // what the warm function reported, summed
    CHECK(seen.sorted() == std::vector<uint64_t>{1, 2, 3, 4});
    CHECK(q.taken() == 4);
}

TEST_CASE("WarmQueue: a path is warmed while the producer that published it is still running",
          "[node][warm][queue]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 2, &cancel};
    Seen seen;
    std::thread drainer([&] {
        q.drain([&](const PathJob& j) {
            seen.add(number_of(j));
            return size_t{1};
        });
    });
    // The second path is published only once the first has been warmed: a queue that held its paths back until the
    // producer was done would never get there.
    q.publish(jobs_of({1}));
    const bool first = eventually([&] { return seen.size() == 1; });
    q.publish(jobs_of({2}));
    const bool second = eventually([&] { return seen.size() == 2; });
    q.producer_done();
    drainer.join();
    CHECK(first);
    CHECK(second);
    CHECK(seen.sorted() == std::vector<uint64_t>{1, 2});
}

TEST_CASE("WarmQueue: a thread that drains waits for every producer, and for nothing after the last",
          "[node][warm][queue]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{2, 2, &cancel};
    Seen seen;
    std::atomic<bool> returned{false};
    std::thread drainer([&] {
        q.drain([&](const PathJob& j) {
            seen.add(number_of(j));
            return size_t{1};
        });
        returned.store(true);
    });
    q.publish(jobs_of({1, 2}));
    q.producer_done();
    REQUIRE(eventually([&] { return seen.size() == 2; }));
    // The queue is empty, but one producer has not said it is done.
    std::this_thread::sleep_for(milliseconds{60});
    CHECK_FALSE(returned.load());
    q.publish(jobs_of({3}));
    q.producer_done();
    drainer.join();
    CHECK(returned.load());
    CHECK(seen.sorted() == std::vector<uint64_t>{1, 2, 3});
}

TEST_CASE("WarmQueue: no producers, or producers that publish nothing, leave nothing to wait for", "[node][warm][queue]") {
    std::atomic<bool> cancel{false};
    {
        WarmQueue q{0, 1, &cancel};
        CHECK(q.drain([](const PathJob&) { return size_t{1}; }) == 0);
    }
    WarmQueue q{3, 3, &cancel};
    std::vector<std::thread> producers;
    for (int i = 0; i < 3; ++i) producers.emplace_back([&] { q.producer_done(); });
    CHECK(q.drain([](const PathJob&) { return size_t{1}; }) == 0);
    for (auto& t : producers) t.join();
    CHECK(q.distinct() == 0);
}

TEST_CASE("WarmQueue: the stop flag ends a wait, at once with a wake-up and within the backstop without one",
          "[node][warm][queue][cancel]") {
    const bool wake = GENERATE(true, false);
    CAPTURE(wake);
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 1, &cancel};  // the producer never says it is done
    std::atomic<bool> returned{false};
    std::thread drainer([&] {
        q.drain([](const PathJob&) { return size_t{1}; });
        returned.store(true);
    });
    std::this_thread::sleep_for(milliseconds{30});
    REQUIRE_FALSE(returned.load());
    const auto t0 = Clock::now();
    cancel.store(true);
    if (wake) q.wake();
    drainer.join();
    const auto waited = std::chrono::duration_cast<milliseconds>(Clock::now() - t0);
    CHECK(returned.load());
    CHECK(waited < (wake ? milliseconds{250} : milliseconds{1500}));
}

TEST_CASE("WarmQueue: after the stop flag no thread begins another path, and nothing runs once they are joined",
          "[node][warm][queue][cancel]") {
    constexpr unsigned kThreads = 4;
    std::atomic<bool> cancel{false};
    WarmQueue q{1, kThreads, &cancel};
    std::vector<PathJob> all;
    for (uint64_t i = 0; i < 400; ++i) all.push_back(job(i));
    q.publish(all);  // the producer is not done either: the drainers would wait for it
    std::atomic<bool> stopped{false}, joined{false};
    std::atomic<unsigned> started{0}, late{0}, after_join{0};
    auto warm = [&](const PathJob&) {
        started.fetch_add(1);
        if (stopped.load()) late.fetch_add(1);
        if (joined.load()) after_join.fetch_add(1);
        std::this_thread::sleep_for(milliseconds{4});
        return size_t{1};
    };
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < kThreads; ++i) threads.emplace_back([&] { q.drain(warm); });
    REQUIRE(eventually([&] { return started.load() >= 8; }));
    cancel.store(true);
    stopped.store(true);
    q.wake();
    for (auto& t : threads) t.join();
    joined.store(true);
    std::this_thread::sleep_for(milliseconds{40});
    // A thread may have passed the check just before the flag was set: one path each, no more.
    CHECK(late.load() <= kThreads);
    CHECK(started.load() < 400);  // all of them would take 400 ms
    CHECK(after_join.load() == 0);
}

TEST_CASE("WarmQueue: stop() ends a drain at the path in hand and a wait at once; a later drain takes nothing",
          "[node][warm][queue][cancel]") {
    // One thread holds a path until stop(); one waits for paths (a 10 s backstop: only the wake-up can end it).
    WarmQueue q{1, 2, nullptr, 0, std::chrono::milliseconds{10'000}};
    std::vector<PathJob> all;
    for (uint64_t i = 0; i < 50; ++i) all.push_back(job(i));
    q.publish(all);  // the producer never says it is done
    std::atomic<bool> in_hand{false}, release{false};
    std::atomic<unsigned> warmed{0};
    WarmTimes times;
    std::thread holder([&] {
        q.drain(
            [&](const PathJob&) {
                in_hand.store(true);
                while (!release.load()) std::this_thread::yield();
                warmed.fetch_add(1);
                return size_t{1};
            },
            &times);
    });
    REQUIRE(eventually([&] { return in_hand.load(); }));
    std::atomic<bool> waiter_out{false};
    std::thread waiter([&] {
        std::vector<PathJob> got;
        while (q.take(got)) {
        }
        waiter_out.store(true);
    });
    REQUIRE(eventually([&] { return q.taken() == all.size(); }));  // the waiter took the rest and now waits for more
    REQUIRE_FALSE(waiter_out.load());
    const auto t0 = Clock::now();
    q.stop();
    release.store(true);
    holder.join();
    waiter.join();
    CHECK(std::chrono::duration_cast<milliseconds>(Clock::now() - t0) < milliseconds{1000});
    CHECK(warmed.load() == 1);  // the path in hand; its chunk's others are left
    CHECK(times.jobs == 1);     // counted short of distinct(): the skip-warmed voucher does not fire
    CHECK(times.jobs < q.distinct());
    std::atomic<unsigned> after{0};
    q.drain([&](const PathJob&) { return size_t{after.fetch_add(1) + 1}; });
    CHECK(after.load() == 0);
}

TEST_CASE("WarmQueue: the paths a stop() leaves stay queued, freeze_left() records exactly them, and reopen() drains them",
          "[node][warm][queue][cancel][prefetch-skip]") {
    WarmQueue q{1, 1, nullptr};
    std::vector<PathJob> all;
    for (uint64_t i = 0; i < 50; ++i) all.push_back(job(i));
    q.publish(all);
    q.producer_done();
    std::atomic<bool> in_hand{false}, release{false};
    PathJob first{};
    WarmTimes times;
    std::thread holder([&] {
        q.drain(
            [&](const PathJob& j) {
                first = j;
                in_hand.store(true);
                while (!release.load()) std::this_thread::yield();
                return size_t{1};
            },
            &times);
    });
    REQUIRE(eventually([&] { return in_hand.load(); }));
    q.stop();
    release.store(true);
    holder.join();
    REQUIRE(times.jobs == 1);
    CHECK(q.queued() == all.size() - 1);  // the rest of the chunk went back, none dropped
    CHECK(q.freeze_left() == all.size() - 1);
    CHECK(times.jobs + q.queued() == q.distinct());  // warmed + left = distinct: the per-path skip may hold
    CHECK_FALSE(q.was_left(first));
    size_t left = 0;
    for (const PathJob& j : all) left += q.was_left(j) ? 1u : 0u;
    CHECK(left == all.size() - 1);
    q.reopen();
    std::atomic<unsigned> after{0};
    q.drain([&](const PathJob& j) {
        CHECK(!(j == first));
        after.fetch_add(1);
        return size_t{1};
    });
    CHECK(after.load() == all.size() - 1);
    CHECK(q.queued() == 0);
}

TEST_CASE("WarmQueue: --warm-yield stops a drain at the path in hand, and a later drain warms the rest",
          "[node][warm][queue][yield]") {
    WarmQueue q{1, 1, nullptr};
    q.publish(jobs_of({0, 1, 2, 3, 4, 5, 6, 7}));
    q.producer_done();
    std::mutex mu;
    std::condition_variable cv;
    bool in_flight = false, release = false;
    Seen seen;
    std::thread drainer([&] {
        q.drain([&](const PathJob& j) {
            {
                std::unique_lock lk{mu};
                in_flight = true;
                cv.notify_all();
                cv.wait(lk, [&] { return release; });
            }
            seen.add(number_of(j));
            return size_t{1};
        });
    });
    {
        std::unique_lock lk{mu};
        REQUIRE(cv.wait_for(lk, milliseconds{5000}, [&] { return in_flight; }));
        q.set_yield(true);  // the switch goes on while the path is in flight
        CHECK(q.yielding());
        std::this_thread::sleep_for(milliseconds{20});  // the drain is in the switch's way for this long
        release = true;
    }
    cv.notify_all();
    drainer.join();
    CHECK(seen.size() == 1);        // the path in hand, and no other
    CHECK(q.yield_bypass() == 1);   // the one read the join before the prefetch waits for
    CHECK(q.yield_us() >= 10'000);  // it was in flight while the switch was on
    CHECK(q.yield_jobs() == 0);     // the paths left are counted when the switch is cleared
    q.set_yield(false);
    CHECK(q.yield_jobs() == 7);  // the rest of the chunk and the queue's
    CHECK(q.drain([&](const PathJob& j) {
        seen.add(number_of(j));
        return size_t{1};
    }) == 7);
    CHECK(seen.sorted() == std::vector<uint64_t>{0, 1, 2, 3, 4, 5, 6, 7});
}

TEST_CASE("WarmQueue: --warm-yield ends a wait for paths at once, and a drain with it on takes nothing",
          "[node][warm][queue][yield]") {
    WarmQueue q{1, 1, nullptr, /*width=*/0, std::chrono::seconds{5}};  // a lost wake-up would wait the backstop out
    std::atomic<bool> returned{false};
    Seen seen;
    std::thread drainer([&] {
        q.drain([&](const PathJob& j) {
            seen.add(number_of(j));
            return size_t{1};
        });
        returned.store(true);
    });
    std::this_thread::sleep_for(milliseconds{30});  // it waits for paths
    REQUIRE_FALSE(returned.load());
    const auto t0 = Clock::now();
    q.set_yield(true);
    drainer.join();
    const auto waited = std::chrono::duration_cast<milliseconds>(Clock::now() - t0);
    CHECK(returned.load());
    CHECK(waited < milliseconds{1500});
    CHECK(seen.size() == 0);
    q.publish(jobs_of({0, 1}));
    CHECK(q.drain([&](const PathJob& j) {
        seen.add(number_of(j));
        return size_t{1};
    }) == 0);  // the switch: nothing taken, nothing waited for
    CHECK(seen.size() == 0);
    q.producer_done();
    q.set_yield(false);
    CHECK(q.yield_jobs() == 2);
    CHECK(q.drain([&](const PathJob& j) {
        seen.add(number_of(j));
        return size_t{1};
    }) == 2);
    CHECK(seen.sorted() == std::vector<uint64_t>{0, 1});
}

TEST_CASE("WarmQueue: --warm-yield ends a wait for a place, while the thread that holds it finishes its path",
          "[node][warm][queue][yield]") {
    WarmQueue q{1, 2, nullptr, /*width=*/1, std::chrono::seconds{5}};
    q.publish(jobs_of({0, 1, 2, 3}));
    q.producer_done();
    std::mutex mu;
    std::condition_variable cv;
    bool in_flight = false, release = false;
    std::atomic<unsigned> started{0};
    std::thread holder([&] {
        q.drain([&](const PathJob&) {
            started.fetch_add(1);
            std::unique_lock lk{mu};
            in_flight = true;
            cv.notify_all();
            cv.wait(lk, [&] { return release; });
            return size_t{1};
        });
    });
    {
        std::unique_lock lk{mu};
        REQUIRE(cv.wait_for(lk, milliseconds{5000}, [&] { return in_flight; }));
    }
    std::thread waiter([&] {
        q.drain([&](const PathJob&) {
            started.fetch_add(1);
            return size_t{1};
        });
    });
    std::this_thread::sleep_for(milliseconds{50});  // it waits for the one place
    CHECK(started.load() == 1);
    q.set_yield(true);
    waiter.join();  // the switch reaches it: it leaves instead of waiting for the place
    {
        std::lock_guard lk{mu};
        release = true;
    }
    cv.notify_all();
    holder.join();
    CHECK(started.load() == 1);  // the path in hand, and no other
    CHECK(q.yield_bypass() == 1);
}

TEST_CASE("WarmQueue: the stop flag releases a thread that waits under --warm-yield, and one joined after it",
          "[node][warm][queue][yield][cancel]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 2, &cancel, /*width=*/0, std::chrono::seconds{5}};
    std::atomic<unsigned> returned{0};
    Seen seen;
    auto warm = [&](const PathJob& j) {
        seen.add(number_of(j));
        return size_t{1};
    };
    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&] {
            q.drain(warm);
            returned.fetch_add(1);
        });
    }
    std::this_thread::sleep_for(milliseconds{30});  // both wait for paths
    q.set_yield(true);                              // the switch alone would end them
    REQUIRE(eventually([&] { return returned.load() == 2; }, milliseconds{1500}));
    cancel.store(true);  // and the stop flag is what an exit path sets
    q.wake();
    for (auto& t : threads) t.join();
    CHECK(seen.size() == 0);
}

TEST_CASE("WarmQueue: no path is lost, however the producers and the threads that drain interleave",
          "[node][warm][queue][race]") {
    std::mt19937_64 seeds{20241016};
    size_t distinct_total = 0;
    for (int iteration = 0; iteration < 1500; ++iteration) {
        std::mt19937_64 rng{seeds()};
        const unsigned producers = 1 + static_cast<unsigned>(rng() % 5);
        const bool producers_drain = rng() % 2 == 0;  // a worker drains once it is done; or only others do
        const unsigned helpers = producers_drain ? static_cast<unsigned>(rng() % 3) : 1 + static_cast<unsigned>(rng() % 3);
        // No limit (0), or one that holds back some of the threads that drain (1 to one fewer than there are), or one that
        // does not (as many as there are, or more).
        const unsigned width = static_cast<unsigned>(rng() % (producers + helpers + 2));
        // What each producer publishes, in batches, over a universe small enough for the producers to overlap.
        std::vector<std::vector<std::vector<PathJob>>> plan(producers);
        std::set<uint64_t> expect;
        for (auto& batches : plan) {
            batches.resize(1 + rng() % 4);
            for (auto& b : batches) {
                const size_t n = rng() % 12;
                for (size_t k = 0; k < n; ++k) {
                    const uint64_t id = rng() % 40;
                    b.push_back(job(id));
                    expect.insert(id);
                }
            }
        }
        std::atomic<bool> cancel{false};
        WarmQueue q{producers, producers + helpers, &cancel, width};
        Seen seen;
        std::atomic<unsigned> inside{0}, peak{0};
        auto warm = [&](const PathJob& j) {
            const unsigned level = inside.fetch_add(1) + 1;
            for (unsigned p = peak.load(); p < level && !peak.compare_exchange_weak(p, level);) {
            }
            seen.add(number_of(j));
            if (j.second.bytes[31] % 5 == 0) std::this_thread::yield();
            inside.fetch_sub(1);
            return size_t{1};
        };
        std::atomic<bool> go{false};
        std::vector<std::thread> threads;
        for (unsigned p = 0; p < producers; ++p) {
            const uint64_t seed = rng();
            threads.emplace_back([&, p, seed] {
                std::mt19937_64 r{seed};
                while (!go.load()) std::this_thread::yield();
                for (const auto& b : plan[p]) {
                    if (r() % 3 == 0) std::this_thread::sleep_for(microseconds{static_cast<int64_t>(r() % 300)});
                    q.publish(b);
                    if (r() % 4 == 0) std::this_thread::yield();
                }
                if (r() % 3 == 0) std::this_thread::sleep_for(microseconds{static_cast<int64_t>(r() % 200)});
                q.producer_done();
                if (producers_drain) q.drain(warm);
            });
        }
        for (unsigned h = 0; h < helpers; ++h) {
            threads.emplace_back([&] {
                while (!go.load()) std::this_thread::yield();
                q.drain(warm);
            });
        }
        go.store(true);
        for (auto& t : threads) t.join();
        const std::vector<uint64_t> want{expect.begin(), expect.end()};
        const auto got = seen.sorted();
        if (got != want || q.distinct() != want.size() || q.taken() != want.size()) {
            FAIL("iteration " << iteration << ": " << got.size() << " paths warmed, " << want.size() << " published, "
                              << q.distinct() << " queued, " << q.taken() << " taken (" << producers << " producers, "
                              << helpers << " helpers, producers drain: " << producers_drain << ", width " << width << ")");
        }
        if (q.width() != 0 && peak.load() > q.width()) {
            FAIL("iteration " << iteration << ": " << peak.load() << " threads were warming at once, the width is " << q.width()
                              << " (" << producers << " producers, " << helpers << " helpers, producers drain: "
                              << producers_drain << ")");
        }
        distinct_total += want.size();
    }
    CHECK(distinct_total > 0);
}

TEST_CASE("WarmQueue: chunks follow the length of the queue and the number of threads, and keep the order",
          "[node][warm][queue]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 4, &cancel};
    CHECK(q.chunk_for(1) == 1);
    CHECK(q.chunk_for(7) == 1);
    CHECK(q.chunk_for(15) == 1);
    CHECK(q.chunk_for(16) == 2);
    CHECK(q.chunk_for(80) == 10);
    CHECK(q.chunk_for(100000) == WarmQueue::kMaxChunk);
    std::vector<PathJob> all;
    for (uint64_t i = 0; i < 200; ++i) all.push_back(job(i));
    q.publish(all);
    q.producer_done();
    std::vector<PathJob> chunk;
    std::vector<uint64_t> order;
    size_t last = WarmQueue::kMaxChunk, takes = 0;
    while (q.take(chunk)) {
        ++takes;
        CHECK(chunk.size() >= 1);
        CHECK(chunk.size() <= WarmQueue::kMaxChunk);
        CHECK(chunk.size() <= last);  // a queue that only shrinks hands out chunks that only shrink
        last = chunk.size();
        for (const auto& j : chunk) order.push_back(number_of(j));
    }
    CHECK(order.size() == 200);
    CHECK(std::is_sorted(order.begin(), order.end()));
    CHECK(takes < 200);  // chunked, not one by one
    CHECK(chunk.empty());
}

TEST_CASE("WarmQueue: the width is what was asked for, unless it could not bind, and sizes the chunks",
          "[node][warm][queue][width]") {
    std::atomic<bool> cancel{false};
    CHECK(WarmQueue{1, 8, &cancel}.width() == 0);      // none asked for
    CHECK(WarmQueue{1, 8, &cancel, 0}.width() == 0);
    CHECK(WarmQueue{1, 8, &cancel, 7}.width() == 7);   // fewer places than threads
    CHECK(WarmQueue{1, 8, &cancel, 8}.width() == 0);   // as many as there are: never binds
    CHECK(WarmQueue{1, 8, &cancel, 100}.width() == 0);
    CHECK(WarmQueue{1, 0, &cancel, 1}.width() == 0);   // no thread counted is one thread
    // The chunk is a share of the queue for the threads that can hold one: 24 of the 64.
    WarmQueue q{1, 64, &cancel, 24};
    CHECK(q.chunk_for(47) == 1);
    CHECK(q.chunk_for(96) == 2);
    CHECK(q.chunk_for(480) == 10);
    CHECK(q.chunk_for(100000) == WarmQueue::kMaxChunk);
    CHECK(WarmQueue{1, 64, &cancel}.chunk_for(480) == 3);  // no width: all 64 share it
}

TEST_CASE("WarmQueue: at most `width` threads hold a chunk at once, all of them do, and no path is lost to the wait",
          "[node][warm][queue][width]") {
    const unsigned width = GENERATE(1u, 2u, 3u, 5u);
    CAPTURE(width);
    constexpr unsigned kThreads = 8;
    constexpr uint64_t kPaths = 240;
    std::atomic<bool> cancel{false};
    WarmQueue q{1, kThreads, &cancel, width};
    REQUIRE(q.width() == width);
    std::vector<PathJob> all;
    for (uint64_t i = 0; i < kPaths; ++i) all.push_back(job(i));
    q.publish(all);
    q.producer_done();
    std::atomic<unsigned> inside{0}, peak{0}, arrivals{0};
    Seen seen;
    auto warm = [&](const PathJob& j) {
        const unsigned level = inside.fetch_add(1) + 1;
        for (unsigned p = peak.load(); p < level && !peak.compare_exchange_weak(p, level);) {
        }
        seen.add(number_of(j));
        // The first `width` paths wait for each other, so that the limit is reached on any machine; after that the paths take
        // the time a cold read does, and the threads beyond the width queue for a place.
        if (arrivals.fetch_add(1) < width) {
            const auto limit = Clock::now() + milliseconds{3000};
            while (inside.load() < width && Clock::now() < limit) std::this_thread::yield();
        } else {
            std::this_thread::sleep_for(microseconds{200});
        }
        inside.fetch_sub(1);
        return size_t{1};
    };
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < kThreads; ++i) threads.emplace_back([&] { q.drain(warm); });
    for (auto& t : threads) t.join();
    CHECK(peak.load() == width);  // the limit held, and was reached
    std::vector<uint64_t> want(kPaths);
    for (uint64_t i = 0; i < kPaths; ++i) want[i] = i;
    CHECK(seen.sorted() == want);
    CHECK(q.taken() == kPaths);
}

TEST_CASE("WarmQueue: a thread that goes on from one chunk to the next keeps its place, and one that waits for a place does not hold one",
          "[node][warm][queue][width]") {
    // Width 1, two threads, a producer that has not finished. The first thread takes a chunk and, in its warm function,
    // lets the second wait for the place; when the first has finished the chunk and asks for the next, the next goes to it
    // (the queue is not empty), not to the second, which goes on waiting; the second gets one only when the first has
    // nothing more to take and the producer publishes again.
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 2, &cancel, 1};
    std::vector<PathJob> chunk_a, chunk_b;
    // The two threads' records of whether they hold the one place. take() writes these, which is why the test can hand a
    // place back without knowing what the live limit says.
    bool a_holds{false}, b_holds{false};
    q.publish(jobs_of({1, 2}));  // chunk_for(2) = 2 / (2 * 1) = 1: one path at a time
    REQUIRE(q.take(chunk_a, &a_holds));
    CHECK(chunk_a.size() == 1);
    std::atomic<bool> b_has_it{false};
    std::thread b([&] {
        if (q.take(chunk_b, &b_holds)) b_has_it.store(true);  // waits: the one place is a's
    });
    std::this_thread::sleep_for(milliseconds{40});
    CHECK_FALSE(b_has_it.load());
    // a finishes its chunk and goes on: the second path is a's, and b has still got nothing.
    REQUIRE(q.take(chunk_a, &a_holds));
    CHECK(number_of(chunk_a.front()) == 2);
    std::this_thread::sleep_for(milliseconds{40});
    CHECK_FALSE(b_has_it.load());
    // Nothing is left and the producer is not done: a waits, with no place, and a publish gives its path to a or b, one
    // thread, not both.
    std::atomic<bool> a_back{false};
    std::vector<PathJob> chunk_a2;
    std::thread a([&] {
        if (q.take(chunk_a2, &a_holds)) a_back.store(true);
    });
    std::this_thread::sleep_for(milliseconds{40});
    CHECK_FALSE(a_back.load());
    CHECK_FALSE(b_has_it.load());
    q.publish(jobs_of({3}));
    REQUIRE(eventually([&] { return a_back.load() || b_has_it.load(); }));
    std::this_thread::sleep_for(milliseconds{40});
    CHECK(a_back.load() != b_has_it.load());  // one place, one thread
    // The one that has it gives it up, as a thread that leaves between two take()s does; the other never held one, and
    // the one that waits for the end of the work has nothing to give back. Looked at after the joins: the flags are what
    // the threads' last take() left them.
    q.producer_done();
    a.join();
    b.join();
    q.release(a_holds || b_holds);
    CHECK(q.taken() == 3);
}

TEST_CASE("WarmQueue: the stop flag ends a wait for a place, while the thread that holds it goes on to the end of its path",
          "[node][warm][queue][cancel][width]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 4, &cancel, 1, milliseconds{3000}};  // a backstop that this test would not wait out
    q.publish(jobs_of({1, 2, 3, 4, 5, 6}));  // the producer is not done either
    std::atomic<bool> release_holder{false}, holder_in{false};
    std::atomic<unsigned> started{0}, left{0};
    auto warm = [&](const PathJob&) {
        started.fetch_add(1);
        holder_in.store(true);
        while (!release_holder.load()) std::this_thread::sleep_for(microseconds{200});
        return size_t{1};
    };
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&] {
            q.drain(warm);
            left.fetch_add(1);
        });
    }
    REQUIRE(eventually([&] { return holder_in.load(); }));
    std::this_thread::sleep_for(milliseconds{30});
    CHECK(started.load() == 1);  // the others wait for the place
    CHECK(left.load() == 0);
    const auto t0 = Clock::now();
    cancel.store(true);
    q.wake();
    REQUIRE(eventually([&] { return left.load() == 3; }));
    CHECK(std::chrono::duration_cast<milliseconds>(Clock::now() - t0) < milliseconds{250});
    CHECK(started.load() == 1);  // none of the waiters began a path
    release_holder.store(true);
    for (auto& t : threads) t.join();
    CHECK(started.load() == 1);  // and the holder did not take another
}

TEST_CASE("WarmQueue: every wake-up a waiter relies on is sent, so none of them waits for the backstop",
          "[node][warm][queue][wake][width]") {
    // The backstop makes a missed wake-up cost a few milliseconds instead of a hang, which hides it; here it is 3 s, and
    // what a wake-up should take is well under a second even on a busy machine.
    constexpr milliseconds kLong{3000};
    constexpr milliseconds kPrompt{800};
    std::atomic<bool> cancel{false};
    SECTION("a publish wakes a thread that waits for paths") {
        WarmQueue q{1, 2, &cancel, 0, kLong};
        Seen seen;
        std::thread t([&] {
            q.drain([&](const PathJob& j) {
                seen.add(number_of(j));
                return size_t{1};
            });
        });
        std::this_thread::sleep_for(milliseconds{40});  // it waits
        q.publish(jobs_of({1}));
        CHECK(eventually([&] { return seen.size() == 1; }, kPrompt));
        q.producer_done();
        t.join();
    }
    SECTION("a publish wakes a thread that waits for paths, when a width leaves a place free") {
        WarmQueue q{1, 3, &cancel, 2, kLong};
        Seen seen;
        std::vector<std::thread> threads;
        for (int i = 0; i < 3; ++i) {
            threads.emplace_back([&] {
                q.drain([&](const PathJob& j) {
                    seen.add(number_of(j));
                    return size_t{1};
                });
            });
        }
        std::this_thread::sleep_for(milliseconds{40});  // all three wait
        q.publish(jobs_of({1}));
        CHECK(eventually([&] { return seen.size() == 1; }, kPrompt));
        q.publish(jobs_of({2}));
        CHECK(eventually([&] { return seen.size() == 2; }, kPrompt));
        q.producer_done();
        for (auto& t : threads) t.join();
    }
    SECTION("the last producer's end wakes the threads that wait for paths") {
        WarmQueue q{1, 3, &cancel, 0, kLong};
        std::atomic<unsigned> left{0};
        std::vector<std::thread> threads;
        for (int i = 0; i < 3; ++i) {
            threads.emplace_back([&] {
                q.drain([](const PathJob&) { return size_t{1}; });
                left.fetch_add(1);
            });
        }
        std::this_thread::sleep_for(milliseconds{40});
        CHECK(left.load() == 0);
        q.producer_done();
        CHECK(eventually([&] { return left.load() == 3; }, kPrompt));
        for (auto& t : threads) t.join();
    }
    SECTION("a thread that leaves with its place wakes one that waits for it") {
        WarmQueue q{1, 2, &cancel, 1, kLong};
        std::vector<PathJob> mine, theirs;
        bool mine_holds{false}, theirs_holds{false};
        q.publish(jobs_of({1, 2}));
        REQUIRE(q.take(mine, &mine_holds));  // the one place
        std::atomic<bool> got{false};
        std::thread t([&] {
            if (q.take(theirs, &theirs_holds)) got.store(true);
        });
        std::this_thread::sleep_for(milliseconds{40});
        CHECK_FALSE(got.load());  // paths queued, no place
        q.release(mine_holds);    // the holder leaves, as a throw or a stop would have it
        CHECK(eventually([&] { return got.load(); }, kPrompt));
        t.join();
    }
    SECTION("the end of the work wakes the threads that waited for a place") {
        // Width 1: one thread warms (50 ms a path) and two wait for the place. When the last path has been taken and
        // warmed, the two have nothing to wait for, and the thread that finds the queue empty and every producer done says so.
        WarmQueue q{1, 3, &cancel, 1, kLong};
        q.publish(jobs_of({1, 2, 3}));
        q.producer_done();
        std::atomic<unsigned> left{0};
        std::vector<std::thread> threads;
        for (int i = 0; i < 3; ++i) {
            threads.emplace_back([&] {
                q.drain([](const PathJob&) {
                    std::this_thread::sleep_for(milliseconds{50});
                    return size_t{1};
                });
                left.fetch_add(1);
            });
        }
        CHECK(eventually([&] { return left.load() == 3; }, milliseconds{1500}));  // 150 ms of warming, not the backstop
        for (auto& t : threads) t.join();
        CHECK(q.taken() == 3);
    }
}

TEST_CASE("WarmQueue: a throw out of the warm function gives its place back, and the others go on",
          "[node][warm][queue][width]") {
    std::atomic<bool> cancel{false};
    WarmQueue q{1, 2, &cancel, 1};
    q.publish(jobs_of({1, 2, 3}));  // chunk_for(3) = 1 at width 1
    q.producer_done();
    Seen seen;
    std::atomic<unsigned> thrown{0};
    auto warm = [&](const PathJob& j) {
        seen.add(number_of(j));
        if (thrown.fetch_add(1) == 0) throw std::runtime_error{"the first path fails"};
        return size_t{1};
    };
    std::atomic<unsigned> done{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&] {
            try {
                q.drain(warm);
            } catch (const std::runtime_error&) {
            }
            done.fetch_add(1);
        });
    }
    REQUIRE(eventually([&] { return done.load() == 2; }));
    for (auto& t : threads) t.join();
    CHECK(seen.sorted() == std::vector<uint64_t>{1, 2, 3});  // the one that threw was the first, and the rest were warmed
    CHECK(q.taken() == 3);
}

TEST_CASE("JobSet: many threads inserting overlapping paths agree on what is new", "[node][warm][queue][race]") {
    JobSet set;
    constexpr unsigned kThreads = 6;
    constexpr uint64_t kUniverse = 3000;
    std::atomic<size_t> fresh{0};
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            std::mt19937_64 rng{t + 1};
            size_t mine = 0;
            for (uint64_t i = 0; i < 4 * kUniverse; ++i) mine += set.insert(job(rng() % kUniverse)) ? 1u : 0u;
            fresh.fetch_add(mine);
        });
    }
    for (auto& t : threads) t.join();
    CHECK(fresh.load() == set.size());  // each path was new to exactly one thread
    CHECK(set.size() <= kUniverse);
    CHECK(set.size() > kUniverse * 9 / 10);
}

TEST_CASE("summarize: the figures taken from the threads' times", "[node][warm][queue]") {
    // Four threads' times on a clock of our own making: t0 = 0; durations in ms.
    using C = WarmTimes::clock;
    const C::time_point t0 = C::now();
    auto at = [&](int ms) { return t0 + milliseconds{ms}; };
    std::vector<WarmSlot> slots(5);
    slots[0].exec_end = at(10);  // a worker: ran until 10, warmed from 12 to 40, in 3 calls, 20 ms of it inside them
    slots[0].warm.first = at(12);
    slots[0].warm.last = at(40);
    slots[0].warm.busy = milliseconds{20};
    slots[0].warm.jobs = 3;
    slots[1].exec_end = at(30);  // the last worker to run a transaction: until 30; warmed 31 to 36, 4 ms
    slots[1].warm.first = at(31);
    slots[1].warm.last = at(36);
    slots[1].warm.busy = milliseconds{4};
    slots[1].warm.jobs = 2;
    slots[2].warm.first = at(5);  // a thread that ran nothing: 6 ms in 1 call
    slots[2].warm.last = at(11);
    slots[2].warm.busy = milliseconds{6};
    slots[2].warm.jobs = 1;
    slots[3].exec_end = at(8);  // a worker that warmed nothing
    // slots[4]: never ran
    const auto s = summarize(slots, t0);
    CHECK(s.threads == 3);
    CHECK(s.done == 6);
    CHECK(s.max_us == 20000);
    CHECK(s.mean_us == 10000);  // (20 + 4 + 6) / 3
    CHECK(s.span_us == 40000);  // t0 to the end of the last warm
    CHECK(s.tail_us == 10000);  // the last transaction ended at 30, the last warm at 40
    // A warm that ended before the last transaction has no tail.
    slots[0].warm.last = at(25);
    CHECK(summarize(slots, t0).tail_us == 6000);  // 36 - 30: the later of the two warms is now slots[1]'s
    slots[1].warm.last = at(28);
    CHECK(summarize(slots, t0).tail_us == 0);
    // Nothing warmed: nothing to report.
    const auto none = summarize(std::vector<WarmSlot>(3), t0);
    CHECK(none.threads == 0);
    CHECK(none.span_us == 0);
    CHECK(none.tail_us == 0);
}


// ------------------------------------------------------------------------------------------ the pipeline, end to end

namespace {

struct TempDb {
    std::filesystem::path path;
    bool hash_nodes{true};  //!< write_hash_nodes
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        // The process id too: ctest runs each test case as a process of its own, and in parallel.
        path = std::filesystem::temp_directory_path() /
               ("z6m_warmq_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    std::unique_ptr<HostDb> open(uint32_t max_readers = 0) const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;  // the tests do not need 2 TB of address space
        o.retention = 8;
        o.write_hash_nodes = hash_nodes;
        if (max_readers != 0) o.max_readers = max_readers;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

void commit(HostDb& db, const BlockWriteSet& ws) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    REQUIRE(db.commit_block(*w, ws).has_value());
    REQUIRE(w->commit().has_value());
}

BlockWriteSet make_ws(uint64_t number, const evmc::bytes32& block_hash, const evmc::bytes32& parent_hash) {
    BlockWriteSet ws{};
    ws.number = number;
    ws.block_hash = block_hash;
    ws.header.number = number;
    ws.header.parent_hash = parent_hash;
    return ws;
}

//! A chain in which every rule of the merge is in force from the first block, so that a block needs no proof of work.
silkworm::ChainConfig test_chain() {
    silkworm::ChainConfig c;
    c.chain_id = 1337;
    c.homestead_block = c.tangerine_whistle_block = c.spurious_dragon_block = c.byzantium_block = 0;
    c.constantinople_block = c.petersburg_block = c.istanbul_block = c.muir_glacier_block = c.berlin_block = 0;
    c.london_block = c.arrow_glacier_block = c.gray_glacier_block = 0;
    c.terminal_total_difficulty = 0;
    c.merge_netsplit_block = 0;
    c.shanghai_time = 0;
    return c;
}

silkworm::BlockHeader base_header() {
    silkworm::BlockHeader h;
    h.number = 1;
    h.ommers_hash = silkworm::kEmptyListHash;
    h.state_root = silkworm::kEmptyRoot;
    h.transactions_root = silkworm::kEmptyRoot;
    h.receipts_root = silkworm::kEmptyRoot;
    h.withdrawals_root = silkworm::kEmptyRoot;
    h.gas_limit = 30'000'000;
    h.gas_used = 15'000'000;
    h.timestamp = 1000;
    h.base_fee_per_gas = 1'000'000'000;
    return h;
}

using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

const evmone::crypto::secp256k1::AffinePoint& generator() {
    using namespace intx::literals;
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

//! A sender with a real secp256k1 key (a deterministic nonce), so that the pipeline recovers it as it would on the wire.
struct Signer {
    intx::uint256 d;
    evmc::address address;

    explicit Signer(uint64_t seed) {
        const std::string tag = "z6m warm queue test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes) % (Curve::ORDER - 1) + 1;
        address = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), d)));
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
            if (sv > n / 2) {  // EIP-2: the low half; the other root flips the parity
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

//! A 21,000-gas transfer of `value` wei.
silkworm::Transaction transfer(const Signer& from, uint64_t nonce, const evmc::address& to, uint64_t value) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 21000;
    tx.to = to;
    tx.value = value;
    from.sign(tx);
    return tx;
}

//! A block of `txs` and `withdrawals`: each transaction uses `gas[i]` (21,000, a plain transfer, if no list is given) and
//! logs nothing.
silkworm::Block make_tx_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                              std::vector<silkworm::Transaction> txs, const evmc::bytes32& state_root,
                              const std::vector<uint64_t>& gas = {}) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    b.transactions = std::move(txs);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = addr(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        const auto& tx = b.transactions[i];
        cumulative += gas.empty() ? 21000 : gas[i];
        silkworm::Receipt r;
        r.type = tx.type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    h.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    h.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    h.number = parent.number + 1;
    h.gas_limit = parent.gas_limit;
    h.timestamp = parent.timestamp + 12;
    h.prev_randao = word(h.number);
    h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
    h.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    return b;
}

//! A contract that reads the storage slot named by the first word of its call data and then sets it to 1.
//!   PUSH0 CALLDATALOAD DUP1 SLOAD POP PUSH1 1 SWAP1 SSTORE STOP
const Bytes kRuntime{0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
//! Its creation code: copies the runtime code (the last ten bytes) to memory and returns it.
Bytes init_code() {
    Bytes c{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    c += kRuntime;
    return c;
}
//! What they cost, Shanghai rules. Creation: 53,000 + 308 for the 20 bytes of data + 2 for the initcode word + 22 for the
//! constructor + 2,000 for the code deposit. A call with a slot of 1 to 255: 21,000 + 140 for the data (31 zero bytes and
//! one other) + the code (2 + 3 + 3 + 2,100 for a cold SLOAD + 2 + 3 + 3 + 20,000 for setting a slot to 1).
constexpr uint64_t kCreateGas = 55'332;
constexpr uint64_t kCallGas = 43'256;
//! A contract that reads the storage slot named by its call data and writes nothing:
//! PUSH0 CALLDATALOAD DUP1 SLOAD POP STOP, padded to kRuntime's ten bytes (the bytes after STOP never run) so that its
//! creation costs kCreateGas too. Its cost: 21,000 + 140 for the data + 2 + 3 + 3 + 2,100 for a cold SLOAD + 2 for POP.
const Bytes kRuntimeRo{0x5f, 0x35, 0x80, 0x54, 0x50, 0x00, 0x50, 0x50, 0x50, 0x50};
Bytes init_code_ro() {
    Bytes c{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    c += kRuntimeRo;
    return c;
}

silkworm::Transaction create_contract(const Signer& from, uint64_t nonce) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 100'000;
    tx.set_data(init_code());
    from.sign(tx);
    return tx;
}

//! The creation transaction that deploys the read-only runtime (kRuntimeRo).
silkworm::Transaction create_contract_ro(const Signer& from, uint64_t nonce) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 100'000;
    tx.set_data(init_code_ro());
    from.sign(tx);
    return tx;
}

//! A call that sets the slot `slot` (1 to 255) of the contract.
silkworm::Transaction call_contract(const Signer& from, uint64_t nonce, const evmc::address& contract, uint8_t slot) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 60'000;
    tx.to = contract;
    Bytes d(32, 0);
    d[31] = slot;
    tx.set_data(std::move(d));
    from.sign(tx);
    return tx;
}

//! The path of an account, as a worker keys it: the account trie (no owner) at the hash of the address.
PathJob account_path(const evmc::address& a) {
    return PathJob{evmc::bytes32{}, std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{a.bytes, 20}))};
}

//! The path of a storage slot of `owner`, as a worker keys it.
PathJob slot_path(const evmc::address& owner, uint8_t slot) {
    Bytes key(32, 0);
    key[31] = slot;
    return PathJob{account_path(owner).second,
                   std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{key.data(), key.size()}))};
}

//! What --warm-reads' class probe saw: the classes each path was warmed in (bit set) and how many paths each class
//! warmed.
struct ClassProbe {
    std::mutex mu;
    std::map<PathJob, unsigned> mask;  //!< path -> 1 << class
    std::array<unsigned, 3> n{};       //!< per class: read-only, written, late

    void hit(const PathJob& j, uint8_t c) {
        std::lock_guard lk{mu};
        mask[j] |= 1u << c;
        ++n[c];
    }
    bool warmed_as(const PathJob& j, uint8_t c) {
        std::lock_guard lk{mu};
        const auto it = mask.find(j);
        return it != mask.end() && (it->second & (1u << c)) != 0;
    }
    void forget() {
        std::lock_guard lk{mu};
        mask.clear();
        n = {};
    }
};

//! What the speculative warming did, as BlockPipeline's hook saw it: every path it was about to warm, and a delay in
//! place of a cold read.
struct Probe {
    std::mutex mu;
    std::map<PathJob, unsigned> warmed;          //!< path -> times it was warmed
    std::map<PathJob, Clock::time_point> first;  //!< path -> when it was first warmed
    Clock::time_point started{};                 //!< when the run began (set by Rig::run, before any thread is told)
    std::atomic<uint64_t> calls{0};
    std::atomic<bool> returned{false};   //!< execute() has returned: a call after this outlived its block
    std::atomic<uint64_t> late{0};
    std::atomic<int> delay_us{0};        //!< each warm takes this long...
    bool only_slow{false};               //!< ...or, if set, only the paths in `slow`
    std::set<PathJob> slow;              //!< written before a run, read by the threads during it
    std::atomic<unsigned> fail_every{0};  //!< if set, every n-th path throws, as a read that fails would
    std::atomic<unsigned> failed{0};      //!< ...and this many have

    void hit(const PathJob& j) {
        if (returned.load()) late.fetch_add(1);
        const uint64_t n = calls.fetch_add(1) + 1;
        {
            std::lock_guard lk{mu};
            ++warmed[j];
            first.try_emplace(j, Clock::now());
        }
        const int d = delay_us.load();
        if (d > 0 && (!only_slow || slow.count(j) != 0)) std::this_thread::sleep_for(microseconds{d});
        const unsigned every = fail_every.load();
        if (every != 0 && n % every == 0) {
            failed.fetch_add(1);
            throw std::runtime_error{"the warm hook was told to fail"};
        }
    }
    void forget() {
        std::lock_guard lk{mu};
        warmed.clear();
        first.clear();
        calls.store(0);
    }
    std::map<PathJob, unsigned> snapshot() {
        std::lock_guard lk{mu};
        return warmed;
    }
};

//! A pipeline as the node runs it (speculative workers with reuse, the cross-block node cache, the witness), with the
//! shared warming.
struct Rig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::shared_ptr<Probe> probe = std::make_shared<Probe>();
    BlockPipeline::TestHooks hooks;  // the pipeline points at this: it must outlive the pipeline
    std::unique_ptr<BlockPipeline> pipe;
    unsigned width_asked{0};  //!< the Config::warm_width the pipeline runs at
    bool async_commit{false};  //!< Config::async_commit; run() joins the commit as the next block's execute does

    //! `width` (if not negative): Config::warm_width; otherwise the node's default.
    //! `rounds_asked` (when not 4): Config::pool_prewarm_threads, to ask the reader budget for more than it holds.
    Rig(const char* tag, unsigned workers, uint32_t max_readers = 0, unsigned reuse = 2, int width = -1,
        bool skip_warmed = false, unsigned rounds_asked = 4, bool hash_nodes = true, bool rwo = false,
        const std::function<void(BlockPipeline::Config&)>& tune = {})
        : tmp{tag} {
        tmp.hash_nodes = hash_nodes;
        db = tmp.open(max_readers);
        auto ws = make_ws(1, evmc::bytes32{}, evmc::bytes32{});
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        commit(*db, ws);
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = true;
        pc.keep_witness = 0;
        pc.async_commit = false;
        pc.pool_prewarm_threads = rounds_asked;
        pc.prefetch_threads = 4;
        pc.prewarm_threads = workers;
        pc.reuse_mode = reuse;
        pc.shared_node_cache_bytes = size_t{64} << 20;
        pc.prefetch_skip_warmed = skip_warmed;
        pc.witness_defer = rwo;  // --root-writes-only needs the deferred witness
        pc.root_writes_only = rwo;
        if (width >= 0) pc.warm_width = static_cast<unsigned>(width);
        if (tune) tune(pc);
        async_commit = pc.async_commit;
        width_asked = pc.warm_width;
        pc.test_hooks = &hooks;
        hooks.warm_probe_for_test = [p = probe](const PathJob& j) { p->hit(j); };
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
    }

    silkworm::BlockHeader header(uint64_t n) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rlp = db->get_header_rlp(*rt, n);
        REQUIRE(rlp.has_value());
        silkworm::BlockHeader h;
        ByteView v{*rlp};
        REQUIRE(silkworm::rlp::decode(v, h));
        return h;
    }
    Bytes witness(uint64_t n) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto w = db->get_witness(*rt, n);
        return w ? *w : Bytes{};
    }
    std::string state(const std::vector<evmc::address>& accounts) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        std::string s;
        for (const auto& a : accounts) {
            const auto r = db->get_account(*rt, a);
            s += r ? std::to_string(r->nonce) + ":" + intx::to_string(r->balance) : "none";
            s += ";";
        }
        return s;
    }

    //! One block, with the hook's books kept for it alone, and how long it took.
    BlockPipeline::Outcome run(const silkworm::Block& b, std::chrono::microseconds* took = nullptr) {
        probe->forget();
        probe->late.store(0);
        probe->returned.store(false);
        silkworm::Block copy = b;
        const auto t0 = Clock::now();
        probe->started = t0;
        auto out = pipe->execute(std::move(copy));
        if (async_commit) REQUIRE(pipe->sync().has_value());  // the next block's execute joins the commit, as the node's does
        if (took != nullptr) *took = std::chrono::duration_cast<microseconds>(Clock::now() - t0);
        probe->returned.store(true);
        return out;
    }
};

using Status = BlockPipeline::Outcome::Status;

//! Pipelines over the same chain, fed the same blocks: [0] as the node runs it, and, if asked, one at a width of 2
//! and one whose prefetch leaves out what the warming walked.
struct Twins {
    std::vector<Signer> signers;
    std::vector<evmc::address> recipients, universe;
    std::vector<uint64_t> nonces;
    std::vector<std::unique_ptr<Rig>> rigs;
    std::vector<std::vector<BlockPipeline::Outcome>> history;  // per rig, per block
    uint64_t number{1};
    size_t blocks_with_repeats{0};

    explicit Twins(unsigned workers, size_t senders = 5, bool narrow = false,
                   bool with_skip = false) {
        rigs.push_back(std::make_unique<Rig>("on", workers));
        if (narrow) rigs.push_back(std::make_unique<Rig>("narrow", workers, 0, 2, /*width=*/2));
        // --prefetch-skip-warmed: the shared warming, and a prefetch that leaves out what it walked.
        if (with_skip) rigs.push_back(std::make_unique<Rig>("skip", workers, 0, 2, -1, /*skip_warmed=*/true));
        history.resize(rigs.size());
        for (uint64_t i = 1; i <= senders; ++i) signers.emplace_back(i);
        for (const auto& s : signers) universe.push_back(s.address);
        for (uint64_t i = 0; i < 12; ++i) {
            recipients.push_back(addr(500 + i));
            universe.push_back(recipients.back());
        }
        universe.push_back(addr(7));  // the beneficiary
        nonces.assign(signers.size(), 0);
    }

    //! Block 2 funds the senders (a withdrawal is paid in gwei).
    void fund() {
        std::vector<silkworm::Withdrawal> w;
        for (size_t i = 0; i < signers.size(); ++i) w.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
        run(w, {});
    }

    //! `n` transfers from random senders, in nonce order per sender, to random recipients.
    std::vector<silkworm::Transaction> random_txs(std::mt19937_64& rng, size_t n) {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            txs.push_back(transfer(signers[s], nonces[s]++, recipients[rng() % recipients.size()], 1 + rng() % 1000));
        }
        return txs;
    }

    void set_delay(int us, const std::set<PathJob>* only) {
        for (auto& r : rigs) {
            r->probe->delay_us.store(us);
            r->probe->only_slow = only != nullptr;
            if (only != nullptr) r->probe->slow = *only;
        }
    }

    //! The block as the chain has it (its root is found by running it once with a wrong one, and no delay), run on every
    //! rig: everything they produce must be the same.
    void run(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
             const std::vector<uint64_t>& gas = {}) {
        const auto parent = rigs[0]->header(number);
        const int delay = rigs[0]->probe->delay_us.load();
        rigs[0]->probe->delay_us.store(0);
        const auto probe = rigs[0]->run(make_tx_block(parent, w, txs, evmc::bytes32{}, gas));
        rigs[0]->probe->delay_us.store(delay);
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_tx_block(parent, w, txs, probe.state_root, gas);
        std::vector<std::map<PathJob, unsigned>> warmed;
        for (size_t k = 0; k < rigs.size(); ++k) {
            REQUIRE(rigs[k]->header(number) == parent);
            auto out = rigs[k]->run(block);
            INFO("rig " << k << ", block " << number + 1 << ": " << out.validation_error);
            REQUIRE(out.status == Status::kValid);
            CHECK_FALSE(out.reuse_fallback);
            warmed.push_back(rigs[k]->probe->snapshot());
            CHECK(rigs[k]->probe->late.load() == 0);
            history[k].push_back(std::move(out));
        }
        ++number;
        for (size_t k = 0; k < rigs.size(); ++k) {
            const auto& out = history[k].back();
            const auto& base = history[0].back();
            INFO("rig " << k << ", block " << number);
            CHECK(out.state_root == base.state_root);
            CHECK(out.witness_bytes == base.witness_bytes);
            CHECK(rigs[k]->witness(number) == rigs[0]->witness(number));
            CHECK_FALSE(rigs[k]->witness(number).empty());
            CHECK(rigs[k]->state(universe) == rigs[0]->state(universe));
            CHECK(rigs[k]->header(number) == rigs[0]->header(number));

            // The same paths were published, once each by the worker that touched them: the lists are the same
            // multiset, and counted the same way everywhere. Which worker runs what depends on which chains the
            // workers happened to claim, so only the distinct paths are the same, and no list is shorter than that.
            const auto& u = out.us;
            CHECK(out.prewarm_keys >= base.us.warm_distinct);
            CHECK(u.warm_jobs == out.prewarm_keys);
            CHECK(u.warm_distinct == base.us.warm_distinct);
            CHECK(u.warm_distinct <= u.warm_jobs);
            if (txs.size() >= 4) {  // a block with fewer is not speculated
                // The cap in force (the node's 24 for the rigs that were not given one), and what the paths warmed at
                // once can have reached: a thread in the warm function is one that holds a chunk.
                const unsigned cap = rigs[k]->width_asked;
                CHECK(u.warm_width == cap);
                CHECK(u.warm_peak >= 1);
                if (cap != 0) CHECK(u.warm_peak <= cap);
                // Shared, each distinct path once.
                CHECK(u.warm_done == u.warm_distinct);
                CHECK(rigs[k]->probe->calls.load() == u.warm_done);
                CHECK(u.warm_threads >= 1);
                CHECK(u.warm_mean <= u.warm_max);
                CHECK(u.warm_max <= u.warm_span);
                CHECK(u.warm_tail <= u.warm_span);
            } else {
                CHECK(u.warm_width == 0u);
                CHECK(u.warm_peak == 0u);
                CHECK(u.warm_jobs == 0);
                CHECK(u.warm_done == 0);
                CHECK(u.warm_threads == 0);
                CHECK(u.warm_span == 0);
            }
            // And they are the same paths, warmed: nothing published was left out of the queue, nothing else put in.
            std::set<PathJob> paths, base_paths;
            for (const auto& [p, n] : warmed[k]) {
                paths.insert(p);
                CHECK(n == 1u);  // a path a worker touched a second time is not published again
            }
            for (const auto& [p, n] : warmed[0]) base_paths.insert(p);
            CHECK(paths == base_paths);
            CHECK(paths.size() == u.warm_distinct);
        }
        if (history[0].back().us.warm_distinct < history[0].back().us.warm_jobs) ++blocks_with_repeats;
    }
};

//! PUSH32 with its opcode, for the BLOCKHASH runtimes below.
Bytes push32_bytes(const evmc::bytes32& h) {
    Bytes b;
    b.push_back(0x7f);
    b.insert(b.end(), h.bytes, h.bytes + 32);
    return b;
}

//! The creation code that deploys `runtime`: CODECOPY it out of itself and return it.
Bytes create_init(const Bytes& runtime) {
    REQUIRE(runtime.size() <= 255);
    Bytes c{0x60, static_cast<uint8_t>(runtime.size()), 0x60, 0x0c, 0x60, 0x00, 0x39,
            0x60, static_cast<uint8_t>(runtime.size()), 0x60, 0x00, 0xf3};
    c += runtime;
    return c;
}

//! A store whose headers begin at block `first` (2: a snapshot import's short window, the window's first
//! block missing; 0: the control's, a full window) and the pipeline over it, with the seal the BLOCKHASH
//! tests share: the block is run on a state whose window knows `knows` -- the builder's node -- so its
//! gas, receipts root, bloom and root are what a good block's header carries.
struct BhStore {
    static constexpr uint64_t kHead = 16;
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<BlockPipeline> pipe;
    evmc_revision rev{};
    std::vector<silkworm::BlockHeader> hdr;  // first..kHead

    BhStore(const char* tag, uint64_t first, uint8_t reuse_mode = 0, unsigned prewarm = 1) : tmp{tag} {
        db = tmp.open();
        rev = chain.revision(0, 0);
        hdr.resize(kHead - first + 1);
        {
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            for (uint64_t n = first; n <= kHead; ++n) {
                auto& h = hdr[n - first];
                h.number = n;
                h.ommers_hash = silkworm::kEmptyListHash;
                h.parent_hash = n == first ? evmc::bytes32{} : hdr[n - first - 1].hash();
                h.gas_limit = 30'000'000;
                h.gas_used = 15'000'000;
                h.timestamp = 1000 + 12 * n;
                h.base_fee_per_gas = intx::uint256{1'000'000'000u};
                h.state_root = silkworm::kEmptyRoot;
                h.transactions_root = silkworm::kEmptyRoot;
                h.receipts_root = silkworm::kEmptyRoot;
                h.withdrawals_root = silkworm::kEmptyRoot;
                Bytes hr;
                silkworm::rlp::encode(hr, h);
                REQUIRE(db->put_header(*w, n, ByteView{hr}).has_value());
                REQUIRE(db->put_canonical(*w, n, h.hash()).has_value());
            }
            BlockWriteSet ws = make_ws(kHead, hdr.back().hash(), hdr[hdr.size() - 2].hash());
            ws.header = hdr.back();
            ws.block_hash = hdr.back().hash();
            ws.state_root = silkworm::kEmptyRoot;
            REQUIRE(db->commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.emit_witness = true;
        pc.keep_witness = 0;
        pc.async_commit = false;
        pc.reuse_mode = reuse_mode;
        pc.prewarm_threads = prewarm;
        pc.pool_prewarm_threads = 1;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
    }

    //! The block's parent, as the store has it.
    silkworm::BlockHeader parent() {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rlp = db->get_header_rlp(*rt, pipe->head().number);
        REQUIRE(rlp.has_value());
        silkworm::BlockHeader h;
        ByteView v{*rlp};
        REQUIRE(silkworm::rlp::decode(v, h));
        rt->abort();
        return h;
    }

    //! Runs `b` on a state whose window knows `knows` and seals its header from that run: the gas, the
    // receipts root and the bloom of the builder's run, and the state root a RootChecker over it computes.
    void seal(silkworm::Block& b, const silkworm::BlockHeader& parent,
              const std::pair<uint64_t, evmc::bytes32>* knows) {
        if (!b.header.withdrawals_root) b.header.withdrawals_root = silkworm::kEmptyRoot;
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        auto blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(s.sanitize());
        DbHostBackend backend{*db, *rt};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        if (knows != nullptr) s.insert_block_hash(knows->first, knows->second);
        auto rules = silkworm::protocol::rule_set_factory(chain);
        REQUIRE(rules != nullptr);
        // pre_validate_block_body first: the pipeline's insert_block runs it, and it sets the
        // calldata non-zero count the intrinsic gas reads -- without it the run's gas is not the
        // pipeline's.
        REQUIRE(rules->pre_validate_block_body(b, s) == silkworm::ValidationResult::kOk);
        silkworm::ExecutionProcessor proc{b, *rules, s, chain};
        std::vector<silkworm::Receipt> receipts;
        (void)proc.execute_block(receipts);
        b.header.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
        b.header.receipts_root = receipts.empty()
                                     ? silkworm::kEmptyRoot
                                     : silkworm::trie::root_hash(receipts, [](Bytes& to, const silkworm::Receipt& r) {
                                           silkworm::rlp::encode(to, r);
                                       });
        silkworm::Bloom bloom{};
        for (const auto& r : receipts) silkworm::join(bloom, r.bloom);
        b.header.logs_bloom = bloom;
        CollectingNodeSink sink;
        RootChecker rc{s};
        rc.set_node_sink(&sink);
        const auto res = rc.check(b.header, rev);
        REQUIRE(res.missing_nodes == 0);
        b.header.state_root = res.computed_root;
        rt->abort();
    }

    //! A block the two runs agree on, through the pipeline: it must go VALID.
    void run_good(silkworm::Block b, const silkworm::BlockHeader& parent,
                  const std::pair<uint64_t, evmc::bytes32>* knows = nullptr) {
        seal(b, parent, knows);
        const auto block_number = b.header.number;
        auto out = pipe->execute(std::move(b));
        INFO("block " << block_number << ": " << out.validation_error);
        REQUIRE(out.status == Status::kValid);
    }

    silkworm::Transaction call_tx(const Signer& from, uint64_t nonce, const evmc::address& to,
                                 const Bytes& data) const {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = nonce;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = 100'000;
        tx.to = to;
        tx.set_data(data);
        from.sign(tx);
        return tx;
    }

    //! A zero-value self-transfer, for a block the speculation admits.
    silkworm::Transaction ping_tx(const Signer& from, uint64_t nonce) const {
        return transfer(from, nonce, from.address, 0);
    }

    //! The creation transaction that deploys `init`.
    silkworm::Transaction create_tx(const Signer& from, uint64_t nonce, const Bytes& init) const {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = nonce;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = 300'000;
        tx.set_data(init);
        from.sign(tx);
        return tx;
    }
};

}  // namespace

TEST_CASE("BlockPipeline: the warming's defaults", "[node][warm][pipeline]") {
    const BlockPipeline::Config c{};
    CHECK(c.warm_width == 24);
    CHECK(c.test_hooks == nullptr);
}

// A BLOCKHASH read in the legal range that the store cannot answer -- right after a snapshot import
// the window is shorter than the 256 blocks -- used to come back zero and let the root check blame the
// block: a payload the block's builder had sealed with the real hash came out INVALID and the consensus
// layer was told a good block was bad. The window's legal-range miss now flags ancestor_missing(), and
// the pipeline answers missing data, the way it answers missing nodes. The store here is that shape: the
// headers start at block 2 (the database "starts above the window's first block") and the block's
// transaction asks BLOCKHASH(0), one block below what it has. Its seal carries the root of a run whose
// window knows the hash -- what a builder's node had.
TEST_CASE("BlockPipeline: a legal BLOCKHASH below the store's headers is missing data, not an invalid block",
          "[node][warm][pipeline][blockhash]") {
    // The runtime code the block's create deploys: the 32 bytes BLOCKHASH(0) pushes, RETURNed as the code.
    //   PUSH1 0 BLOCKHASH PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    const Bytes kInit{0x60, 0x00, 0x40, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3};
    // The hash the builder's node had for block 0, which this store has no header of. 0x01..01 keeps the
    // deployed code off the 0xef prefix EIP-3541 refuses.
    const evmc::bytes32 kZeroHash{0x01};
    const Signer sender{77};
    const silkworm::ChainConfig chain = test_chain();
    const evmc_revision rev = chain.revision(0, 0);

    TempDb tmp{"bh"};
    auto db = tmp.open();
    // Headers 2..16 over an empty state, chained; the head is 16 and the state is the pre-state of 17.
    silkworm::BlockHeader chain_hdr[15];
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (uint64_t n = 2; n <= 16; ++n) {
            auto& h = chain_hdr[n - 2];
            h.number = n;
            h.ommers_hash = silkworm::kEmptyListHash;
            h.parent_hash = n == 2 ? evmc::bytes32{} : chain_hdr[n - 3].hash();
            h.gas_limit = 30'000'000;
            h.gas_used = 15'000'000;
            h.timestamp = 1000 + 12 * n;
            h.base_fee_per_gas = intx::uint256{1'000'000'000u};
            h.state_root = silkworm::kEmptyRoot;
            h.transactions_root = silkworm::kEmptyRoot;
            h.receipts_root = silkworm::kEmptyRoot;
            h.withdrawals_root = silkworm::kEmptyRoot;
            Bytes hr;
            silkworm::rlp::encode(hr, h);
            REQUIRE(db->put_header(*w, n, ByteView{hr}).has_value());
            REQUIRE(db->put_canonical(*w, n, h.hash()).has_value());
        }
        BlockWriteSet ws = make_ws(16, chain_hdr[14].hash(), chain_hdr[13].hash());
        ws.header = chain_hdr[14];
        ws.block_hash = chain_hdr[14].hash();
        ws.state_root = silkworm::kEmptyRoot;
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
    }
    BlockPipeline::Config pc{};
    pc.chain = &chain;
    pc.emit_witness = true;
    pc.keep_witness = 0;
    pc.async_commit = false;
    pc.reuse_mode = 0;
    pc.prewarm_threads = 1;
    pc.pool_prewarm_threads = 1;
    BlockPipeline pipe{*db, pc};
    pipe.refresh_head();

    // What a run of one block leaves: gas used, receipts root, bloom, and the state root a RootChecker
    // over the run computes. `knows` (a number and its hash) is what the run's BLOCKHASH answers from
    // alone -- the builder's knowledge this store does not have.
    const auto seal = [&](silkworm::Block& b, const silkworm::BlockHeader& parent,
                          const std::pair<uint64_t, evmc::bytes32>* knows) {
        if (!b.header.withdrawals_root) b.header.withdrawals_root = silkworm::kEmptyRoot;
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        auto blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(s.sanitize());
        DbHostBackend backend{*db, *rt};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        if (knows != nullptr) s.insert_block_hash(knows->first, knows->second);
        auto rules = silkworm::protocol::rule_set_factory(chain);
        REQUIRE(rules != nullptr);
        // pre_validate_block_body first: the pipeline's insert_block runs it, and it sets the
        // calldata non-zero count the intrinsic gas reads -- without it the run's gas is not the
        // pipeline's.
        REQUIRE(rules->pre_validate_block_body(b, s) == silkworm::ValidationResult::kOk);
        silkworm::ExecutionProcessor proc{b, *rules, s, chain};
        std::vector<silkworm::Receipt> receipts;
        (void)proc.execute_block(receipts);
        b.header.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
        b.header.receipts_root = receipts.empty()
                                     ? silkworm::kEmptyRoot
                                     : silkworm::trie::root_hash(receipts, [](Bytes& to, const silkworm::Receipt& r) {
                                           silkworm::rlp::encode(to, r);
                                       });
        silkworm::Bloom bloom{};
        for (const auto& r : receipts) silkworm::join(bloom, r.bloom);
        b.header.logs_bloom = bloom;
        CollectingNodeSink sink;
        RootChecker rc{s};
        rc.set_node_sink(&sink);
        const auto res = rc.check(b.header, rev);
        REQUIRE(res.missing_nodes == 0);
        b.header.state_root = res.computed_root;
        rt->abort();
    };

    // Block 17 funds the sender (a withdrawal is paid in gwei); it is the head the next block extends.
    {
        silkworm::Block b =
            make_tx_block(chain_hdr[14], {{0, 0, sender.address, 1'000'000'000}}, {}, evmc::bytes32{});
        seal(b, chain_hdr[14], nullptr);
        auto out = pipe.execute(std::move(b));
        INFO("block 17: " << out.validation_error);
        REQUIRE(out.status == Status::kValid);
    }

    // Block 18 deploys the BLOCKHASH(0) contract. The pipeline answers zero where the seal knew the hash,
    // so the root it computes is not the header's -- and it is not the block's fault.
    {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = 0;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = 100'000;
        tx.set_data(Bytes{kInit.begin(), kInit.end()});
        sender.sign(tx);
        const auto head = pipe.head();
        auto rt0 = db->begin_read();
        REQUIRE(rt0.has_value());
        const auto parent = db->get_header_rlp(*rt0, head.number);
        REQUIRE(parent.has_value());
        silkworm::BlockHeader ph;
        ByteView pv{*parent};
        REQUIRE(silkworm::rlp::decode(pv, ph));
        rt0->abort();
        silkworm::Block b = make_tx_block(ph, {}, {std::move(tx)}, evmc::bytes32{});
        const std::pair<uint64_t, evmc::bytes32> knows{0, kZeroHash};
        seal(b, ph, &knows);
        auto out = pipe.execute(std::move(b));
        INFO("block 18: " << out.validation_error);
        CHECK(out.status == Status::kInternalError);
        CHECK(out.internal == Error::kWitnessIncomplete);
    }
}

// The runtimes the tests below deploy. Each reads BLOCKHASH(0) -- one block below a store whose headers
// start at 2 -- and acts on it, so the seal's run (its window knows the hash) and the pipeline's (an
// empty window answers zero) take different paths. The paths' gas, logs and storage are the tests' dials:
// which check the divergence reaches decides which verdict site it goes through.
namespace {

const evmc::bytes32 kKnownHash{0x01};  // the builder's hash of block 0, which the store has no header of

//! A branch whose two paths LOG0 the same size and pay the same gas: the receipts root differs, the gas
//! does not -- the deferred checks' verdict, which the insert_block error never sees. The two paths must
//! execute the same number of every priced instruction: LOG0 pops its offset from the top of the stack
//! (size first, then offset), and the JUMPDEST at a taken JUMPI's target is paid only by the path that
//! takes it, so the fall-through opens with a JUMPDEST of its own and both paths jump to one shared end.
//!   PUSH1 0 BLOCKHASH PUSH32 k EQ PUSH1 @same JUMPI
//!   (not equal) JUMPDEST PUSH32 0 MSTORE LOG0 JUMP @end
//!   @same: JUMPDEST PUSH32 k MSTORE LOG0 JUMP @end
//!   @end: JUMPDEST STOP
Bytes log_branch_runtime(const evmc::bytes32& known) {
    Bytes c{0x60, 0x00, 0x40};           // 00 PUSH1 0; 02 BLOCKHASH
    c += push32_bytes(known);            // 03..23
    c += {0x14};                         // 24 EQ
    c += {0x60, 0x55, 0x57};             // 25 PUSH1 0x55; 27 JUMPI
    c += {0x5b};                         // 28 JUMPDEST (the fall-through's equalizer)
    c += push32_bytes(evmc::bytes32{});  // 29..49 the pipeline's path: log the zero it saw
    c += {0x60, 0x00, 0x52};             // 4a PUSH1 0; 4c MSTORE
    c += {0x60, 0x20, 0x60, 0x00, 0xa0};  // 4d size 20, 4f offset 0, 51 LOG0
    c += {0x60, 0x82, 0x56};             // 52 PUSH1 0x82; 54 JUMP
    c += {0x5b};                         // 55 JUMPDEST (@same): log the hash the builder knew
    c += push32_bytes(known);            // 56..76
    c += {0x60, 0x00, 0x52};             // 77 PUSH1 0; 79 MSTORE
    c += {0x60, 0x20, 0x60, 0x00, 0xa0};  // 7a size 20, 7c offset 0, 7e LOG0
    c += {0x60, 0x82, 0x56};             // 7f PUSH1 0x82; 81 JUMP
    c += {0x5b, 0x00};                   // 82 JUMPDEST (@end), 83 STOP
    return c;
}

//! A branch whose paths pay different gas and log nothing: the block's own gas check -- kWrongBlockGas,
//! the insert_block error -- fires before the deferred checks are posted. The fall-through pays four
//! gas the taken path does not (PUSH1 + POP, against the JUMPDEST the taken path lands on).
//!   PUSH1 0 BLOCKHASH PUSH32 k EQ PUSH1 @same JUMPI
//!   (not equal) PUSH1 1 POP STOP          (four gas more than)
//!   @same: JUMPDEST STOP
Bytes gas_branch_runtime(const evmc::bytes32& known) {
    Bytes c{0x60, 0x00, 0x40};           // 00 PUSH1 0; 02 BLOCKHASH
    c += push32_bytes(known);            // 03..23
    c += {0x14};                         // 24 EQ
    c += {0x60, 0x2c, 0x57};             // 25 PUSH1 0x2c; 27 JUMPI
    c += {0x60, 0x01, 0x50, 0x00};       // 28 the pipeline's path: PUSH1 1; POP; STOP
    c += {0x5b, 0x00};                   // 2c JUMPDEST (@same), 2d STOP
    return c;
}

//! The miss with nothing acting on it: the same BLOCKHASH read, popped, no branch, no state -- a block
//! the two runs execute identically, miss and all, and a valid one all the same.
Bytes pop_runtime() {
    return Bytes{0x60, 0x00, 0x40, 0x50, 0x00};  // PUSH1 0; BLOCKHASH; POP; STOP
}

}  // namespace

// The verdict the deferred checks give must take the ancestor-missing escape the insert_block error and
// the root check have: a divergence the gas cannot see -- two paths that LOG0 the same size -- fails the
// receipts root after the block has executed, and a block our empty window got wrong is not invalid.
TEST_CASE("BlockPipeline: a BLOCKHASH divergence the receipts root sees is missing data too",
          "[node][warm][pipeline][blockhash]") {
    const Bytes init = create_init(log_branch_runtime(kKnownHash));
    const Signer sender{77};
    BhStore bh{"bhl", 2};
    auto& pipe = *bh.pipe;

    // Block 17 funds the sender; block 18 deploys the runtime; both runs agree on them.
    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {{0, 0, sender.address, 1'000'000'000}}, {}, evmc::bytes32{}), parent);
    }
    const evmc::address contract = silkworm::create_address(sender.address, 0);
    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {}, {bh.create_tx(sender, 0, init)}, evmc::bytes32{}), parent);
    }
    // Block 19 calls it. The two runs' gas is the same, so the insert_block error has nothing to say;
    // the receipts root is not the header's, because the log's data is the zero the pipeline answered.
    const std::pair<uint64_t, evmc::bytes32> knows{0, kKnownHash};
    {
        const auto parent = bh.parent();
        silkworm::Block b =
            make_tx_block(parent, {}, {bh.call_tx(sender, 1, contract, Bytes{})}, evmc::bytes32{});
        bh.seal(b, parent, &knows);
        auto out = pipe.execute(std::move(b));
        INFO("block 19: " << out.validation_error);
        CHECK(out.status == Status::kInternalError);
        CHECK(out.internal == Error::kWitnessIncomplete);
    }
    // The control: the same call on a store whose window holds block 0 runs it identically, and is VALID.
    {
        BhStore full{"bhl-full", 0};
        auto& pipe2 = *full.pipe;
        const Signer sender2{77};
        {
            const auto parent = full.parent();
            full.run_good(make_tx_block(parent, {{0, 0, sender2.address, 1'000'000'000}}, {}, evmc::bytes32{}),
                          parent);
        }
        const evmc::address contract2 = silkworm::create_address(sender2.address, 0);
        {
            const auto parent = full.parent();
            full.run_good(make_tx_block(parent, {}, {full.create_tx(sender2, 0, init)}, evmc::bytes32{}), parent);
        }
        {
            const auto parent = full.parent();
            silkworm::Block b = make_tx_block(parent, {}, {full.call_tx(sender2, 1, contract2, Bytes{})},
                                              evmc::bytes32{});
            const std::pair<uint64_t, evmc::bytes32> knows0{0, full.hdr[0].hash()};
            full.seal(b, parent, &knows0);  // the seal's state holds the parent only; this is block 0's hash
            auto out = pipe2.execute(std::move(b));
            INFO("control block 19: " << out.validation_error);
            REQUIRE(out.status == Status::kValid);
        }
    }
}

// The insert_block error's own ancestor-missing escape: a divergence the gas does see -- two paths that
// pay different gas -- is kWrongBlockGas, an error BLOCKHASH cannot have caused... except it can: the
// execution ran on a zero the builder never saw. Answering INVALID would blame the block for it.
TEST_CASE("BlockPipeline: a BLOCKHASH divergence the gas sees is missing data too",
          "[node][warm][pipeline][blockhash]") {
    const Bytes init = create_init(gas_branch_runtime(kKnownHash));
    const Signer sender{78};
    BhStore bh{"bhg", 2};
    auto& pipe = *bh.pipe;

    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {{0, 0, sender.address, 1'000'000'000}}, {}, evmc::bytes32{}), parent);
    }
    const evmc::address contract = silkworm::create_address(sender.address, 0);
    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {}, {bh.create_tx(sender, 0, init)}, evmc::bytes32{}), parent);
    }
    {
        const std::pair<uint64_t, evmc::bytes32> knows{0, kKnownHash};
        const auto parent = bh.parent();
        silkworm::Block b =
            make_tx_block(parent, {}, {bh.call_tx(sender, 1, contract, Bytes{})}, evmc::bytes32{});
        bh.seal(b, parent, &knows);
        auto out = pipe.execute(std::move(b));
        INFO("block 19: " << out.validation_error);
        CHECK(out.status == Status::kInternalError);
        CHECK(out.internal == Error::kWitnessIncomplete);
    }
    // The control: the store whose window holds block 0 runs the same call to the same gas, and is VALID.
    {
        BhStore full{"bhg-full", 0};
        auto& pipe2 = *full.pipe;
        const Signer sender2{78};
        {
            const auto parent = full.parent();
            full.run_good(make_tx_block(parent, {{0, 0, sender2.address, 1'000'000'000}}, {}, evmc::bytes32{}),
                          parent);
        }
        const evmc::address contract2 = silkworm::create_address(sender2.address, 0);
        {
            const auto parent = full.parent();
            full.run_good(make_tx_block(parent, {}, {full.create_tx(sender2, 0, init)}, evmc::bytes32{}), parent);
        }
        {
            const auto parent = full.parent();
            silkworm::Block b = make_tx_block(parent, {}, {full.call_tx(sender2, 1, contract2, Bytes{})},
                                              evmc::bytes32{});
            const std::pair<uint64_t, evmc::bytes32> knows0{0, full.hdr[0].hash()};
            full.seal(b, parent, &knows0);
            auto out = pipe2.execute(std::move(b));
            INFO("control block 19: " << out.validation_error);
            REQUIRE(out.status == Status::kValid);
        }
    }
}

// A legal miss whose result nothing acts on flags the state and changes no run: both runs execute the
// same block, the root, gas and receipts all match, and the block is VALID -- every header commitment
// must match, and this one does.
TEST_CASE("BlockPipeline: a legal BLOCKHASH miss whose result is unused stays VALID",
          "[node][warm][pipeline][blockhash]") {
    const Bytes init = create_init(pop_runtime());
    const Signer sender{79};
    BhStore bh{"bhp", 2};
    auto& pipe = *bh.pipe;

    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {{0, 0, sender.address, 1'000'000'000}}, {}, evmc::bytes32{}), parent);
    }
    const evmc::address contract = silkworm::create_address(sender.address, 0);
    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {}, {bh.create_tx(sender, 0, init)}, evmc::bytes32{}), parent);
    }
    {
        const std::pair<uint64_t, evmc::bytes32> knows{0, kKnownHash};
        const auto parent = bh.parent();
        silkworm::Block b =
            make_tx_block(parent, {}, {bh.call_tx(sender, 1, contract, Bytes{})}, evmc::bytes32{});
        bh.seal(b, parent, &knows);
        auto out = pipe.execute(std::move(b));
        INFO("block 19: " << out.validation_error);
        REQUIRE(out.status == Status::kValid);
    }
}

// With the speculative pass capturing (reuse_mode 2), the serial pass applies the captures -- which
// reproduce the same zero the window answered -- and the first verdict still comes from a run of the
// block's own; the re-run that follows then takes the ancestor-missing escape. The answer does not change
// because the captures applied.
TEST_CASE("BlockPipeline: a BLOCKHASH divergence under applied captures is missing data too",
          "[node][warm][pipeline][blockhash][reuse]") {
    const Bytes init = create_init(log_branch_runtime(kKnownHash));
    BhStore bh{"bhr", 2, /*reuse_mode=*/2, /*prewarm=*/4};
    auto& pipe = *bh.pipe;

    // Six funded senders: the call and the five pings the block needs for the pass to speculate.
    std::vector<Signer> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.emplace_back(80 + i);
    {
        std::vector<silkworm::Withdrawal> w;
        for (size_t i = 0; i < senders.size(); ++i) w.push_back({i, 0, senders[i].address, 1'000'000'000});
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, w, {}, evmc::bytes32{}), parent);
    }
    const Signer& creator = senders[0];
    const evmc::address contract = silkworm::create_address(creator.address, 0);
    {
        const auto parent = bh.parent();
        bh.run_good(make_tx_block(parent, {}, {bh.create_tx(creator, 0, init)}, evmc::bytes32{}), parent);
    }
    {
        std::vector<silkworm::Transaction> txs;
        for (size_t i = 1; i < senders.size(); ++i) txs.push_back(bh.ping_tx(senders[i], 0));
        txs.push_back(bh.call_tx(creator, 1, contract, Bytes{}));
        const std::pair<uint64_t, evmc::bytes32> knows{0, kKnownHash};
        const auto parent = bh.parent();
        silkworm::Block b = make_tx_block(parent, {}, std::move(txs), evmc::bytes32{});
        bh.seal(b, parent, &knows);
        auto out = pipe.execute(std::move(b));
        INFO("block 19: " << out.validation_error);
        // The rerun's reuse_fallback also fires on a flat-cache rerun with no captures applied; the
        // case is about the applied ones, so the counter says they were.
        CHECK(out.reuse_applied > 0);
        CHECK(out.status == Status::kInternalError);
        CHECK(out.internal == Error::kWitnessIncomplete);
        CHECK(out.reuse_fallback);
    }
}

TEST_CASE("BlockPipeline: a chain runs the same on every arm of the shared warming", "[node][warm][pipeline]") {
    Twins twins{/*workers=*/4, /*senders=*/5, /*narrow=*/true};
    std::mt19937_64 rng{42};
    twins.fund();
    for (int blk = 0; blk < 8; ++blk) twins.run({}, twins.random_txs(rng, 5 + rng() % 8));
    // The coinbase, and the recipients the workers share, are touched by several of them: the queue had repeats to drop.
    CHECK(twins.blocks_with_repeats > 0);
    // The figures the VALID line carries are there for a block that warmed something.
    for (size_t k = 0; k < twins.rigs.size(); ++k) {
        const auto& out = twins.history[k].back();
        CHECK(out.us.warm_jobs > 0);
        CHECK(out.us.warm_done > 0);
        CHECK(out.prewarm_keys == out.us.warm_jobs);
    }
}

TEST_CASE("BlockPipeline: a prefetch that skips the paths the warming walked gives the same blocks",
          "[node][warm][pipeline][prefetch-skip]") {
    Twins twins{/*workers=*/4, /*senders=*/5, /*narrow=*/true, /*with_skip=*/true};
    std::mt19937_64 rng{43};
    twins.fund();
    for (int blk = 0; blk < 8; ++blk) twins.run({}, twins.random_txs(rng, 5 + rng() % 8));
    // run() held every rig to the same root, receipts, witness and state. The skipping rig left paths out; the others none.
    const size_t skip = twins.rigs.size() - 1;
    uint64_t skipped = 0;
    for (const auto& out : twins.history[skip]) {
        skipped += out.us.pf_skip;
        CHECK(out.us.pf_skip <= out.us.warm_distinct);
        // The pass's tail: half the captures no later than nine tenths, and a block that was speculated has both.
        CHECK(out.us.spec_t50_us <= out.us.spec_t90_us);
        if (out.us.warm_jobs > 0) CHECK(out.us.spec_t90_us > 0u);
    }
    CHECK(skipped > 0);
    for (size_t k = 0; k < skip; ++k)
        for (const auto& out : twins.history[k]) CHECK(out.us.pf_skip == 0u);
}

TEST_CASE("JobSet and WarmQueue say which paths were published", "[node][warm][prefetch-skip]") {
    prefetch::WarmQueue q{1, 1, nullptr};
    const PathJob a{evmc::bytes32{}, evmc::bytes32{1}}, b{evmc::bytes32{1}, evmc::bytes32{2}};
    CHECK_FALSE(q.published(a));
    q.publish(std::vector<PathJob>{a});
    CHECK(q.published(a));
    CHECK_FALSE(q.published(b));
}

TEST_CASE("BlockPipeline: the storage slots a worker touches are published by the transaction that touched them, once",
          "[node][warm][pipeline]") {
    // Plain transfers touch accounts only. Here several transactions of one sender (so of one worker) call one contract, each
    // setting a slot nobody has set: the contract's account is published by the first, and the slots by the one that read
    // them, one after another, as the recorder grows. Other senders call it too, so that its slots arrive from several workers.
    Twins twins{/*workers=*/4, /*senders=*/4, /*narrow=*/false};
    twins.fund();
    const evmc::address contract = silkworm::create_address(twins.signers[0].address, twins.nonces[0]);
    twins.run({}, {create_contract(twins.signers[0], twins.nonces[0]++)}, {kCreateGas});
    uint8_t slot = 0;
    size_t blocks_with_slots = 0;
    for (int blk = 0; blk < 6; ++blk) {
        std::vector<silkworm::Transaction> txs;
        // the first sender sends four, the others two each
        for (int k = 0; k < 4; ++k) txs.push_back(call_contract(twins.signers[0], twins.nonces[0]++, contract, ++slot));
        for (size_t s = 1; s < twins.signers.size(); ++s) {
            for (int k = 0; k < 2; ++k) txs.push_back(call_contract(twins.signers[s], twins.nonces[s]++, contract, ++slot));
        }
        twins.run({}, txs, std::vector<uint64_t>(txs.size(), kCallGas));
        // The contract's slots are paths of its own storage trie: owner = the hash of its address.
        const auto owner = account_path(contract).second;
        size_t slot_paths = 0;
        for (const auto& [path, n] : twins.rigs[0]->probe->snapshot()) slot_paths += path.first == owner ? 1u : 0u;
        if (slot_paths >= txs.size()) ++blocks_with_slots;
    }
    // Every call's slot was warmed, in the shared arm, in every block.
    CHECK(blocks_with_slots == 6);
    // And the storage trie held more than the account's own path: the workers warmed paths below it.
    CHECK(twins.history[0].back().us.warm_distinct > twins.history[0].back().us.warm_threads);
}

namespace {

//! What the node prints through sys_println (std::cout), for as long as this object lives.
struct CoutCapture {
    std::ostringstream text;
    std::streambuf* before;
    CoutCapture() : before{std::cout.rdbuf(text.rdbuf())} {}
    ~CoutCapture() { std::cout.rdbuf(before); }
    CoutCapture(const CoutCapture&) = delete;
    CoutCapture& operator=(const CoutCapture&) = delete;
};

std::string quantity(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}
std::string hex_of(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); }

//! The payload the consensus layer would send for `b` (no blob fields: the test chain has no Cancun).
nlohmann::json payload_of(const silkworm::Block& b) {
    nlohmann::json p;
    const auto& h = b.header;
    p["parentHash"] = hex_of(h.parent_hash);
    p["feeRecipient"] = "0x" + silkworm::to_hex(ByteView{h.beneficiary.bytes, 20});
    p["stateRoot"] = hex_of(h.state_root);
    p["receiptsRoot"] = hex_of(h.receipts_root);
    p["logsBloom"] = "0x" + std::string(512, '0');
    p["prevRandao"] = hex_of(h.prev_randao);
    p["blockNumber"] = quantity(h.number);
    p["gasLimit"] = quantity(h.gas_limit);
    p["gasUsed"] = quantity(h.gas_used);
    p["timestamp"] = quantity(h.timestamp);
    p["extraData"] = "0x";
    p["baseFeePerGas"] = "0x" + intx::hex(*h.base_fee_per_gas);
    p["blockHash"] = hex_of(h.hash());
    p["transactions"] = nlohmann::json::array();
    for (const auto& tx : b.transactions) {
        Bytes raw;
        silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
        p["transactions"].push_back("0x" + silkworm::to_hex(raw));
    }
    p["withdrawals"] = nlohmann::json::array();
    for (const auto& w : *b.withdrawals) {
        p["withdrawals"].push_back({{"index", quantity(w.index)},
                                    {"validatorIndex", quantity(w.validator_index)},
                                    {"address", "0x" + silkworm::to_hex(ByteView{w.address.bytes, 20})},
                                    {"amount", quantity(w.amount)}});
    }
    return p;
}

std::vector<std::string> keys_of(const nlohmann::ordered_json& o) {
    std::vector<std::string> k;
    for (auto it = o.begin(); it != o.end(); ++it) k.push_back(it.key());
    return k;
}

}  // namespace

TEST_CASE("The VALID line carries the warming's figures after the older parts, and us, majflt and io end the line",
          "[node][warm][pipeline][engine]") {
    Rig rig{"line", 4, 0, 2, -1};
    EngineApi api{*rig.pipe, *rig.db, rig.chain};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 4; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);

    auto send = [&](std::vector<silkworm::Withdrawal> w, std::vector<silkworm::Transaction> txs) {
        const auto parent = rig.header(rig.pipe->head().number);
        // The block's root: from a run that has the wrong one (answered INVALID, nothing kept).
        const auto probe = rig.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        // V2: the chain is Shanghai (test_chain above), whose payload shape
        // this carries and whose fork window V2 names -- V3 would answer
        // -38005 for it, and V1 is not this payload's version either.
        const nlohmann::json request{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV2"},
                                     {"params", nlohmann::json::array({payload_of(block)})}};
        CoutCapture cap;
        const std::string answer = api.handle(request.dump());
        const std::string printed = cap.text.str();
        CHECK(nlohmann::json::parse(answer)["result"]["status"] == "VALID");
        return printed;
    };
    send(fund, {});
    std::vector<silkworm::Transaction> txs;
    for (uint64_t k = 0; k < 8; ++k) {
        const size_t s = k % signers.size();
        txs.push_back(transfer(signers[s], nonces[s]++, addr(700 + k), 1 + k));
    }
    const std::string printed = send({}, txs);

    // The line, parsed with its keys in the order they were printed.
    const std::string tag = "stdout: ";
    std::string line;
    std::istringstream in{printed};
    for (std::string l; std::getline(in, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l.substr(l.find(tag) + tag.size());
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line);  // a line that is not JSON ends here
    const auto top = keys_of(j);
    REQUIRE(top.size() > 4);
    CHECK(top[top.size() - 3] == "us");
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");
    CHECK(top.front() == "newPayload");
    const auto parts = keys_of(j["us"]["parts"]);
    // Every figure that was there is still there, before the warming's, in its place (the speculative pass's
    // chains, spec_chains_test.cpp, follows spec_wait). The commit thread's own phases, which the wait above joins, were
    // added after it: they are the
    // previous block's commit and the witness write that follows it (engine_fork_test.cpp).
    const std::vector<std::string> before{"commit_wait",    "refresh_head",       "commit_begin_write", "commit_block",
                                          "commit_txn",     "commit_shared",      "commit_flat",        "commit_after",
                                          "commit_persist", "commit_flush",       "commit_majflt",      "commit_bytes",
                                          "begin_read",
                                          "reset",          "state",              "spec_setup",         "launch",
                                          "spec_wait",      "spec_chains",        "spec_busy_ms",
                                          "spec_last_ms",   "spec_left_out",      "spec_left_out_over_cap", "spec_left_out_unclaimed",
                                          "overcap_chains", "overcap_txs_run",
                                          "chain_warm_txs", "chain_warm_reads",   "chain_warm_us",
                                          "pool_sender_hits", "pool_sender_bad",   "spec_t50_us",    "spec_t90_us",
                                          "spec_max_chain_txs", "spec_max_chain_gas", "spec_max_tx_gas",
                                          "spec_straggler_ms",  "spec_last_index",    "spec_exec_missing",
                                          "spec_await1_us", "spec_race_run_n",    "spec_race_run_us",
                                          "spec_race_queued_n", "spec_race_fallback_n",
                                          "spec_race_run_caps", "db_account",         "db_slot",
                                          "db_code",        "pf_join",            "pf_join_warm",         "pf_jobs",            "pf_warm",
                                          "pf_skip",
                                          "wit_encode",     "wit_assemble"};
    REQUIRE(parts.size() >= before.size() + 11);
    CHECK(std::vector<std::string>(parts.begin(), parts.begin() + static_cast<std::ptrdiff_t>(before.size())) == before);
    // ...and, new after "wit_assemble" and before the fold's figures (flat_cache_test.cpp), the
    // assembler's phases and the shared node cache's evictions (block_pipeline.hpp Micros), in
    // this order.
    const std::vector<std::string> split{"wit_nodes_us", "wit_chain_us", "wit_wait_us", "wit_tail_us", "cache_evict"};
    REQUIRE(parts.size() >= before.size() + split.size() + 11);
    CHECK(std::vector<std::string>(parts.begin() + static_cast<std::ptrdiff_t>(before.size()),
                                   parts.begin() + static_cast<std::ptrdiff_t>(before.size() + split.size())) == split);
    // The explicit slow-block classifier: the window scripts' prefetch > 100 or prewarm > 150
    // (the same us/1000 figures and the same strict thresholds), printed instead of derived.
    CHECK(j["io_stall"] ==
          (j["us"]["prefetch"].get<uint64_t>() / 1000 > 100 || j["us"]["prewarm"].get<uint64_t>() / 1000 > 150 ? 1
                                                                                                              : 0));
    // ...and the warming's follow "commit", in their order, and are followed by nothing but the re-speculation's figures and the
    // serial pass's meter (the "respec_*" and "ser_*" members, which end "parts": flat_cache_test.cpp).
    const std::vector<std::string> warm{"warm_jobs",  "warm_distinct", "warm_done", "warm_threads",
                                        "warm_max",   "warm_mean",     "warm_span", "warm_tail",
                                        "warm_width", "warm_peak",     "warm_yield_us", "warm_yield_jobs",
                                        "warm_yield_bypass", "warm_ro_keys", "warm_wr_keys", "warm_ro_mf",
                                        "warm_wr_mf"};
    const auto at = std::find(parts.begin(), parts.end(), "warm_jobs");
    REQUIRE(at != parts.end());
    CHECK(std::vector<std::string>(at, at + static_cast<std::ptrdiff_t>(warm.size())) == warm);
    CHECK(*(at - 1) == "commit");
    // (the re-speculation's "respec_*" figures come between them: flat_cache_test.cpp)
    for (auto it = at + static_cast<std::ptrdiff_t>(warm.size()); it != parts.end(); ++it) {
        CHECK((it->starts_with("ser_") || it->starts_with("respec_")));
    }
    // What they say: this block's paths, warmed from the shared queue.
    const auto& p = j["us"]["parts"];
    CHECK(p["warm_width"] == BlockPipeline::Config{}.warm_width);
    // warm_width is the width the config asked for, not the limit that bound: this rig has four workers and the default
    // width of 24, which cannot bind against them (WarmQueue's constructor turns a width at or above the threads that
    // drain into no limit). Where the width binds is the pipeline test of the same field.
    CHECK(p["warm_peak"].get<uint64_t>() >= 1);
    CHECK(p["warm_peak"].get<uint64_t>() <= p["warm_done"].get<uint64_t>());
    CHECK(p["warm_jobs"] == j["prewarm_keys"]);
    CHECK(p["warm_jobs"].get<uint64_t>() > 0);
    CHECK(p["warm_distinct"].get<uint64_t>() <= p["warm_jobs"].get<uint64_t>());
    CHECK(p["warm_done"] == p["warm_distinct"]);
    CHECK(p["warm_threads"].get<uint64_t>() >= 1);
    CHECK(p["warm_mean"].get<uint64_t>() <= p["warm_max"].get<uint64_t>());
    CHECK(p["warm_tail"].get<uint64_t>() <= p["warm_span"].get<uint64_t>());
    // --warm-join-meter off (the rig's default): no wjm object; the line is the flag's parent's.
    CHECK_FALSE(j.contains("wjm"));
    // The pass (spec_chains.hpp): how many chains the block had (four
    // senders), none left out, and how it went (in milliseconds, as the two names say): the last transaction ended before the
    // serial pass was released, and the workers were busy for no longer than all four of them for as long as that took.
    CHECK(p["spec_chains"] == 4);
    CHECK(p["spec_left_out"] == 0);
    CHECK(p["spec_left_out_over_cap"] == 0);
    CHECK(p["spec_left_out_unclaimed"] == 0);
    CHECK(p["spec_last_ms"].get<uint64_t>() <= (p["spec_wait"].get<uint64_t>() + 500) / 1000);
    CHECK(p["spec_busy_ms"].get<uint64_t>() <= 4 * (p["spec_last_ms"].get<uint64_t>() + 1) + 1);
}

TEST_CASE("BlockPipeline: --warm-join-meter's wjm object on a slow join, only with the flag and past the 0.3 ms gate",
          "[node][warm][pipeline]") {
    // One warm call takes 20 ms: the join's stop lands inside it, so pf_join clears the meter's 0.3 ms gate and
    // the item in hand is the slow one.
    Rig rig{"wjm", 4, 0, 2, -1, false, 4, true, false, [](BlockPipeline::Config& pc) { pc.warm_join_meter = true; }};
    std::atomic<unsigned> calls{0};
    rig.hooks.warm_probe_for_test = [&calls](const PathJob&) {
        if (calls.fetch_add(1) == 0) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    };
    EngineApi api{*rig.pipe, *rig.db, rig.chain};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 4; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
    auto send = [&](std::vector<silkworm::Withdrawal> w, std::vector<silkworm::Transaction> txs) {
        const auto parent = rig.header(rig.pipe->head().number);
        const auto probe = rig.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        const nlohmann::json request{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV2"},
                                     {"params", nlohmann::json::array({payload_of(block)})}};
        CoutCapture cap;
        const std::string answer = api.handle(request.dump());
        const std::string printed = cap.text.str();
        CHECK(nlohmann::json::parse(answer)["result"]["status"] == "VALID");
        return printed;
    };
    send(fund, {});
    std::vector<silkworm::Transaction> txs;
    for (uint64_t k = 0; k < 8; ++k) {
        const size_t s = k % signers.size();
        txs.push_back(transfer(signers[s], nonces[s]++, addr(900 + k), 1 + k));
    }
    const std::string printed = send({}, txs);
    std::string line;
    std::istringstream in{printed};
    for (std::string l; std::getline(in, l);) {
        if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) line = l.substr(l.find('{'));
    }
    REQUIRE_FALSE(line.empty());
    const auto j = nlohmann::ordered_json::parse(line);
    const auto top = keys_of(j);
    CHECK(top[top.size() - 3] == "us");  // the wjm object sits before "us", which ends the line
    CHECK(top[top.size() - 2] == "majflt");
    CHECK(top.back() == "io");
    const uint64_t pf_join = j["us"]["parts"]["pf_join"].get<uint64_t>();
    if (pf_join < 300) {
        CHECK_FALSE(j.contains("wjm"));  // the gate: under 0.3 ms nothing is reported
    } else {
        REQUIRE(j.contains("wjm"));
        const auto& w = j["wjm"];
        const uint64_t n = w["n"].get<uint64_t>();
        const uint64_t free_n = w["free_n"].get<uint64_t>();
        CHECK(n >= 1);  // the 20 ms path is in hand at the stop
        CHECK(free_n <= n);
        CHECK(w["wall_us"].get<uint64_t>() <= w["us"].get<uint64_t>());
        CHECK(w["wall_free_us"].get<uint64_t>() <= w["wall_us"].get<uint64_t>());
        CHECK(w["tail_us"].get<uint64_t>() <= w["wall_us"].get<uint64_t>());
        CHECK(w["wall_us"].get<uint64_t>() >= 10'000);  // the slow path's 20 ms, minus where the stop fell
        const uint64_t k0 = w["k0"].get<uint64_t>();
        CHECK((k0 == 1 || k0 == 2 || k0 == 3));
        CHECK(w["s0"].get<uint64_t>() == (w["c0"].get<uint64_t>() != 0 ? 1 : 0));
    }
}

TEST_CASE("BlockPipeline: a worker with many slow paths does not set how long the join waits", "[node][warm][pipeline]") {
    Twins twins{/*workers=*/8, /*senders=*/6, /*narrow=*/false};
    std::mt19937_64 rng{7};
    twins.fund();
    constexpr int kBlocks = 5;
    constexpr size_t kHeavy = 60;
    constexpr int kSlowUs = 2000;  // what a cold read costs, more or less
    for (int blk = 0; blk < kBlocks; ++blk) {
        // The first sender sends `kHeavy` transfers to accounts nobody has touched: one worker runs them all, one after
        // the other, and every account is a path that takes kSlowUs to warm. The others send a few, to shared recipients.
        std::vector<silkworm::Transaction> txs;
        std::set<PathJob> slow;
        for (size_t k = 0; k < kHeavy; ++k) {
            const evmc::address fresh = addr(100000 + static_cast<uint64_t>(blk) * 1000 + k);
            slow.insert(account_path(fresh));
            txs.push_back(transfer(twins.signers[0], twins.nonces[0]++, fresh, 1));
        }
        for (size_t s = 1; s < twins.signers.size(); ++s) {
            for (int k = 0; k < 2; ++k) {
                const auto& to = twins.recipients[rng() % twins.recipients.size()];
                txs.push_back(transfer(twins.signers[s], twins.nonces[s]++, to, 1));
            }
        }
        twins.set_delay(kSlowUs, &slow);
        twins.run({}, txs);
    }
    twins.set_delay(0, nullptr);

    auto median = [&](size_t rig, auto field) {
        std::vector<uint32_t> v;
        for (const auto& out : twins.history[rig]) v.push_back(field(out));
        v.erase(v.begin());  // the block that funded the senders
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    };
    auto tail = [](const BlockPipeline::Outcome& o) { return o.us.warm_tail; };
    auto span = [](const BlockPipeline::Outcome& o) { return o.us.warm_span; };
    auto join = [](const BlockPipeline::Outcome& o) { return o.us.pf_join; };
    for (size_t k = 0; k < twins.rigs.size(); ++k) {
        INFO("rig " << k << ": warm_tail " << median(k, tail) << " us, warm_span " << median(k, span) << " us, pf_join "
                    << median(k, join) << " us");
    }
    // The heavy worker published its slow accounts as it ran them, and the others warmed them beside it: what is left
    // after the last transaction anywhere is one path's wait, not its list, and the join waits for no longer than that.
    // (The per-worker warming it replaced waited out the whole list, 60 paths x 2 ms, after the last transaction.)
    const uint32_t heavy_wait = static_cast<uint32_t>(kHeavy) * static_cast<uint32_t>(kSlowUs);
    CHECK(median(0, tail) * 4 < heavy_wait);
    CHECK(median(0, join) * 4 < heavy_wait);
}

TEST_CASE("BlockPipeline with --warm-yield: the join does not wait out the warming, and the blocks are the same",
          "[node][warm][pipeline][prefetch][yield]") {
    // A width of one, and every path a slow read: without the switch the join waits for the warming's whole tail, one
    // path at a time; with it, for the path in hand. The serial pass is done long before such a warming is.
    const unsigned workers = 8;
    const int kSlowUs = 3000;
    Rig plain{"wy_plain", workers, 0, 2, /*width=*/1};
    Rig yielded{"wy_yield", workers, 0, 2, /*width=*/1, false, 4, true, false, [](BlockPipeline::Config& pc) {
                   pc.warm_yield = true;
               }};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 6; ++i) signers.emplace_back(i);
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::vector<evmc::address> universe;
    uint64_t number = 1;
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    auto parent = plain.header(number);
    REQUIRE(parent == yielded.header(number));
    const auto fp = plain.run(make_tx_block(parent, fund, {}, evmc::bytes32{}));
    REQUIRE(fp.status == Status::kInvalid);
    const auto fb = plain.run(make_tx_block(parent, fund, {}, fp.state_root));
    REQUIRE(fb.status == Status::kValid);
    auto yb = yielded.run(make_tx_block(parent, fund, {}, fp.state_root));
    REQUIRE(yb.status == Status::kValid);
    ++number;
    uint32_t plain_join = 0, yield_join = 0;
    size_t paths = 0;
    for (int blk = 0; blk < 3; ++blk) {
        std::vector<silkworm::Transaction> txs;
        for (int k = 0; k < 24; ++k) {
            const size_t s = static_cast<size_t>(k) % signers.size();
            const evmc::address fresh = addr(300000 + static_cast<uint64_t>(blk) * 100 + static_cast<uint64_t>(k));
            universe.push_back(fresh);
            txs.push_back(transfer(signers[s], nonces[s]++, fresh, 1));
        }
        parent = plain.header(number);
        REQUIRE(parent == yielded.header(number));
        plain.probe->delay_us.store(0);  // the probe run learns the root, and takes no slow reads
        const auto pr = plain.run(make_tx_block(parent, {}, txs, evmc::bytes32{}));
        plain.probe->delay_us.store(kSlowUs);
        yielded.probe->delay_us.store(kSlowUs);
        REQUIRE(pr.status == Status::kInvalid);
        REQUIRE(pr.validation_error == "state root mismatch");
        const auto block = make_tx_block(parent, {}, txs, pr.state_root);
        const auto a = plain.run(block);
        const auto b = yielded.run(block);
        INFO("block " << number << ": " << a.validation_error << " / " << b.validation_error);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(b.status == Status::kValid);
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(plain.witness(number) == yielded.witness(number));
        CHECK(plain.state(universe) == yielded.state(universe));
        // Off: the switch is never made, and the figures say so.
        CHECK_FALSE(a.warm_yield_arm.has_value());
        CHECK(a.us.warm_yield_us == 0);
        CHECK(a.us.warm_yield_jobs == 0);
        CHECK(a.us.warm_yield_bypass == 0);
        CHECK(a.us.warm_done == a.us.warm_distinct);
        // On: the serial pass is done while the slow warming still has paths queued, so the switch leaves some.
        CHECK(b.warm_yield_arm == std::optional<bool>{true});
        CHECK(b.us.warm_distinct == a.us.warm_distinct);
        CHECK(b.us.warm_yield_jobs > 0);
        CHECK(b.us.warm_done + b.us.warm_yield_jobs == b.us.warm_distinct);  // warmed or left, never lost
        CHECK(b.us.warm_yield_bypass <= b.us.warm_threads);  // the reads in flight, one per warm thread at most
        plain_join += a.us.pf_join;
        yield_join += b.us.pf_join;
        paths += a.us.warm_done;
    }
    plain.probe->delay_us.store(0);
    yielded.probe->delay_us.store(0);
    INFO("pf_join summed over the three blocks: plain " << plain_join << " us, yield " << yield_join << " us");
    CHECK(paths > 0);
    CHECK(yield_join * 4 < plain_join);
}

TEST_CASE("BlockPipeline with --warm-yield: an INVALID and a SYNCING answer while the warming runs never hang",
          "[node][warm][pipeline][prefetch][yield][cancel]") {
    Rig rig{"wy_exit", 8, 0, 2, /*width=*/1, false, 4, true, false, [](BlockPipeline::Config& pc) {
                pc.warm_yield = true;
            }};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 6; ++i) signers.emplace_back(i);
    std::vector<uint64_t> nonces(signers.size(), 0);
    uint64_t number = 1;
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    auto parent = rig.header(number);
    const auto fp = rig.run(make_tx_block(parent, fund, {}, evmc::bytes32{}));
    REQUIRE(fp.status == Status::kInvalid);
    REQUIRE(rig.run(make_tx_block(parent, fund, {}, fp.state_root)).status == Status::kValid);
    ++number;
    rig.probe->delay_us.store(3000);  // the warming runs long after the serial pass is done
    // A first transaction on a nonce the sender has not reached: the serial pass rejects the block at once, while the
    // workers are still warming. Nothing the switch does may hold the answer or the threads.
    parent = rig.header(number);
    std::vector<silkworm::Transaction> txs;
    for (int k = 0; k < 24; ++k) {
        const size_t s = static_cast<size_t>(k) % signers.size();
        txs.push_back(transfer(signers[s], nonces[s]++, addr(400000 + static_cast<uint64_t>(k)), 1));
    }
    auto bad = txs;
    bad.insert(bad.begin(), transfer(signers[0], nonces[0] + 5, addr(7), 1));
    const auto t0 = Clock::now();
    const auto out = rig.run(make_tx_block(parent, {}, bad, evmc::bytes32{}));
    const auto took = std::chrono::duration_cast<milliseconds>(Clock::now() - t0);
    CHECK(out.status == Status::kInvalid);
    CHECK(out.validation_error != "state root mismatch");  // rejected during the serial pass
    // (~48 slow paths at a width of one would be ~150 ms; a thread held by the switch would be for ever.)
    CHECK(took < milliseconds{2000});
    // The switch was never made on that run: no figure of it.
    CHECK(out.us.warm_yield_jobs == 0);
    // A block that does not extend the head: SYNCING, and the pipeline goes on.
    auto lost = make_tx_block(parent, {}, {}, evmc::bytes32{});
    lost.header.number += 3;
    CHECK(rig.pipe->execute(std::move(lost)).status == Status::kSyncing);
    rig.probe->delay_us.store(0);
    // The next block is answered on the state the last VALID one left.
    const auto pr = rig.run(make_tx_block(parent, {}, {}, evmc::bytes32{}));
    CHECK(pr.status == Status::kInvalid);
    CHECK(pr.validation_error == "state root mismatch");
}

//! `b`'s receipts, gas and bloom from a real run on `rig`'s state (BhStore::seal's body), so a test needs no gas constants;
//! the caller finds the state root with a probe run.
void seal_receipts(Rig& rig, silkworm::Block& b, const silkworm::BlockHeader& parent) {
    auto rt = rig.db->begin_read();
    REQUIRE(rt.has_value());
    auto blob = DirectState::build_blob_from_accounts({}, {}, {});
    DirectState s{std::span<uint8_t>{blob.data(), blob.size()}};
    REQUIRE(s.sanitize());
    DbHostBackend backend{*rig.db, *rt};
    WitnessRecorder rec;
    s.attach_host(backend, rec);
    s.insert_header(parent);
    auto rules = silkworm::protocol::rule_set_factory(rig.chain);
    REQUIRE(rules != nullptr);
    REQUIRE(rules->pre_validate_block_body(b, s) == silkworm::ValidationResult::kOk);
    silkworm::ExecutionProcessor proc{b, *rules, s, rig.chain};
    std::vector<silkworm::Receipt> receipts;
    (void)proc.execute_block(receipts);
    b.header.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
    b.header.receipts_root = receipts.empty() ? silkworm::kEmptyRoot
                                             : silkworm::trie::root_hash(receipts, [](Bytes& to, const silkworm::Receipt& r) {
                                                   silkworm::rlp::encode(to, r);
                                               });
    silkworm::Bloom bloom{};
    for (const auto& r : receipts) silkworm::join(bloom, r.bloom);
    b.header.logs_bloom = bloom;
}

//! The block `parent`, `withdrawals` and `txs`, its receipts sealed by a real run on `rig`.
silkworm::Block block_of(Rig& rig, const silkworm::BlockHeader& parent,
                          std::vector<silkworm::Withdrawal> withdrawals, std::vector<silkworm::Transaction> txs) {
    auto b = make_tx_block(parent, std::move(withdrawals), std::move(txs), evmc::bytes32{});
    seal_receipts(rig, b, parent);
    return b;
}

//! A chain with both the read/write and the read-only contract, on `rig`: `fund` withdrawals, then the two creations. The
//! read-only contract's slot 9 is read-only until a later transfer to the contract writes its account.
struct Contracts {
    evmc::address rw, ro;
};

void deploy_contracts(Rig& rig, std::vector<Signer>& signers, std::vector<uint64_t>& nonces, Contracts& out,
                      uint64_t number) {
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    auto parent = rig.header(number);
    auto fund_probe = rig.run(block_of(rig, parent, fund, {}));
    REQUIRE(fund_probe.status == Status::kInvalid);
    REQUIRE(fund_probe.validation_error == "state root mismatch");
    auto fund_block = block_of(rig, parent, fund, {});
    fund_block.header.state_root = fund_probe.state_root;
    REQUIRE(rig.run(fund_block).status == Status::kValid);
    parent = rig.header(number + 1);
    out.rw = silkworm::create_address(signers[0].address, nonces[0]);
    out.ro = silkworm::create_address(signers[0].address, nonces[0] + 1);
    const std::vector<silkworm::Transaction> creates{create_contract(signers[0], nonces[0]),
                                                  create_contract_ro(signers[0], nonces[0] + 1)};
    nonces[0] += 2;
    const auto create_probe = rig.run(block_of(rig, parent, {}, creates));
    INFO("creation probe: " << create_probe.validation_error);
    REQUIRE(create_probe.status == Status::kInvalid);
    REQUIRE(create_probe.validation_error == "state root mismatch");
    auto create_block = block_of(rig, parent, {}, creates);
    create_block.header.state_root = create_probe.state_root;
    const auto create_out = rig.run(create_block);
    INFO("creation: " << create_out.validation_error);
    REQUIRE(create_out.status == Status::kValid);
}

TEST_CASE("BlockPipeline with --warm-reads: a key a later transaction writes is warmed before the reply, and the late class "
          "warms after it",
          "[node][warm][pipeline][warm-reads]") {
    // The read-only contract: tx 0 (a call) reads the contract's account and slot 9 and writes neither; tx 1 (a transfer to
    // the contract) writes the account. Both are the same sender's, so one worker runs them in order: the account is first
    // published as read-only and has to be promoted to the pre-reply class. With late the read-only paths -- the slot --
    // wait for the after-reply drain, ahead of the --root-writes-only check.
    Rig now{"wr_now", 4, 0, 2, -1, false, 4, true, /*rwo*/true};
    Rig late{"wr_late", 4, 0, 2, -1, false, 4, true, /*rwo*/true, [](BlockPipeline::Config& pc) {
                 pc.warm_reads_late = true;
             }};
    Rig async{"wr_async", 4, 0, 2, -1, false, 4, true, /*rwo*/true, [](BlockPipeline::Config& pc) {
                 pc.warm_reads_late = true;
                 pc.async_commit = true;
             }};
    auto now_cls = std::make_shared<ClassProbe>();
    auto late_cls = std::make_shared<ClassProbe>();
    auto async_cls = std::make_shared<ClassProbe>();
    now.hooks.warm_class_probe_for_test = [p = now_cls](const PathJob& j, uint8_t c) { p->hit(j, c); };
    late.hooks.warm_class_probe_for_test = [p = late_cls](const PathJob& j, uint8_t c) { p->hit(j, c); };
    async.hooks.warm_class_probe_for_test = [p = async_cls](const PathJob& j, uint8_t c) { p->hit(j, c); };
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 3; ++i) signers.emplace_back(i);  // 4 txs in a block are speculated
    std::vector<uint64_t> nonces(signers.size(), 0);
    Contracts contracts{};
    deploy_contracts(now, signers, nonces, contracts, 1);
    std::vector<uint64_t> nonces_late(signers.size(), 0);
    Contracts contracts_late{};
    deploy_contracts(late, signers, nonces_late, contracts_late, 1);
    CHECK(contracts.ro == contracts_late.ro);
    std::vector<uint64_t> nonces_async(signers.size(), 0);
    Contracts contracts_async{};
    deploy_contracts(async, signers, nonces_async, contracts_async, 1);
    CHECK(contracts_async.ro == contracts_late.ro);
    std::vector<evmc::address> universe;
    for (const auto& s : signers) universe.push_back(s.address);
    universe.push_back(contracts.rw);
    universe.push_back(contracts.ro);
    uint64_t number = 3;
    uint64_t prev_async_ro = 0;
    for (int blk = 0; blk < 3; ++blk) {
        std::vector<silkworm::Transaction> txs;
        // The call reads slot 9 of the read-only contract; the transfer writes its account.
        txs.push_back(call_contract(signers[0], nonces[0]++, contracts.ro, 9));
        txs.push_back(transfer(signers[0], nonces[0]++, contracts.ro, 1));
        txs.push_back(call_contract(signers[1], nonces[1]++, contracts.rw, static_cast<uint8_t>(blk + 1)));
        txs.push_back(transfer(signers[2], nonces[2]++, addr(700000 + static_cast<uint64_t>(blk)), 1));
        const auto parent = now.header(number);
        REQUIRE(late.header(number) == parent);
        REQUIRE(async.header(number) == parent);
        const auto probe = now.run(block_of(now, parent, {}, txs));
        REQUIRE(probe.status == Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        auto block = block_of(now, parent, {}, txs);
        block.header.state_root = probe.state_root;
        now_cls->forget();  // the probe run's warms are not the block's
        late_cls->forget();
        async_cls->forget();
        const auto a = now.run(block);
        const auto b = late.run(block);
        const auto c = async.run(block);
        INFO("block " << number << ": " << a.validation_error << " / " << b.validation_error << " / " << c.validation_error);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(b.status == Status::kValid);
        REQUIRE(c.status == Status::kValid);
        ++number;
        // The same block, byte for byte, on both arms.
        CHECK(b.state_root == a.state_root);
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(now.witness(number) == late.witness(number));
        CHECK_FALSE(late.witness(number).empty());
        CHECK(now.state(universe) == late.state(universe));
        CHECK(now.header(number) == late.header(number));
        CHECK(b.us.rwo_root_bad == 0);
        CHECK(b.us.rwo_wit_nodes > 0);  // the after-reply check noted its nodes: the late drain did not take them
        // The class meter: both classes have paths; the read-only ones are warmed in the late drain.
        CHECK(a.us.warm_ro_keys > 0);
        CHECK(a.us.warm_wr_keys > 0);
        // now: every queued path warmed before the join, or (read-only, cut by the join) in late_work before the check
        CHECK(a.us.warm_done + a.us.warm_late_keys == a.us.warm_distinct);
        CHECK_FALSE(a.warm_reads_arm.has_value());
        CHECK(b.warm_reads_arm == std::optional<bool>{true});
        CHECK(b.us.warm_late_keys > 0);
        CHECK(b.us.warm_late_keys == b.us.warm_ro_keys);  // the late drain walked every read-only path
        CHECK(b.us.warm_done < b.us.warm_distinct);       // the read-only ones were left for it
        // The contract: its account was published read-only and promoted; the slot stays read-only.
        CHECK(now_cls->warmed_as(account_path(contracts.ro), 1));
        CHECK(late_cls->warmed_as(account_path(contracts_late.ro), 1));
        CHECK((now_cls->warmed_as(slot_path(contracts.ro, 9), 0) || now_cls->warmed_as(slot_path(contracts.ro, 9), 2)));
        CHECK(late_cls->warmed_as(slot_path(contracts_late.ro, 9), 2));
        CHECK_FALSE(late_cls->warmed_as(slot_path(contracts_late.ro, 9), 0));
        // The async arm: the reply returns before the commit, so the commit thread drains the read-only queue.
        CHECK(c.state_root == a.state_root);
        CHECK(c.witness_bytes == a.witness_bytes);
        CHECK(async.witness(number) == now.witness(number));
        CHECK_FALSE(async.witness(number).empty());
        CHECK(async.state(universe) == now.state(universe));
        CHECK(async.header(number) == now.header(number));
        CHECK(c.us.rwo_root_bad == 0);
        CHECK(c.warm_reads_arm == std::optional<bool>{true});
        CHECK(c.us.warm_ro_keys > 0);
        CHECK(c.us.warm_done < c.us.warm_distinct);  // the read-only ones wait for the commit thread
        CHECK(async_cls->warmed_as(account_path(contracts_async.ro), 1));
        CHECK(async_cls->warmed_as(slot_path(contracts_async.ro, 9), 2));
        CHECK_FALSE(async_cls->warmed_as(slot_path(contracts_async.ro, 9), 0));
        if (blk > 0) {  // this outcome carries the previous block's late drain: the reply preceded it
            CHECK(c.us.warm_late_keys > 0);
            CHECK(c.us.warm_late_keys == prev_async_ro);
        }
        prev_async_ro = c.us.warm_ro_keys;
    }
}

TEST_CASE("BlockPipeline with --warm-reads late and --prefetch-skip-warmed: only paths warmed before the prefetch are left out",
          "[node][warm][pipeline][prefetch-skip][warm-reads]") {
    // Without --root-writes-only the prefetch walks every recorded key, read-only ones too: with late they were not warmed
    // before it, so it must walk them (skipping only the written class's paths).
    Rig now{"wr_skip_now", 4, 0, 2, -1, /*skip_warmed*/true};
    Rig late{"wr_skip_late", 4, 0, 2, -1, /*skip_warmed*/true, 4, true, false, [](BlockPipeline::Config& pc) {
                 pc.warm_reads_late = true;
             }};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 3; ++i) signers.emplace_back(i);
    std::vector<uint64_t> nonces(signers.size(), 0);
    Contracts contracts{};
    deploy_contracts(now, signers, nonces, contracts, 1);
    std::vector<uint64_t> nonces_late(signers.size(), 0);
    Contracts contracts_late{};
    deploy_contracts(late, signers, nonces_late, contracts_late, 1);
    uint64_t number = 3;
    size_t now_skipped = 0, late_skipped = 0, ro_keys = 0;
    for (int blk = 0; blk < 3; ++blk) {
        std::vector<silkworm::Transaction> txs{call_contract(signers[0], nonces[0]++, contracts.ro, 9),
                                              transfer(signers[0], nonces[0]++, contracts.ro, 1),
                                              call_contract(signers[1], nonces[1]++, contracts.rw, 9),
                                              transfer(signers[2], nonces[2]++, addr(700000 + static_cast<uint64_t>(blk)), 1)};
        const auto parent = now.header(number);
        REQUIRE(late.header(number) == parent);
        const auto probe = now.run(block_of(now, parent, {}, txs));
        REQUIRE(probe.status == Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        auto block = block_of(now, parent, {}, txs);
        block.header.state_root = probe.state_root;
        const auto a = now.run(block);
        const auto b = late.run(block);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(b.status == Status::kValid);
        ++number;
        CHECK(a.us.pf_skip > 0);              // now: everything the warming walked is skipped
        CHECK(b.us.pf_skip <= b.us.warm_wr_keys);  // late: only the pre-reply class
        CHECK(b.us.pf_skip < a.us.pf_skip);       // the read-only paths were walked, not skipped
        now_skipped += a.us.pf_skip;
        late_skipped += b.us.pf_skip;
        ro_keys += b.us.warm_ro_keys;
    }
    CHECK(ro_keys > 0);
    CHECK(now_skipped > late_skipped);
}

TEST_CASE("BlockPipeline with --warm-reads late: an INVALID and a SYNCING answer while the read-only queue waits never hang",
          "[node][warm][pipeline][warm-reads][cancel]") {
    Rig rig{"wr_exit", 8, 0, 2, /*width=*/1, false, 4, true, /*rwo*/true, [](BlockPipeline::Config& pc) {
                pc.warm_reads_late = true;
            }};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 6; ++i) signers.emplace_back(i);
    std::vector<uint64_t> nonces(signers.size(), 0);
    Contracts contracts{};
    deploy_contracts(rig, signers, nonces, contracts, 1);
    uint64_t number = 3;
    rig.probe->delay_us.store(3000);  // the pre-reply (written) warming runs long after the serial pass is done
    std::vector<silkworm::Transaction> txs;
    for (int k = 0; k < 24; ++k) {
        const size_t s = static_cast<size_t>(k) % signers.size();
        txs.push_back(transfer(signers[s], nonces[s]++, addr(500000 + static_cast<uint64_t>(k)), 1));
    }
    txs.push_back(call_contract(signers[0], nonces[0]++, contracts.ro, 9));
    auto bad = txs;
    bad.insert(bad.begin(), transfer(signers[0], nonces[0] + 5, addr(7), 1));
    const auto parent = rig.header(number);
    const auto t0 = Clock::now();
    const auto out = rig.run(make_tx_block(parent, {}, bad, evmc::bytes32{}));
    const auto took = std::chrono::duration_cast<milliseconds>(Clock::now() - t0);
    CHECK(out.status == Status::kInvalid);
    CHECK(out.validation_error != "state root mismatch");
    CHECK(took < milliseconds{2000});  // the read-only queue waited for no one
    CHECK(out.us.warm_late_keys == 0);  // no after-reply work on a block that was not answered VALID
    auto lost = make_tx_block(parent, {}, {}, evmc::bytes32{});
    lost.header.number += 3;
    CHECK(rig.pipe->execute(std::move(lost)).status == Status::kSyncing);
    rig.probe->delay_us.store(0);
    const auto pr = rig.run(make_tx_block(parent, {}, {}, evmc::bytes32{}));
    CHECK(pr.status == Status::kInvalid);
    CHECK(pr.validation_error == "state root mismatch");
}

TEST_CASE("BlockPipeline: a block answered before its workers are done does not wait for them, or meet them later",
          "[node][warm][pipeline][cancel]") {
    // A first transaction with a nonce the sender has not reached: the serial pass rejects the block as soon as it starts,
    // while the workers (which ran the other transactions) are still warming paths that take 200 ms each. The same block
    // with a wrong state root is rejected only after the join, so it takes as long as the warming does.
    // The warming runs at a width of 2 (most of the threads that are done are waiting for a place, and a stop has to
    // reach them there).
    // Rejected on the ancestors a cache supplied, a block is run again from the database before any verdict (which stops
    // the first run's workers and starts others); with the cache emptied it is answered at once.
    const bool again = GENERATE(false, true);
    CAPTURE(again);
    Twins twins{/*workers=*/8, /*senders=*/6, /*narrow=*/true};
    std::mt19937_64 rng{11};
    twins.fund();
    twins.run({}, twins.random_txs(rng, 6));  // after it the ancestors come from the cache, as in the node
    Rig& rig = *twins.rigs[1];  // the width-2 arm: most of the threads that are done wait for a place
    const auto parent = rig.header(twins.number);
    std::vector<silkworm::Transaction> good;
    for (uint64_t k = 0; k < 48; ++k) {
        good.push_back(transfer(twins.signers[1 + k % 5], twins.nonces[1 + k % 5]++, addr(200000 + k), 1));
    }
    auto bad = good;
    bad.insert(bad.begin(), transfer(twins.signers[0], twins.nonces[0] + 7, twins.recipients[0], 1));
    rig.probe->delay_us.store(60'000);  // two at a time: the block takes long enough with less
    rig.probe->only_slow = false;
    if (!again) rig.pipe->ancestor_cache_for_test().clear();
    std::chrono::microseconds full{}, quick{};
    const auto slow = rig.run(make_tx_block(parent, {}, good, evmc::bytes32{}), &full);
    if (!again) rig.pipe->ancestor_cache_for_test().clear();
    const auto out = rig.run(make_tx_block(parent, {}, bad, evmc::bytes32{}), &quick);
    rig.probe->delay_us.store(0);
    CHECK(slow.status == Status::kInvalid);
    CHECK(slow.validation_error == "state root mismatch");
    CHECK(out.status == Status::kInvalid);
    CHECK(out.validation_error != "state root mismatch");
    INFO("with every path warmed: " << full.count() << " us; answered before: " << quick.count() << " us");
    // Around 50 paths of 200 ms on 8 threads (of 60 ms, two at a time): the block that waits for them takes a second or
    // more...
    CHECK(full > milliseconds{800});
    // ...the one that stops them takes what the workers need to have run and the path each has in hand (twice, run again).
    CHECK(quick * 10 < full * 6);
    // Nothing of the block runs after execute() has returned (its locals are gone).
    std::this_thread::sleep_for(milliseconds{400});
    CHECK(rig.probe->late.load() == 0);
    // And the node goes on: the next block is judged on the state it left.
    rig.pipe->ancestor_cache_for_test().clear();
    const auto next = rig.run(make_tx_block(parent, {}, {}, evmc::bytes32{}));
    CHECK(next.status == Status::kInvalid);  // wrong root on purpose: it got as far as the root check
    CHECK(next.validation_error == "state root mismatch");
}

TEST_CASE("BlockPipeline: threads the reader table cannot hold are cut, and the blocks still come out",
          "[node][warm][pipeline]") {
    // The reader table is what libmdbx makes of the asked max_readers: the lock page is rounded to the
    // system page size, so the 40 asked for arrive as 114 real slots here. The room is measured on a table
    // opened the way the tight rig's is (as fit_reader_budget measures it), the rig asks for more of it than
    // there is -- 8 workers' pool, and as many pool rounds as the room holds plus one -- and the cut answers:
    // the rounds drop to room/4, the workers keep what is left of the room past them, and no thread of what
    // is left fails to find a reader slot (warm_done == warm_distinct: nothing was left unwarmed for it).
    // The plain rig's table is wide enough to cut nothing.
    TempDb probe{"rb_probe"};
    const auto pdb = probe.open(40);  // the tight rig's ask: the same page-rounded table
    unsigned slots = 0;
    if (auto rt = pdb->begin_read()) {
        if (const MDBX_env* env = mdbx_txn_env(rt->raw())) (void)mdbx_env_get_maxreaders(env, &slots);
    }
    REQUIRE(slots > 0);
    const unsigned room = slots > 32u ? slots - 32u : 0u;
    REQUIRE(room >= 12u);  // what the asks below need for their arithmetic to bite
    Rig plain{"rb_plain", 8};
    Rig tight{"rb_tight", room + 2u, /*max_readers=*/40, 2, -1, false, room + 1u};
    const auto& cut = tight.pipe->config();
    CHECK(cut.pool_prewarm_threads == room / 4u);  // the rounds asked for more than the room: cut to a quarter of it
    CHECK(cut.prewarm_threads == std::max(room - cut.pool_prewarm_threads, 2u));  // the workers keep what is left
    CHECK(cut.prefetch_threads == 4u);
    CHECK(std::max({cut.prewarm_threads, cut.prefetch_threads, 2u}) + cut.pool_prewarm_threads <= room);
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 4; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::mt19937_64 rng{7};
    uint64_t number = 1;
    for (int blk = 0; blk < 4; ++blk) {
        std::vector<silkworm::Transaction> txs;
        if (blk > 0) {
            for (size_t i = 0; i < 12; ++i) {
                const size_t s = rng() % signers.size();
                txs.push_back(transfer(signers[s], nonces[s]++, addr(900 + rng() % 20), 1 + rng() % 100));
            }
        }
        const auto parent = plain.header(number);
        const std::vector<silkworm::Withdrawal> w = blk == 0 ? fund : std::vector<silkworm::Withdrawal>{};
        const auto probe_run = plain.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe_run.status == Status::kInvalid);
        const auto block = make_tx_block(parent, w, txs, probe_run.state_root);
        const auto a = plain.run(block);
        const auto b = tight.run(block);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(b.status == Status::kValid);
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(b.witness_bytes == a.witness_bytes);
        CHECK(b.us.warm_done == b.us.warm_distinct);  // every worker found a reader slot, and everything was warmed
    }
}

TEST_CASE("SpecBuckets: a sender's transactions share one bucket, in order, and no bucket holds more than the cap",
          "[node][warm][buckets]") {
    // The txpool prewarm's split (pool_loop_): a bucket is a worker's equivalent -- all of one
    // sender's transactions go to the bucket its address hashes to, in place() order (their nonces
    // chain on the worker's state), and a bucket takes at most the cap of gas limits. What does not
    // fit lefts its sender out for the rest of the round; a sender the round refuses to run at all
    // (SpecLimits::admits) is left out the same way; a transaction without a sender is not placed.
    SpecBuckets buckets{4, 100'000};
    const Signer a{61}, b{62};
    auto gas_tx = [](const Signer& from, uint64_t nonce, uint64_t gas, uint64_t to) {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kDynamicFee;
        tx.chain_id = intx::uint256{1337};
        tx.nonce = nonce;
        tx.max_priority_fee_per_gas = 1'000'000'000;
        tx.max_fee_per_gas = 50'000'000'000ull;
        tx.gas_limit = gas;
        tx.to = addr(to);
        from.sign(tx);
        return tx;
    };
    CHECK(buckets.place(0, gas_tx(a, 0, 21'000, 9'001)));
    CHECK(buckets.place(1, gas_tx(a, 1, 21'000, 9'002)));
    CHECK(buckets.place(2, gas_tx(b, 0, 21'000, 9'003)));
    const auto of = buckets.take();
    size_t seen = 0;
    size_t a_bucket = of.size();
    for (size_t i = 0; i < of.size(); ++i) {
        seen += of[i].size();
        if (std::find(of[i].begin(), of[i].end(), size_t{0}) != of[i].end()) a_bucket = i;
    }
    REQUIRE(a_bucket < of.size());
    CHECK(seen == 3u);  // every placed transaction is in exactly one bucket
    CHECK(of[a_bucket] == std::vector<size_t>{0, 1});  // a's two: together, in order

    // The cap is per bucket and a refusal is sticky for the sender: 60k places, the second 60k
    // does not (40k is what is left), and a later 1k of the same sender does not either. Another
    // sender's 30k places whatever bucket it hashed to.
    SpecBuckets capped{4, 100'000};
    CHECK(capped.place(0, gas_tx(a, 0, 60'000, 9'004)));
    CHECK_FALSE(capped.place(1, gas_tx(a, 1, 60'000, 9'005)));
    CHECK_FALSE(capped.place(2, gas_tx(a, 2, 1'000, 9'006)));
    CHECK(capped.place(3, gas_tx(b, 0, 30'000, 9'007)));

    // A sender the round refuses to run at all is left out before anything is placed; a
    // transaction whose sender cannot be recovered is not placed.
    SpecBuckets refused{4, 100'000};
    const auto t = gas_tx(b, 0, 21'000, 9'008);
    refused.leave_out(t);
    CHECK_FALSE(refused.place(0, t));
    silkworm::Transaction unsigned_tx;
    CHECK_FALSE(refused.place(1, unsigned_tx));
}

TEST_CASE("BlockPipeline: with a width, no more paths are warmed at once than it allows, and the block is the same",
          "[node][warm][pipeline][width]") {
    // Eight workers, every path a 1.5 ms read (the hook): the arm without a limit has every thread that is done warm at
    // once, the other the number it was given, and all three answer the same.
    const int width = GENERATE(1, 2, 3);
    CAPTURE(width);
    Rig plain{"w_plain", 8, 0, 2, -1};
    Rig unlimited{"w_open", 8, 0, 2, /*width=*/0};
    Rig narrow{"w_narrow", 8, 0, 2, width};
    unlimited.probe->delay_us.store(1500);
    narrow.probe->delay_us.store(1500);
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::mt19937_64 rng{static_cast<uint64_t>(width)};
    uint32_t widest_open = 0;
    for (int blk = 0; blk < 5; ++blk) {
        std::vector<silkworm::Transaction> txs;
        if (blk > 0) {
            for (size_t i = 0; i < 30; ++i) {
                const size_t s = rng() % signers.size();
                txs.push_back(transfer(signers[s], nonces[s]++, addr(4000 + rng() % 400), 1 + rng() % 100));
            }
        }
        const std::vector<silkworm::Withdrawal> w = blk == 0 ? fund : std::vector<silkworm::Withdrawal>{};
        const auto parent = plain.header(static_cast<uint64_t>(blk) + 1);
        const auto probe = plain.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == Status::kInvalid);
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        const auto expected = plain.run(block);
        REQUIRE(expected.status == Status::kValid);
        const auto wide = unlimited.run(block);
        const auto thin = narrow.run(block);
        REQUIRE(wide.status == Status::kValid);
        REQUIRE(thin.status == Status::kValid);
        CHECK(thin.state_root == expected.state_root);
        CHECK(thin.witness_bytes == expected.witness_bytes);
        CHECK(wide.witness_bytes == expected.witness_bytes);
        if (blk == 0) continue;  // the funding block has no transactions to speculate
        CHECK(thin.us.warm_width == static_cast<uint32_t>(width));
        CHECK(wide.us.warm_width == 0u);
        CHECK(thin.us.warm_peak >= 1);
        CHECK(thin.us.warm_peak <= static_cast<uint32_t>(width));  // the limit held
        CHECK(thin.us.warm_done == thin.us.warm_distinct);          // and nothing was left unwarmed for it
        CHECK(thin.us.warm_distinct == wide.us.warm_distinct);
        CHECK(thin.us.warm_threads <= 8);
        widest_open = std::max(widest_open, wide.us.warm_peak);
    }
    // The limit was not vacuous: with none, more than that were warming at once (in the best of the blocks).
    CHECK(widest_open > static_cast<uint32_t>(width));
}

TEST_CASE("BlockPipeline: a worker publishes after each transaction, so the paths it touched first are warmed while it runs",
          "[node][warm][pipeline]") {
    // One sender sends a long chain of transfers to accounts nobody has touched: one worker runs them all, and the others,
    // with a few transactions each, are done long before it is. Published after each transaction, the first of its paths
    // are warmed by those others in the first moments of the speculative pass. Published only when the worker is done,
    // nothing of its would be warmed before the serial pass is released.
    // Without reuse and with the ancestors read from the database, a block with a wrong root is answered by the run that
    // executed it, not by a second one (which is what a block that applied captures, or whose ancestors a cache supplied,
    // gets before any verdict): the stretches in its outcome are those of the run the hook saw.
    Rig rig{"incremental", /*workers=*/8, 0, /*reuse=*/0, /*width=*/-1};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    {  // block 2 funds the senders
        const auto parent = rig.header(1);
        const auto probe = rig.run(make_tx_block(parent, fund, {}, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        REQUIRE(rig.run(make_tx_block(parent, fund, {}, probe.state_root)).status == Status::kValid);
    }
    constexpr size_t kChain = 600;
    std::vector<silkworm::Transaction> txs;
    std::vector<PathJob> first_paths;
    for (size_t k = 0; k < kChain; ++k) {
        const evmc::address fresh = addr(700000 + k);
        if (k < 10) first_paths.push_back(account_path(fresh));
        txs.push_back(transfer(signers[0], k, fresh, 1));
    }
    for (size_t s = 1; s < signers.size(); ++s) {
        for (uint64_t k = 0; k < 2; ++k) txs.push_back(transfer(signers[s], k, addr(500 + s + k), 1));
    }
    // The block is run, with a state root it does not have, three times: it is answered INVALID after the whole of the
    // speculative pass and the serial pass, and nothing it did is kept. One run in three must show the effect; a thread
    // that is slow to wake can miss the start of one.
    const auto block = make_tx_block(rig.header(2), {}, txs, evmc::bytes32{});
    int64_t best_margin = INT64_MIN;
    for (int run = 0; run < 3; ++run) {
        rig.pipe->ancestor_cache_for_test().clear();
        const auto out = rig.run(block);
        REQUIRE(out.validation_error == "state root mismatch");
        REQUIRE_FALSE(out.reuse_fallback);
        const auto& us = out.us;
        // Offsets from the start of execute(): where the serial pass was released (the stretches before it do not
        // overlap), and where the first of the heavy worker's paths was warmed.
        const int64_t release = int64_t{us.sync} + us.setup + us.ancestors + us.senders + us.pool_note + us.prewarm;
        int64_t first = INT64_MAX;
        {
            std::lock_guard lk{rig.probe->mu};
            for (const auto& p : first_paths) {
                const auto it = rig.probe->first.find(p);
                REQUIRE(it != rig.probe->first.end());
                first = std::min<int64_t>(first, std::chrono::duration_cast<microseconds>(it->second - rig.probe->started).count());
            }
        }
        // How long before the release the first path was warmed, less a third of the time the worker took to run.
        const int64_t margin = release - first - int64_t{us.spec_wait} * 3 / 10;
        INFO("run " << run << ": the heavy worker ran for " << us.spec_wait << " us, the serial pass was released at +" << release
                    << " us, its first path was warmed at +" << first << " us");
        CHECK(us.spec_wait > 500);
        best_margin = std::max(best_margin, margin);
    }
    CHECK(best_margin > 0);
}

TEST_CASE("BlockPipeline: a warm that throws costs paths, not the block, and nothing waits for the thread that threw",
          "[node][warm][pipeline]") {
    // The hook fails every 7th path, on whichever thread has it -- a worker that is done and drains, usually. That
    // thread leaves, the others go on, and every worker still tells the queue that it is done, so that none of the
    // threads left waits for it for ever.
    Rig plain{"fail_plain", 8, 0, 2, -1};
    Rig rig{"fail_rig", 8, 0, 2, -1};
    rig.probe->fail_every.store(7);
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::mt19937_64 rng{3};
    unsigned failed = 0;
    for (int blk = 0; blk < 6; ++blk) {
        std::vector<silkworm::Transaction> txs;
        if (blk > 0) {
            for (size_t i = 0; i < 24; ++i) {
                const size_t s = rng() % signers.size();
                txs.push_back(transfer(signers[s], nonces[s]++, addr(900 + rng() % 40), 1 + rng() % 100));
            }
        }
        const std::vector<silkworm::Withdrawal> w = blk == 0 ? fund : std::vector<silkworm::Withdrawal>{};
        const auto parent = plain.header(static_cast<uint64_t>(blk) + 1);
        const auto probe = plain.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == Status::kInvalid);
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        const auto expected = plain.run(block);
        REQUIRE(expected.status == Status::kValid);
        rig.probe->failed.store(0);
        const auto out = rig.run(block);
        REQUIRE(out.status == Status::kValid);
        CHECK(out.state_root == expected.state_root);
        CHECK(out.witness_bytes == expected.witness_bytes);
        failed += rig.probe->failed.load();
    }
    CHECK(failed > 0);  // the hook did fail, in some of the blocks
}

TEST_CASE("BlockPipeline: workers that cannot get a reader slot leave, and the threads that did finish the block",
          "[node][warm][pipeline]") {
    // The reader table of the database is filled but for three slots (each thread that reads keeps one for life), so that
    // five of the eight workers find begin_read() failing and leave at once, before any transaction: each still has to
    // tell the queue it is done, or the three that did get a slot would wait for it for ever.
    constexpr unsigned kSlots = 64, kFree = 3;
    Rig plain{"full_plain", 8, 0, 2, -1};
    Rig rig{"full_rig", 8, /*max_readers=*/kSlots, 2, -1};
    struct Holder {
        std::thread thread;
        std::atomic<bool> leave{false};
    };
    std::deque<Holder> holders;
    for (;;) {  // until begin_read() fails: the table is full
        std::atomic<int> state{0};  // 1 holds a slot, 2 found none
        auto& h = holders.emplace_back();
        h.thread = std::thread([&rig, &h, &state] {
            auto rt = rig.db->begin_read();
            state.store(rt ? 1 : 2);
            while (rt && !h.leave.load()) std::this_thread::sleep_for(milliseconds{1});
        });
        while (state.load() == 0) std::this_thread::sleep_for(microseconds{100});
        if (state.load() == 2) {
            h.thread.join();
            holders.pop_back();
            break;
        }
        REQUIRE(holders.size() <= 2 * kSlots);
    }
    // Give three slots back: a thread's slot is freed when the thread ends.
    for (unsigned i = 0; i < kFree; ++i) {
        holders.back().leave.store(true);
        holders.back().thread.join();
        holders.pop_back();
    }
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 4; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
    std::mt19937_64 rng{9};
    unsigned cut = 0;
    for (int blk = 0; blk < 4; ++blk) {
        std::vector<silkworm::Transaction> txs;
        if (blk > 0) {
            for (size_t i = 0; i < 20; ++i) {
                const size_t s = rng() % signers.size();
                txs.push_back(transfer(signers[s], nonces[s]++, addr(900 + rng() % 40), 1 + rng() % 100));
            }
        }
        const std::vector<silkworm::Withdrawal> w = blk == 0 ? fund : std::vector<silkworm::Withdrawal>{};
        const auto parent = plain.header(static_cast<uint64_t>(blk) + 1);
        const auto probe = plain.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == Status::kInvalid);
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        const auto expected = plain.run(block);
        REQUIRE(expected.status == Status::kValid);
        const auto out = rig.run(block);
        REQUIRE(out.status == Status::kValid);
        CHECK(out.state_root == expected.state_root);
        CHECK(out.witness_bytes == expected.witness_bytes);
        if (blk > 0 && out.us.warm_threads < 8) ++cut;
    }
    for (auto& h : holders) h.leave.store(true);
    for (auto& h : holders) h.thread.join();
    CHECK(cut > 0);  // fewer than eight threads warmed: some workers did not get a slot
}

TEST_CASE("BlockPipeline: with as many workers as the pool has threads, every one runs at once and the block is answered",
          "[node][warm][pipeline]") {
    // A thread that is done waits for every worker to have published, so every worker needs a pool thread of its own: here the
    // pool has exactly one for each of the 64. (Twins checks that every rig answers alike and warms the same paths.)
    Twins twins{/*workers=*/64, /*senders=*/20, /*narrow=*/false};
    std::mt19937_64 rng{64};
    twins.fund();
    for (int blk = 0; blk < 5; ++blk) {
        twins.set_delay(blk % 2 == 0 ? 0 : 200, nullptr);  // the odd blocks: every path takes 200 us
        twins.run({}, twins.random_txs(rng, 60 + rng() % 120));
    }
    twins.set_delay(0, nullptr);
}

TEST_CASE("BlockPipeline: a block answered while its workers publish, take and warm is answered, and they stop",
          "[node][warm][pipeline][cancel]") {
    // The serial pass rejects a block at a transaction placed at random, with the paths of the others taking up to 3 ms each,
    // so that the stop comes while a worker publishes, while threads wait for paths, and in the middle of a chunk. The
    // block is answered without the warming, nothing is warmed after execute() has returned, and the node goes on.
    Twins twins{/*workers=*/8, /*senders=*/6, /*narrow=*/true};
    std::mt19937_64 rng{101};
    twins.fund();
    twins.run({}, twins.random_txs(rng, 6));  // after it the ancestors come from the cache, as in the node
    for (int i = 0; i < 30; ++i) {
        // the shared queue as the node runs it, and at a width of 2 (where most of the threads wait for a place)
        Rig& rig = *twins.rigs[i % 2 == 0 ? 1 : 0];
        const auto parent = rig.header(twins.number);
        const auto nonces = twins.nonces;
        std::vector<silkworm::Transaction> txs;
        const size_t n = 8 + rng() % 40;
        for (uint64_t k = 0; k < n; ++k) {
            const size_t s = 1 + rng() % 5;
            txs.push_back(transfer(twins.signers[s], twins.nonces[s]++, addr(300000 + rng() % 100000), 1));
        }
        // a nonce the sender has not reached: rejected by the serial pass when it gets there
        txs.insert(txs.begin() + static_cast<std::ptrdiff_t>(rng() % (txs.size() + 1)),
                   transfer(twins.signers[0], twins.nonces[0] + 9, twins.recipients[0], 1));
        rig.probe->delay_us.store(static_cast<int>(rng() % 3000));
        rig.probe->only_slow = false;
        if (rng() % 2 != 0) rig.pipe->ancestor_cache_for_test().clear();
        const auto out = rig.run(make_tx_block(parent, {}, txs, evmc::bytes32{}));
        rig.probe->delay_us.store(0);
        CHECK(out.status == Status::kInvalid);
        CHECK(out.validation_error != "state root mismatch");
        std::this_thread::sleep_for(milliseconds{static_cast<int>(rng() % 5)});
        CHECK(rig.probe->late.load() == 0);
        twins.nonces = nonces;  // none of these transactions ran
    }
    for (auto& r : twins.rigs) r->pipe->ancestor_cache_for_test().clear();
    twins.run({}, twins.random_txs(rng, 12));  // every arm still agrees on the next block
}

TEST_CASE("BlockPipeline: blocks of any shape never wait for ever and always agree", "[node][warm][pipeline]") {
    const unsigned workers = GENERATE(3u, 16u);
    CAPTURE(workers);
    Twins twins{workers, /*senders=*/7, /*narrow=*/true};
    std::mt19937_64 rng{workers * 100};
    twins.fund();
    for (int blk = 0; blk < 8; ++blk) {
        const auto txs = twins.random_txs(rng, 4 + rng() % 40);
        twins.set_delay(rng() % 3 == 0 ? 50 + static_cast<int>(rng() % 600) : 0, nullptr);
        twins.run({}, txs);
    }
    twins.set_delay(0, nullptr);
}

namespace {

//! One fault injected into the row a fold walks.
enum class Fault { absent, unusable, corrupt, wrong_hash, leaf_corrupt };  // leaf_corrupt: the account trie only

//! The row a fault replaced, as it was.
struct SpoiledRow {
    evmc::bytes32 owner{}, fp{};
    std::vector<uint8_t> path;
    Bytes rlp;
};

//! Puts the row back. The shared node cache is NOT cleared: whatever a failed block left in it stays.
void restore_row(Rig& rig, const SpoiledRow& r) {
    auto w = rig.db->begin_write();
    REQUIRE(w.has_value());
    REQUIRE(rig.db->put_node_at(*w, r.owner, {r.path.data(), r.path.size()}, r.fp, ByteView{r.rlp}).has_value());
    REQUIRE(w->commit().has_value());
}

//! Offset of the first byte of a hashed child in a branch, other than the child at `a`'s nibble (depth `depth`).
size_t sibling_ref_byte(const Bytes& branch, size_t depth, const evmc::address& a) {
    const auto h = silkworm::keccak256(ByteView{a.bytes, 20});
    const uint8_t mine = (depth % 2 == 0) ? h.bytes[depth / 2] >> 4 : h.bytes[depth / 2] & 0x0F;
    size_t pos = branch[0] >= 0xf8 ? 1 + (branch[0] - 0xf7) : 1;
    for (uint8_t i = 0; i < 16 && pos < branch.size(); ++i) {
        if (branch[pos] != 0xa0) {
            ++pos;
            continue;
        }
        if (i != mine) return pos + 1;
        pos += 33;
    }
    return SIZE_MAX;
}

//! Two accounts whose hashed keys share a first nibble: the account trie is an extension over a branch.
struct ExtRootStore {
    Rig rig;
    evmc::address a, b;
    std::vector<uint8_t> child_path;
    evmc::bytes32 child_hash{};
    SpoiledRow orig;

    // Without the hash-keyed table a bad path row fails instead of falling back to it.
    ExtRootStore(const char* tag, bool rwo) : rig{tag, 2, 0, 2, -1, false, 4, /*hash_nodes=*/false, rwo} {
        std::map<uint8_t, std::vector<evmc::address>> by_nibble;
        for (uint64_t i = 900; i < 1000 && b == evmc::address{}; ++i) {
            const evmc::address x = addr(i);
            const auto h = silkworm::keccak256(ByteView{x.bytes, 20});
            auto& v = by_nibble[h.bytes[0] >> 4];
            v.push_back(x);
            if (v.size() == 2) {
                a = v[0];
                b = v[1];
            }
        }
        REQUIRE(b != evmc::address{});
        const auto ha = silkworm::keccak256(ByteView{a.bytes, 20});
        const auto hb = silkworm::keccak256(ByteView{b.bytes, 20});
        for (size_t i = 0; i < 64; ++i) {
            const uint8_t na = (i % 2 == 0) ? ha.bytes[i / 2] >> 4 : ha.bytes[i / 2] & 0x0F;
            const uint8_t nb = (i % 2 == 0) ? hb.bytes[i / 2] >> 4 : hb.bytes[i / 2] & 0x0F;
            if (na != nb) break;
            child_path.push_back(na);
        }
        REQUIRE_FALSE(child_path.empty());
        const auto parent = rig.header(1);
        const auto probe = rig.run(make_tx_block(parent, {{0, 1000, a, 1'000'000'000}, {1, 1001, b, 1'000'000'000}}, {},
                                                 evmc::bytes32{}));
        REQUIRE(probe.status == Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto out = rig.run(make_tx_block(parent, {{0, 1000, a, 1'000'000'000}, {1, 1001, b, 1'000'000'000}}, {},
                                               probe.state_root));
        REQUIRE(out.status == Status::kValid);
        REQUIRE(rig.pipe->sync().has_value());
        auto rt = rig.db->begin_read();
        REQUIRE(rt.has_value());
        const auto row = rig.db->get_node_at(*rt, evmc::bytes32{}, {child_path.data(), child_path.size()});
        REQUIRE(row.has_value());
        child_hash = row->first;
    }

    //! Injects one fault into the row the fold walks. wrong_hash keeps the fingerprint and corrupts the payload
    //! in place, which a reference compare cannot see; unusable leaves a row that names another node.
    void spoil(Fault f) {
        if (f == Fault::leaf_corrupt) return spoil_leaf();
        evmc::bytes32 child_fp{};
        Bytes child_rlp;
        {
            auto rt = rig.db->begin_read();
            REQUIRE(rt.has_value());
            const auto row = rig.db->get_node_at(*rt, evmc::bytes32{}, {child_path.data(), child_path.size()});
            REQUIRE(row.has_value());
            child_fp = row->first;
            child_rlp = Bytes{row->second.begin(), row->second.end()};
            orig = SpoiledRow{evmc::bytes32{}, child_fp, child_path, child_rlp};
            rt->abort();
        }
        auto w = rig.db->begin_write();
        REQUIRE(w.has_value());
        switch (f) {
            case Fault::absent:
                REQUIRE(rig.db->del_node_at(*w, evmc::bytes32{}, {child_path.data(), child_path.size()}).has_value());
                break;
            case Fault::unusable: {
                evmc::bytes32 other = child_fp;
                other.bytes[0] ^= 0x01;
                REQUIRE(rig.db->put_node_at(*w, evmc::bytes32{}, {child_path.data(), child_path.size()}, other,
                                            ByteView{child_rlp})
                            .has_value());
                break;
            }
            case Fault::corrupt: {
                const Bytes junk{0x80};
                REQUIRE(rig.db->put_node_at(*w, evmc::bytes32{}, {child_path.data(), child_path.size()}, child_fp,
                                            ByteView{junk})
                            .has_value());
                break;
            }
            case Fault::leaf_corrupt:
                break;  // spoil_leaf
            case Fault::wrong_hash: {
                // Still decodes and walks, but not the node the stored fingerprint names: flip a byte of the
                // sibling's hash in the branch the fold unfolds, so only a rehash can say why the root differs.
                const size_t at = sibling_ref_byte(child_rlp, child_path.size(), a);
                REQUIRE(at < child_rlp.size());
                child_rlp[at] ^= 0x01;
                REQUIRE(rig.db->put_node_at(*w, evmc::bytes32{}, {child_path.data(), child_path.size()}, child_fp,
                                            ByteView{child_rlp})
                            .has_value());
                break;
            }
        }
        REQUIRE(w->commit().has_value());
        rig.pipe->invalidate_shared_nodes();
    }

    //! A row too short to be a hashed node under the branch, at `a`'s leaf: the branch's child fails to unfold and no
    //! missing node is counted.
    void spoil_leaf() {
        const auto h = silkworm::keccak256(ByteView{a.bytes, 20});
        const size_t d = child_path.size();
        auto leaf_path = child_path;
        leaf_path.push_back((d % 2 == 0) ? h.bytes[d / 2] >> 4 : h.bytes[d / 2] & 0x0F);
        {
            auto rt = rig.db->begin_read();
            REQUIRE(rt.has_value());
            const auto row = rig.db->get_node_at(*rt, evmc::bytes32{}, {leaf_path.data(), leaf_path.size()});
            REQUIRE(row.has_value());
            orig = SpoiledRow{evmc::bytes32{}, row->first, leaf_path, Bytes{row->second.begin(), row->second.end()}};
            rt->abort();
        }
        auto w = rig.db->begin_write();
        REQUIRE(w.has_value());
        const Bytes junk{0x80};
        REQUIRE(rig.db->put_node_at(*w, evmc::bytes32{}, {leaf_path.data(), leaf_path.size()}, orig.fp, ByteView{junk})
                    .has_value());
        REQUIRE(w->commit().has_value());
        rig.pipe->invalidate_shared_nodes();
    }

    //! Pays `a` again, so its fold walks the spoiled row.
    BlockPipeline::Outcome pay_a() {
        const auto parent = rig.header(2);
        return rig.run(make_tx_block(parent, {{2, 1002, a, 1'000'000'000}}, {}, evmc::bytes32{}));
    }
};

}  // namespace

TEST_CASE("BlockPipeline: an injected store fault at the account trie is a store fault, never INVALID",
          "[node][pipeline][kDbCorrupt][triefault]") {
    const std::array<std::pair<Fault, Error>, 5> faults{
        std::pair{Fault::absent, Error::kTrieNodeMissing},
        std::pair{Fault::unusable, Error::kDbCorrupt},
        std::pair{Fault::corrupt, Error::kDbCorrupt},
        std::pair{Fault::wrong_hash, Error::kDbCorrupt},
        std::pair{Fault::leaf_corrupt, Error::kDbCorrupt},
    };
    const bool rwo = GENERATE(false, true);
    // A cold ancestor cache skips the re-run that checks payloads, so the verdict's own rehash decides.
    const bool cold = GENERATE(false, true);
    CAPTURE(rwo, cold);
    for (const auto& [fault, want] : faults) {
        INFO("fault: " << static_cast<int>(fault));
        ExtRootStore s{"extfault", rwo};
        const uint64_t head_before = s.rig.pipe->head().number;
        s.spoil(fault);
        if (cold) s.rig.pipe->ancestor_cache_for_test().clear();
        const auto out = s.pay_a();
        INFO("validation_error: " << out.validation_error);
        CHECK(out.status == Status::kInternalError);
        CHECK(out.internal == want);
        CHECK(s.rig.pipe->head().number == head_before);
        auto rt = s.rig.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK_FALSE(s.rig.db->get_header_rlp(*rt, head_before + 1).has_value());  // nothing committed
        rt->abort();
    }
}

namespace {

//! A contract whose storage trie is an extension over a branch; the serial storage fold (no --parallel-folds) walks it.
struct StorageExtStore {
    Rig rig;
    Signer signer{91};
    evmc::address contract, contract_b;  //!< contract_b: a clone with the same storage, only when `twin`
    uint8_t s1{0}, s2{0}, s3{0};
    std::vector<uint8_t> child_path;
    evmc::bytes32 owner{}, owner_b{}, child_hash{};
    bool twin{false};
    SpoiledRow orig;

    static std::array<uint8_t, 64> nibbles(uint8_t slot) {
        const auto h = silkworm::keccak256(ByteView{word(slot).bytes, 32});
        std::array<uint8_t, 64> n{};
        for (size_t i = 0; i < 64; ++i) n[i] = (i % 2 == 0) ? h.bytes[i / 2] >> 4 : h.bytes[i / 2] & 0x0F;
        return n;
    }
    static size_t shared(uint8_t x, uint8_t y) {
        const auto a = nibbles(x), b = nibbles(y);
        size_t i = 0;
        while (i < 64 && a[i] == b[i]) ++i;
        return i;
    }

    void land(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& txs,
              const std::vector<uint64_t>& gas) {
        const auto parent = rig.header(number);
        const auto probe = rig.run(make_tx_block(parent, w, txs, evmc::bytes32{}, gas));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto out = rig.run(make_tx_block(parent, w, txs, probe.state_root, gas));
        INFO("block " << number + 1 << ": " << out.validation_error);
        REQUIRE(out.status == Status::kValid);
        REQUIRE(rig.pipe->sync().has_value());
        ++number;
    }
    uint64_t number{1};

    // Without the hash-keyed table a bad path row fails instead of falling back to it.
    StorageExtStore(const char* tag, bool rwo, bool twin_ = false)
        : rig{tag, 2, 0, 2, -1, false, 4, /*hash_nodes=*/false, rwo}, twin{twin_} {
        // s1, s2 share exactly one nibble; s3 shares it too, so its insert unfolds the extension's child.
        for (unsigned a = 1; a < 256 && s2 == 0; ++a) {
            for (unsigned b = a + 1; b < 256 && s2 == 0; ++b) {
                if (shared(static_cast<uint8_t>(a), static_cast<uint8_t>(b)) != 1) continue;
                for (unsigned c = 1; c < 256; ++c) {
                    if (c == a || c == b || nibbles(static_cast<uint8_t>(c))[0] != nibbles(static_cast<uint8_t>(a))[0]) continue;
                    s1 = static_cast<uint8_t>(a);
                    s2 = static_cast<uint8_t>(b);
                    s3 = static_cast<uint8_t>(c);
                    break;
                }
                if (s3 == 0) s2 = 0;
            }
        }
        REQUIRE(s2 != 0);
        child_path = {nibbles(s1)[0]};
        contract = silkworm::create_address(signer.address, 0);
        owner = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{contract.bytes, 20}));
        land({{0, 1000, signer.address, 1'000'000'000}}, {}, {});
        if (twin) {
            contract_b = silkworm::create_address(signer.address, 1);
            owner_b = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{contract_b.bytes, 20}));
            land({}, {create_contract(signer, 0), create_contract(signer, 1)}, {kCreateGas, kCreateGas});
            land({}, {call_contract(signer, 2, contract, s1), call_contract(signer, 3, contract, s2),
                      call_contract(signer, 4, contract_b, s1), call_contract(signer, 5, contract_b, s2)},
                 {kCallGas, kCallGas, kCallGas, kCallGas});
        } else {
            land({}, {create_contract(signer, 0)}, {kCreateGas});
            land({}, {call_contract(signer, 1, contract, s1), call_contract(signer, 2, contract, s2)},
                 {kCallGas, kCallGas});
        }
        auto rt = rig.db->begin_read();
        REQUIRE(rt.has_value());
        const auto row = rig.db->get_node_at(*rt, owner, {child_path.data(), child_path.size()});
        REQUIRE(row.has_value());
        child_hash = row->first;
    }

    //! Injects one fault into the row the storage fold walks; wrong_hash keeps the fingerprint and corrupts the
    //! payload in place.
    void spoil(Fault f) {
        evmc::bytes32 child_fp{};
        Bytes child_rlp, root_rlp;
        evmc::bytes32 root_fp{};
        {
            auto rt = rig.db->begin_read();
            REQUIRE(rt.has_value());
            const auto row = rig.db->get_node_at(*rt, owner, {child_path.data(), child_path.size()});
            REQUIRE(row.has_value());
            child_fp = row->first;
            child_rlp = Bytes{row->second.begin(), row->second.end()};
            orig = SpoiledRow{owner, child_fp, child_path, child_rlp};
            if (f == Fault::wrong_hash) {
                const auto root = rig.db->get_node_at(*rt, owner, {});
                REQUIRE(root.has_value());
                root_fp = root->first;
                root_rlp = Bytes{root->second.begin(), root->second.end()};
                orig = SpoiledRow{owner, root_fp, {}, root_rlp};
            }
            rt->abort();
        }
        auto w = rig.db->begin_write();
        REQUIRE(w.has_value());
        switch (f) {
            case Fault::absent:
                REQUIRE(rig.db->del_node_at(*w, owner, {child_path.data(), child_path.size()}).has_value());
                break;
            case Fault::unusable: {
                evmc::bytes32 other = child_fp;
                other.bytes[0] ^= 0x01;
                REQUIRE(rig.db->put_node_at(*w, owner, {child_path.data(), child_path.size()}, other,
                                            ByteView{child_rlp})
                            .has_value());
                break;
            }
            case Fault::corrupt: {
                const Bytes junk{0x80};
                REQUIRE(rig.db->put_node_at(*w, owner, {child_path.data(), child_path.size()}, child_fp,
                                            ByteView{junk})
                            .has_value());
                break;
            }
            case Fault::leaf_corrupt:
                FAIL("the account trie only");
                break;
            case Fault::wrong_hash:
                if ((root_rlp[0] >> 4) & 1) root_rlp[0] ^= 0x01; else root_rlp[1] ^= 0x01;
                REQUIRE(rig.db->put_node_at(*w, owner, {}, root_fp, ByteView{root_rlp}).has_value());
                break;
        }
        REQUIRE(w->commit().has_value());
        rig.pipe->invalidate_shared_nodes();
    }

    BlockPipeline::Outcome set_third() {
        const auto parent = rig.header(number);
        if (twin)
            return rig.run(make_tx_block(parent, {}, {call_contract(signer, 6, contract, s3), call_contract(signer, 7, contract_b, s3)},
                                         evmc::bytes32{}, {kCallGas, kCallGas}));
        return rig.run(make_tx_block(parent, {}, {call_contract(signer, 3, contract, s3)}, evmc::bytes32{}, {kCallGas}));
    }
};

}  // namespace

TEST_CASE("BlockPipeline: an injected store fault at a storage trie is a store fault, never INVALID",
          "[node][pipeline][kDbCorrupt][triefault]") {
    const std::array<std::pair<Fault, Error>, 4> faults{
        std::pair{Fault::absent, Error::kTrieNodeMissing},
        std::pair{Fault::unusable, Error::kDbCorrupt},
        std::pair{Fault::corrupt, Error::kDbCorrupt},
        std::pair{Fault::wrong_hash, Error::kDbCorrupt},
    };
    const bool rwo = GENERATE(false, true);
    // A cold ancestor cache skips the re-run that checks payloads, so the verdict's own rehash decides.
    const bool cold = GENERATE(false, true);
    CAPTURE(rwo, cold);
    for (const auto& [fault, want] : faults) {
        INFO("fault: " << static_cast<int>(fault));
        StorageExtStore s{"stextfault", rwo};
        const uint64_t head_before = s.rig.pipe->head().number;
        s.spoil(fault);
        if (cold) s.rig.pipe->ancestor_cache_for_test().clear();
        const auto out = s.set_third();
        INFO("validation_error: " << out.validation_error);
        CHECK(out.status == Status::kInternalError);
        CHECK(out.internal == want);
        CHECK(s.rig.pipe->head().number == head_before);
        auto rt = s.rig.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK_FALSE(s.rig.db->get_header_rlp(*rt, head_before + 1).has_value());  // nothing committed
        rt->abort();
    }
}

TEST_CASE("BlockPipeline: a corrupt copy of a node whose hash another trie already recorded is a store fault",
          "[node][pipeline][kDbCorrupt][triefault]") {
    // Two contracts with the same storage: their tries hold the same nodes under different owners. One owner's root
    // row is corrupted in place; whichever trie the fold reads first, the other's good copy must not hide it.
    const bool rwo = GENERATE(false, true);
    const bool spoil_b = GENERATE(false, true);
    CAPTURE(rwo, spoil_b);
    StorageExtStore s{"stdup", rwo, /*twin=*/true};
    const uint64_t head_before = s.rig.pipe->head().number;
    if (spoil_b) s.owner = s.owner_b;
    s.spoil(Fault::wrong_hash);
    s.rig.pipe->ancestor_cache_for_test().clear();
    const auto out = s.set_third();
    INFO("validation_error: " << out.validation_error);
    CHECK(out.status == Status::kInternalError);
    CHECK(out.internal == Error::kDbCorrupt);
    CHECK(s.rig.pipe->head().number == head_before);
    // The conflict verdict drops the shared cache: healed without a clear, the same block reaches its own verdict.
    restore_row(s.rig, s.orig);
    const auto healed = s.set_third();
    INFO("healed validation_error: " << healed.validation_error);
    CHECK(healed.status == Status::kInvalid);
    CHECK(healed.validation_error == "state root mismatch");
}

TEST_CASE("BlockPipeline: a store fault leaves no suspect node in the shared cache, so the healed store answers again",
          "[node][pipeline][kDbCorrupt][triefault]") {
    // The prefetch fills the shared cache from the store unverified: after a fault verdict what it holds is suspect.
    // The row is put back WITHOUT clearing the cache; the same block must then reach its own verdict.
    const bool rwo = GENERATE(false, true);
    const Fault fault = GENERATE(Fault::unusable, Fault::corrupt, Fault::wrong_hash, Fault::leaf_corrupt);
    const bool storage = GENERATE(false, true);
    CAPTURE(rwo, static_cast<int>(fault), storage);
    if (storage && fault == Fault::leaf_corrupt) return;
    if (storage) {
        StorageExtStore s{"stpoison", rwo};
        s.spoil(fault);
        const auto bad = s.set_third();
        CHECK(bad.status == Status::kInternalError);
        restore_row(s.rig, s.orig);
        const auto out = s.set_third();
        INFO("validation_error: " << out.validation_error);
        CHECK(out.status == Status::kInvalid);
        CHECK(out.validation_error == "state root mismatch");
    } else {
        ExtRootStore s{"expoison", rwo};
        s.spoil(fault);
        const auto bad = s.pay_a();
        CHECK(bad.status == Status::kInternalError);
        restore_row(s.rig, s.orig);
        const auto out = s.pay_a();
        INFO("validation_error: " << out.validation_error);
        CHECK(out.status == Status::kInvalid);
        CHECK(out.validation_error == "state root mismatch");
    }
}
