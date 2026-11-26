// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The speculative workers' shared trie-path warming: WarmQueue (warm_queue.hpp) and the use BlockPipeline makes of it
// (Config::warm_shared).
//
// The first half drives the queue alone, with a warm function that records what it was asked and, where it matters, takes
// a while. What has to hold is what the pipeline relies on:
//   - a path a producer has published can be warmed before that producer, or any other, has finished;
//   - a path that several producers publish is warmed once;
//   - a thread that drains does not stop while a producer may still publish, and does not stop before the queue is empty:
//     no path is lost to the order in which it looks at the one and at the other;
//   - once the stop flag is set no thread begins another path, a thread that waits for paths stops (with a wake-up at
//     once, without one within the backstop), and nothing runs after the threads have been joined;
//   - with a width, no more threads than that are inside the warm function at once, every one of them is used, a thread
//     that goes on from one chunk to the next keeps its place and one that waits for a place holds none, a throw or a
//     stop gives the place back, and every wake-up a waiter relies on is sent (the tests that say so give the queue a
//     backstop of seconds, which a lost wake-up would have to wait out).
// The second half runs whole blocks through BlockPipeline::execute with the shared queue on and off, and with helpers (each
// test in both schedules of the speculative workers: fixed buckets and sender chains, spec_chains_test.cpp): the
// state root, the witness and the paths warmed must not differ (the storage slots a contract's transactions touch too,
// which a worker publishes as its recorder grows), the figures on the VALID line must add up and sit where they were
// meant to (after the older parts and before the serial meter's, with us and majflt still the last two objects), a worker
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
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/warm_queue.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::prefetch;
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

TEST_CASE("WarmQueue: the cap is the limit while it is set, and a lone cap limits a drain that had no width",
          "[node][warm][queue][cap]") {
    std::atomic<bool> cancel{false};
    // The width is what the queue was built to; the cap is what may be held now, and the smaller of the two binds.
    WarmQueue q{1, 8, &cancel, 4};
    CHECK(q.limit() == 4);
    q.set_cap(9);
    CHECK(q.limit() == 4);  // wider than the width, which still binds
    q.set_cap(2);
    CHECK(q.limit() == 2);
    q.set_cap(0);
    CHECK(q.limit() == 4);  // the width handed back -- a cap of none, not a limit of none
    CHECK(q.width() == 4);
    // With no width there is nothing to narrow, and a cap on its own still limits: that is the --warm-width 0 arm.
    WarmQueue n{1, 8, &cancel, 0};
    CHECK(n.limit() == 0);
    n.set_cap(3);
    CHECK(n.limit() == 3);
    CHECK(n.width() == 0);
    // The chunk is shared out among the threads that may hold one at that moment, not among the width: at a cap of one
    // the queue is not cut into kMaxChunk runs for one thread while the rest wait for a place.
    CHECK(WarmQueue{1, 64, &cancel, 0}.chunk_for(480) == 3);
    WarmQueue c{1, 64, &cancel, 0};
    c.set_cap(1);
    CHECK(c.chunk_for(480) == WarmQueue::kMaxChunk);
    CHECK(c.chunk_for(4) == 2);
    CHECK(c.chunk_for(4, 64) == 1);
}

TEST_CASE("WarmQueue: a cap set before the drain holds it to the smaller of the cap and the width",
          "[node][warm][queue][cap][width]") {
    struct Case {
        unsigned width, cap, bound;
    };
    const Case c = GENERATE(Case{0, 2, 2}, Case{2, 2, 2}, Case{5, 2, 2}, Case{1, 4, 1});
    CAPTURE(c.width, c.cap, c.bound);
    constexpr unsigned kThreads = 8;
    constexpr uint64_t kPaths = 240;
    std::atomic<bool> cancel{false};
    WarmQueue q{1, kThreads, &cancel, c.width};
    q.set_cap(c.cap);  // before any thread takes a chunk, as the pipeline sets it for a block
    std::atomic<unsigned> inside{0}, peak{0}, arrivals{0};
    Seen seen;
    auto warm = [&](const PathJob& j) {
        const unsigned level = inside.fetch_add(1) + 1;
        for (unsigned p = peak.load(); p < level && !peak.compare_exchange_weak(p, level);) {
        }
        seen.add(number_of(j));
        // The first `bound` warm calls wait for each other, so that the limit is seen to be reached and not only kept;
        // after that they take the time a cold read does, and the threads beyond it queue for a place.
        if (arrivals.fetch_add(1) < c.bound) {
            const auto limit = Clock::now() + milliseconds{3000};
            while (inside.load() < c.bound && Clock::now() < limit) std::this_thread::yield();
        } else {
            std::this_thread::sleep_for(microseconds{200});
        }
        inside.fetch_sub(1);
        return size_t{1};
    };
    std::vector<PathJob> all;
    for (uint64_t i = 0; i < kPaths; ++i) all.push_back(job(i));
    q.publish(all);
    q.producer_done();
    std::atomic<unsigned> left{0};
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            q.drain(warm);
            left.fetch_add(1);
        });
    }
    // Bounded, and lifted before the join: a place the drain counted but never gave back leaves every thread after it
    // waiting for one, and the backstop only makes it look again to find the places still full. With no cap the places
    // are not counted at all, so the threads come back and can be joined to report the failure.
    const bool drained = eventually([&] { return left.load() == kThreads; }, milliseconds{20000});
    if (!drained) {
        q.set_cap(0);
        q.wake();
    }
    for (auto& t : threads) t.join();
    REQUIRE(drained);
    CHECK(peak.load() == c.bound);  // the smaller of the two bound, and was reached
    std::vector<uint64_t> want(kPaths);
    for (uint64_t i = 0; i < kPaths; ++i) want[i] = i;
    CHECK(seen.sorted() == want);
    CHECK(q.taken() == kPaths);
}

TEST_CASE("WarmQueue: a cap set and handed back under a running drain warms every path once and strands nothing",
          "[node][warm][queue][cap][width]") {
    // What --warm-barrier gives the pipeline: the drain runs at its width, the caller narrows it to a place or two while
    // the engine thread waits for the block's last speculated transaction, and hands the width back when the wait ends.
    // Both moves land on threads already draining, which is where the place accounting can go wrong: a thread that took
    // its place while the queue was squeezed has to give back that one when it leaves (not the one the limit says now),
    // and a thread the squeeze parked has to see the width come back. The backstop is 3 s for that reason: a place left
    // counted to a thread that has gone, or a wake-up nobody sent, leaves the next drain waiting for a place that is
    // free and finding it full every time the backstop wakes it, so the bug is a round that never ends here rather than
    // one that passes 5 ms late.
    const unsigned width = GENERATE(0u, 4u);  // a cap on its own, and a cap under a width (the pipeline's min of two)
    constexpr unsigned kThreads = 8;
    constexpr uint64_t kPaths = 300;
    constexpr milliseconds kPrompt{800};  // a whole round's warming, not the backstop
    CAPTURE(width);
    std::atomic<bool> cancel{false};
    WarmQueue q{1, kThreads, &cancel, width, milliseconds{3000}};
    Seen seen;
    std::atomic<unsigned> inside{0}, warmed{0};
    auto warm = [&](const PathJob& j) {
        inside.fetch_add(1);
        seen.add(number_of(j));
        warmed.fetch_add(1);
        std::this_thread::sleep_for(microseconds{300});  // the time a cold read takes
        inside.fetch_sub(1);
        return size_t{1};
    };
    // The one producer has published all it will: a drainer leaves when the queue is empty, which is how a round ends.
    q.producer_done();
    uint64_t base = 0;

    // A round that ends however it must: the threads are let out of a stranded wait before they are joined, so that the
    // failure below is reported instead of hanging the suite on it (with no cap the places are not counted at all).
    auto let_out = [&](const bool finished) {
        if (!finished) {
            q.set_cap(0);
            q.wake();
        }
    };

    // Round 1: the squeeze arrives while the drain runs, and goes while it runs.
    {
        std::vector<PathJob> all;
        for (uint64_t i = 0; i < kPaths; ++i) all.push_back(job(base + i));
        base += kPaths;
        q.publish(all);
        const unsigned before = warmed.load();
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < kThreads; ++t) threads.emplace_back([&] { q.drain(warm); });
        REQUIRE(eventually([&] { return warmed.load() > before; }, kPrompt));  // it is draining
        q.set_cap(1);                     // ...until the barrier waits for the last transaction of the block
        // A chunk of 16 paths takes 5 ms at most, so by now every thread that held a place from before the squeeze has
        // reached a chunk boundary and given it up. Sampled, not looked at once: the one holder that is left is between
        // two chunks for a microsecond at a time, and a single look could land there.
        std::this_thread::sleep_for(milliseconds{10});
        bool capped = true;
        const auto until = Clock::now() + milliseconds{20};
        while (Clock::now() < until) {
            if (inside.load() > 1) capped = false;
            std::this_thread::sleep_for(microseconds{200});
        }
        CHECK(capped);
        q.set_cap(0);  // the barrier opened: the whole width back, to threads parked on the cap
        const bool finished = eventually([&] { return warmed.load() == before + kPaths; }, kPrompt);
        let_out(finished);
        for (auto& t : threads) t.join();
        REQUIRE(finished);
    }

    // Round 2: one place, and a warmer that leaves the way a throw or a stop leaves it -- through release(), holding the
    // place the cap counted. Give that place back on the live limit rather than on what the take() counted and the round
    // after this one never starts.
    {
        q.set_cap(1);
        q.publish(jobs_of({base, base + 1, base + 2}));  // chunk_for(3, 1) = 1: one path each, so the throw drops nothing
        base += 3;
        std::atomic<unsigned> throws{0}, left{0};
        auto warm_once_bad = [&](const PathJob& j) {
            (void)warm(j);
            if (throws.fetch_add(1) == 0) throw std::runtime_error{"the first path fails"};
            return size_t{1};
        };
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < kThreads; ++t) {
            threads.emplace_back([&] {
                try {
                    q.drain(warm_once_bad);
                } catch (const std::runtime_error&) {
                }
                left.fetch_add(1);
            });
        }
        const bool all_left = eventually([&] { return left.load() == kThreads; }, kPrompt);
        let_out(all_left);
        for (auto& t : threads) t.join();
        REQUIRE(all_left);
    }

    // Round 3: the second drain, on the same queue, still narrowed to one place.
    {
        std::vector<PathJob> all;
        for (uint64_t i = 0; i < kPaths; ++i) all.push_back(job(base + i));
        base += kPaths;
        q.publish(all);
        const unsigned before = warmed.load();
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < kThreads; ++t) threads.emplace_back([&] { q.drain(warm); });
        const bool finished = eventually([&] { return warmed.load() == before + kPaths; }, kPrompt);
        let_out(finished);
        for (auto& t : threads) t.join();
        REQUIRE(finished);
    }

    std::vector<uint64_t> want(base);
    for (uint64_t i = 0; i < base; ++i) want[i] = i;
    CHECK(seen.sorted() == want);  // every path of every round, once, whoever held a place when it warmed
    CHECK(q.taken() == base);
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

TEST_CASE("warm_each and summarize: the old per-worker loop, and the figures taken from the threads' times",
          "[node][warm][queue]") {
    std::atomic<bool> cancel{false};
    WarmTimes times;
    std::vector<uint64_t> order;
    const auto n = warm_each(jobs_of({5, 3, 9}), [&](const PathJob& j) {
        order.push_back(number_of(j));
        return size_t{10};
    }, cancel, times);
    CHECK(n == 30);
    CHECK(order == std::vector<uint64_t>{5, 3, 9});  // in the order given, repeats and all
    CHECK(times.jobs == 3);
    // A cancel stops it before the next path.
    WarmTimes more;
    int calls = 0;
    const auto m = warm_each(jobs_of({1, 2, 3, 4}), [&](const PathJob&) {
        if (++calls == 2) cancel.store(true);
        return size_t{1};
    }, cancel, more);
    CHECK(m == 2);
    CHECK(more.jobs == 2);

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
    slots[2].warm.first = at(5);  // a helper that ran nothing: 6 ms in 1 call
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

using Curve = evmmax::secp256k1::Curve;
using Fr = Curve::Fr;

const evmmax::secp256k1::AffinePoint& generator() {
    using namespace intx::literals;
    static const evmmax::secp256k1::AffinePoint G{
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
        address = evmmax::secp256k1::to_address(evmmax::ecc::to_affine(evmmax::ecc::mul(generator(), d)));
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
            const auto R = evmmax::ecc::to_affine(evmmax::ecc::mul(generator(), k));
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

silkworm::Transaction create_contract(const Signer& from, uint64_t nonce) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 100'000;
    tx.data = init_code();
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
    tx.data = Bytes(32, 0);
    tx.data[31] = slot;
    from.sign(tx);
    return tx;
}

//! The path of an account, as a worker keys it: the account trie (no owner) at the hash of the address.
PathJob account_path(const evmc::address& a) {
    return PathJob{evmc::bytes32{}, std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{a.bytes, 20}))};
}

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
//! shared warming as asked.
struct Rig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::shared_ptr<Probe> probe = std::make_shared<Probe>();
    std::unique_ptr<BlockPipeline> pipe;

    //! `width` (if not negative): Config::warm_width; otherwise the node's default. `sched`: Config::spec_schedule.
    //! `barrier`/`barrier_width`: Config::warm_barrier and its width (--warm-barrier).
    Rig(const char* tag, bool shared, unsigned helpers, unsigned workers, uint32_t max_readers = 0, unsigned reuse = 2,
        int width = -1, SpecSchedule sched = BlockPipeline::Config{}.spec_schedule, uint8_t barrier = 0,
        unsigned barrier_width = 0, bool skip_warmed = false)
        : tmp{tag} {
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
        pc.prefetch_threads = 4;
        pc.prewarm_threads = workers;
        pc.reuse_mode = reuse;
        pc.reuse_general_deltas = true;
        pc.shared_node_cache_bytes = size_t{64} << 20;
        pc.warm_shared = shared;
        pc.prefetch_skip_warmed = skip_warmed;
        if (width >= 0) pc.warm_width = static_cast<unsigned>(width);
        pc.warm_barrier = barrier;
        pc.warm_barrier_width = barrier_width;
        pc.warm_io_threads = helpers;
        pc.spec_schedule = sched;
        pc.warm_probe_for_test = [p = probe](const PathJob& j) { p->hit(j); };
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
        if (took != nullptr) *took = std::chrono::duration_cast<microseconds>(Clock::now() - t0);
        probe->returned.store(true);
        return out;
    }
};

using Status = BlockPipeline::Outcome::Status;

//! Pipelines over the same chain, fed the same blocks: [0] warms per worker (as it always did), the others from the
//! shared queue: [1] as the node runs it, [2] with helpers beside the workers, and, if asked, [3] at a width of 2.
struct Twins {
    std::vector<Signer> signers;
    std::vector<evmc::address> recipients, universe;
    std::vector<uint64_t> nonces;
    std::vector<std::unique_ptr<Rig>> rigs;
    std::vector<std::vector<BlockPipeline::Outcome>> history;  // per rig, per block
    uint64_t number{1};
    size_t blocks_with_repeats{0};
    SpecSchedule sched;  //!< how the rigs' workers are given their transactions

    explicit Twins(unsigned workers, size_t senders = 5, size_t helpers_in_last = 3, bool narrow = false,
                   SpecSchedule sched_ = BlockPipeline::Config{}.spec_schedule, bool with_skip = false)
        : sched{sched_} {
        rigs.push_back(std::make_unique<Rig>("off", false, 0, workers, 0, 2, -1, sched));
        rigs.push_back(std::make_unique<Rig>("on", true, 0, workers, 0, 2, -1, sched));
        rigs.push_back(std::make_unique<Rig>("io", true, static_cast<unsigned>(helpers_in_last), workers, 0, 2, -1, sched));
        if (narrow) rigs.push_back(std::make_unique<Rig>("narrow", true, 0, workers, 0, 2, /*width=*/2, sched));
        // --prefetch-skip-warmed: the shared warming, and a prefetch that leaves out what it walked.
        if (with_skip) rigs.push_back(std::make_unique<Rig>("skip", true, 0, workers, 0, 2, -1, sched, 0, 0, true));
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
            // multiset, and counted the same way in both modes. With the buckets, which worker runs what is fixed, so the
            // count is too (an account that several workers touch is published by each); with the chains it depends on which
            // workers happened to take a chain, so only the distinct paths are the same, and no list is shorter than that.
            const auto& u = out.us;
            if (sched == SpecSchedule::kStatic) {
                CHECK(out.prewarm_keys == base.prewarm_keys);
            } else {
                CHECK(out.prewarm_keys >= base.us.warm_distinct);
            }
            CHECK(u.warm_jobs == out.prewarm_keys);
            CHECK(u.warm_distinct == base.us.warm_distinct);
            CHECK(u.warm_distinct <= u.warm_jobs);
            if (txs.size() >= 4) {  // a block with fewer is not speculated
                CHECK(u.warm_mode == (k == 0 ? 0u : 1u));
                // The cap in force (the node's 24 for the arms that were not given one), and what the paths warmed at once
                // can have reached: a thread in the warm function is one that holds a chunk.
                const unsigned cap = k == 0 ? 0u : k == 3 ? 2u : BlockPipeline::Config{}.warm_width;
                CHECK(u.warm_width == cap);
                CHECK(u.warm_peak >= 1);
                if (cap != 0) CHECK(u.warm_peak <= cap);
                // Per worker, every path of the list is warmed, repeats too; shared, each distinct path once.
                CHECK(u.warm_done == (k == 0 ? u.warm_jobs : u.warm_distinct));
                CHECK(rigs[k]->probe->calls.load() == u.warm_done);
                CHECK(u.warm_threads >= 1);
                CHECK(u.warm_mean <= u.warm_max);
                CHECK(u.warm_max <= u.warm_span);
                CHECK(u.warm_tail <= u.warm_span);
            } else {
                CHECK(u.warm_mode == 0u);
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
                if (k != 0) CHECK(n == 1u);
            }
            for (const auto& [p, n] : warmed[0]) base_paths.insert(p);
            CHECK(paths == base_paths);
            CHECK(paths.size() == u.warm_distinct);
        }
        if (history[1].back().us.warm_distinct < history[1].back().us.warm_jobs) ++blocks_with_repeats;
    }
};

}  // namespace

TEST_CASE("BlockPipeline: the shared warming is on by default, and its helpers are not", "[node][warm][pipeline]") {
    const BlockPipeline::Config c{};
    CHECK(c.warm_shared);
    CHECK(c.warm_width == 24);
    CHECK(c.warm_io_threads == 0);
    CHECK_FALSE(static_cast<bool>(c.warm_probe_for_test));
}

TEST_CASE("BlockPipeline: a chain runs the same with the paths warmed per worker, from the shared queue, and with helpers",
          "[node][warm][pipeline]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    Twins twins{/*workers=*/4, /*senders=*/5, /*helpers_in_last=*/3, /*narrow=*/true, sched};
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
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    Twins twins{/*workers=*/4, /*senders=*/5, /*helpers_in_last=*/3, /*narrow=*/true, sched, /*with_skip=*/true};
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
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // Plain transfers touch accounts only. Here several transactions of one sender (so of one worker) call one contract, each
    // setting a slot nobody has set: the contract's account is published by the first, and the slots by the one that read
    // them, one after another, as the recorder grows. Other senders call it too, so that its slots arrive from several workers.
    Twins twins{/*workers=*/4, /*senders=*/4, /*helpers_in_last=*/3, /*narrow=*/false, sched};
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
        for (const auto& [path, n] : twins.rigs[1]->probe->snapshot()) slot_paths += path.first == owner ? 1u : 0u;
        if (slot_paths >= txs.size()) ++blocks_with_slots;
    }
    // Every call's slot was warmed, in the shared arm, in every block.
    CHECK(blocks_with_slots == 6);
    // And the storage trie held more than the account's own path: the workers warmed paths below it.
    CHECK(twins.history[1].back().us.warm_distinct > twins.history[1].back().us.warm_threads);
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

TEST_CASE("The VALID line carries the warming's figures after the older parts, and us and majflt stay the last two objects",
          "[node][warm][pipeline][engine]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    const bool shared = GENERATE(false, true);
    CAPTURE(shared);
    Rig rig{"line", shared, 0, 4, 0, 2, -1, sched};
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
        const nlohmann::json request{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV3"},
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
    CHECK(top[top.size() - 2] == "us");
    CHECK(top[top.size() - 1] == "majflt");
    CHECK(top.front() == "newPayload");
    const auto parts = keys_of(j["us"]["parts"]);
    // Every figure that was there is still there, before the warming's, in its place (the speculative pass's schedule, spec_chains_test.cpp,
    // follows spec_wait). The commit thread's own phases, which the wait above joins, were added after it: they are the
    // previous block's commit and the witness write that follows it (engine_fork_test.cpp).
    const std::vector<std::string> before{"commit_wait",    "refresh_head",       "commit_begin_write", "commit_block",
                                          "commit_txn",     "commit_shared",      "commit_flat",        "commit_after",
                                          "commit_persist", "commit_flush",       "begin_read",         "key_pf",
                                          "reset",          "state",              "spec_setup",         "launch",
                                          "spec_wait",      "spec_sched",         "spec_chains",        "spec_busy_ms",
                                          "spec_last_ms",   "spec_left_out",      "spec_t50_us",        "spec_t90_us",
                                          "spec_max_chain_txs", "spec_max_chain_gas", "spec_max_tx_gas",
                                          "spec_straggler_ms",  "spec_last_index",    "spec_exec_missing",
                                          "spec_await1_us", "spec_race_run_n",    "spec_race_run_us",
                                          "spec_race_queued_n", "spec_race_fallback_n",
                                          "spec_race_run_caps", "db_account",         "db_slot",
                                          "db_code",        "pf_join",            "pf_jobs",            "pf_warm",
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
    // (the same "ms" figures and the same strict thresholds), printed instead of derived.
    CHECK(j["io_stall"] ==
          (j["ms"]["prefetch"].get<uint64_t>() > 100 || j["ms"]["prewarm"].get<uint64_t>() > 150 ? 1 : 0));
    // ...and the warming's follow "commit", in their order, and are followed by nothing but the re-speculation's figures and the
    // serial pass's meter (the "respec_*" and "ser_*" members, which end "parts": flat_cache_test.cpp).
    const std::vector<std::string> warm{"warm_jobs",    "warm_distinct", "warm_done", "warm_threads", "warm_max",
                                        "warm_mean",     "warm_span",     "warm_tail", "warm_mode",    "warm_width",
                                        "warm_barrier",  "warm_peak"};
    const auto at = std::find(parts.begin(), parts.end(), "warm_jobs");
    REQUIRE(at != parts.end());
    CHECK(std::vector<std::string>(at, at + static_cast<std::ptrdiff_t>(warm.size())) == warm);
    CHECK(*(at - 1) == "commit");
    // (the re-speculation's "respec_*" figures come between them: flat_cache_test.cpp)
    for (auto it = at + static_cast<std::ptrdiff_t>(warm.size()); it != parts.end(); ++it) {
        CHECK((it->starts_with("ser_") || it->starts_with("respec_")));
    }
    // What they say: this block's paths, warmed from the shared queue or per worker.
    const auto& p = j["us"]["parts"];
    CHECK(p["warm_mode"] == (shared ? 1 : 0));
    CHECK(p["warm_width"] == (shared ? BlockPipeline::Config{}.warm_width : 0u));
    // The arm field is the limit the queue ran at and not the width the config asked for: this rig has four workers and
    // the default width of 24, which cannot bind against them (WarmQueue's constructor turns a width at or above the
    // threads that drain into no limit), so the honest answer is 0 with the queue and without it. Where the width binds,
    // and where the barrier's cap binds under it, is the pipeline test of the same field.
    CHECK(p["warm_barrier"] == 0u);
    CHECK(p["warm_peak"].get<uint64_t>() >= 1);
    CHECK(p["warm_peak"].get<uint64_t>() <= p["warm_done"].get<uint64_t>());
    CHECK(p["warm_jobs"] == j["prewarm_keys"]);
    CHECK(p["warm_jobs"].get<uint64_t>() > 0);
    CHECK(p["warm_distinct"].get<uint64_t>() <= p["warm_jobs"].get<uint64_t>());
    CHECK(p["warm_done"] == (shared ? p["warm_distinct"] : p["warm_jobs"]));
    CHECK(p["warm_threads"].get<uint64_t>() >= 1);
    CHECK(p["warm_mean"].get<uint64_t>() <= p["warm_max"].get<uint64_t>());
    CHECK(p["warm_tail"].get<uint64_t>() <= p["warm_span"].get<uint64_t>());
    // The pass's schedule (spec_chains.hpp): which way the transactions were given out, how many chains the block had (four
    // senders), none left out, and how it went (in milliseconds, as the two names say): the last transaction ended before the
    // serial pass was released, and the workers were busy for no longer than all four of them for as long as that took.
    CHECK(p["spec_sched"] == (sched == SpecSchedule::kChains ? 1 : 0));
    CHECK(p["spec_chains"] == 4);
    CHECK(p["spec_left_out"] == 0);
    CHECK(p["spec_last_ms"].get<uint64_t>() <= (p["spec_wait"].get<uint64_t>() + 500) / 1000);
    CHECK(p["spec_busy_ms"].get<uint64_t>() <= 4 * (p["spec_last_ms"].get<uint64_t>() + 1) + 1);
}

TEST_CASE("BlockPipeline: a worker with many slow paths no longer sets how long the join waits", "[node][warm][pipeline]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    Twins twins{/*workers=*/8, /*senders=*/6, /*helpers_in_last=*/4, /*narrow=*/false, sched};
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
    // Per worker: the heavy worker warms its slow accounts, one after another, after its last transaction. Shared: the
    // others warmed them as they were published, and what is left is the last transaction's.
    const uint32_t per_worker_tail = median(0, tail);
    CHECK(per_worker_tail > kHeavy * kSlowUs * 3 / 4);
    for (size_t k = 1; k < twins.rigs.size(); ++k) {
        CHECK(median(k, tail) * 3 < per_worker_tail);
        CHECK(median(k, span) < median(0, span));
        CHECK(median(k, join) <= median(0, join));
    }
}

TEST_CASE("BlockPipeline: a block answered before its workers are done does not wait for them, or meet them later",
          "[node][warm][pipeline][cancel]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // A first transaction with a nonce the sender has not reached: the serial pass rejects the block as soon as it starts,
    // while the workers (which ran the other transactions) are still warming paths that take 200 ms each. The same block
    // with a wrong state root is rejected only after the join, so it takes as long as the warming does.
    // Which arm of the twins: 0 warms per worker, 1 from the shared queue, 3 from it at a width of 2 (most of the threads
    // that are done are then waiting for a place, and a stop has to reach them there).
    const int arm = GENERATE(0, 1, 3);
    // Rejected on the ancestors a cache supplied, a block is run again from the database before any verdict (which stops
    // the first run's workers and starts others); with the cache emptied it is answered at once.
    const bool again = GENERATE(false, true);
    CAPTURE(arm, again);
    Twins twins{/*workers=*/8, /*senders=*/6, /*helpers_in_last=*/0, /*narrow=*/true, sched};
    std::mt19937_64 rng{11};
    twins.fund();
    twins.run({}, twins.random_txs(rng, 6));  // after it the ancestors come from the cache, as in the node
    Rig& rig = *twins.rigs[static_cast<size_t>(arm)];
    const auto parent = rig.header(twins.number);
    std::vector<silkworm::Transaction> good;
    for (uint64_t k = 0; k < 48; ++k) {
        good.push_back(transfer(twins.signers[1 + k % 5], twins.nonces[1 + k % 5]++, addr(200000 + k), 1));
    }
    auto bad = good;
    bad.insert(bad.begin(), transfer(twins.signers[0], twins.nonces[0] + 7, twins.recipients[0], 1));
    rig.probe->delay_us.store(arm == 3 ? 60'000 : 200'000);  // two at a time: the block takes long enough with less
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

TEST_CASE("BlockPipeline: helpers the reader table cannot hold are cut, and the paths are still warmed",
          "[node][warm][pipeline]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // 48 reader slots less the 32 the pipeline keeps for others leave room for 16 threads: 8 workers and 12 helpers asked
    // for become 8 workers and what is left.
    Rig tight{"tight", true, 12, 8, /*max_readers=*/48, 2, -1, sched};
    Rig plain{"plain", false, 0, 8, 0, 2, -1, sched};
    std::mt19937_64 rng{5};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 4; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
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
        const auto probe = plain.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == Status::kInvalid);
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        const auto a = plain.run(block);
        const auto b = tight.run(block);
        REQUIRE(a.status == Status::kValid);
        REQUIRE(b.status == Status::kValid);
        ++number;
        CHECK(b.state_root == a.state_root);
        CHECK(b.us.warm_done == b.us.warm_distinct);  // every worker found a reader slot, and everything was warmed
        CHECK(b.us.warm_mode == (blk == 0 ? 0u : 1u));  // the funding block has no transactions to speculate
    }
}

TEST_CASE("BlockPipeline: with a width, no more paths are warmed at once than it allows, and the block is the same",
          "[node][warm][pipeline][width]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // Eight workers, every path a 1.5 ms read (the hook): the arm without a limit has every thread that is done warm at
    // once, the other the number it was given, and both answer as the per-worker arm does.
    const int width = GENERATE(1, 2, 3);
    CAPTURE(width);
    Rig plain{"w_plain", false, 0, 8, 0, 2, -1, sched};
    Rig unlimited{"w_open", true, 0, 8, 0, 2, /*width=*/0, sched};
    Rig narrow{"w_narrow", true, 0, 8, 0, 2, width, sched};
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

TEST_CASE("BlockPipeline: the line says which barrier arm a block ran, as the limit the queue was held to",
          "[node][warm][pipeline][cap]") {
    // A width below the workers, so that the queue really is limited and the cap has something to be the smaller of: a
    // width at or above the threads that drain is no width at all (WarmQueue's constructor says so).
    constexpr unsigned kWidth = 2;
    // The barrier is decided per block and is gone from the process by the time the line is written, so the outcome has to
    // carry what the queue was held to, or a window over a run of it cannot say afterwards which of its blocks were
    // treated. Not the cap the flags asked for (a cap at or above the width narrows nothing, and then the arm that was to
    // be treated is its own control, which reads as a null result and is not one) and not the block's bit (which says
    // what was asked for, and nothing at all about a block that had no shared queue). Four rigs over the same blocks: the
    // per-worker arm, the shared arm uncapped, the shared arm capped to one thread, and the same capped on alternate
    // blocks -- which is how the run reads its arms.
    Rig plain{"b_plain", false, 0, 4, 0, 2, /*width=*/kWidth};
    Rig control{"b_control", true, 0, 4, 0, 2, /*width=*/kWidth};
    Rig narrow{"b_narrow", true, 0, 4, 0, 2, /*width=*/kWidth, BlockPipeline::Config{}.spec_schedule, /*barrier=*/1,
               /*barrier_width=*/1};
    Rig halves{"b_halves", true, 0, 4, 0, 2, /*width=*/kWidth, BlockPipeline::Config{}.spec_schedule, /*barrier=*/2,
               /*barrier_width=*/1};
    std::vector<Signer> signers;
    for (uint64_t i = 1; i <= 4; ++i) signers.emplace_back(i);
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    std::vector<uint64_t> nonces(signers.size(), 0);
    for (uint64_t blk = 0; blk < 5; ++blk) {  // the funding block, then four of transactions: two of each parity
        std::vector<silkworm::Transaction> txs;
        if (blk > 0) {
            for (uint64_t i = 0; i < 24; ++i) {
                const size_t s = (i + blk) % signers.size();
                txs.push_back(transfer(signers[s], nonces[s]++, addr(6000 + 31 * blk + i), 1 + i));
            }
        }
        const std::vector<silkworm::Withdrawal> w = blk == 0 ? fund : std::vector<silkworm::Withdrawal>{};
        const auto parent = plain.header(blk + 1);
        const auto probe = plain.run(make_tx_block(parent, w, txs, evmc::bytes32{}));
        REQUIRE(probe.status == Status::kInvalid);
        const auto block = make_tx_block(parent, w, txs, probe.state_root);
        const auto expected = plain.run(block);
        REQUIRE(expected.status == Status::kValid);
        const auto open = control.run(block);
        const auto thin = narrow.run(block);
        const auto alt = halves.run(block);
        REQUIRE(open.status == Status::kValid);
        REQUIRE(thin.status == Status::kValid);
        REQUIRE(alt.status == Status::kValid);
        // The cap moves when the paths are warmed and nothing else: the same block, the same root, the same witness.
        CHECK(thin.state_root == expected.state_root);
        CHECK(thin.witness_bytes == expected.witness_bytes);
        CHECK(open.witness_bytes == expected.witness_bytes);
        CHECK(alt.witness_bytes == expected.witness_bytes);
        if (blk == 0) continue;  // the funding block has no transactions to speculate
        CHECK(expected.us.warm_mode == 0u);
        CHECK(expected.us.warm_barrier == 0u);   // no queue: no arm to report, and no width either
        CHECK(expected.us.warm_width == 0u);
        CHECK(open.us.warm_barrier == kWidth);   // never narrowed: it ran at its width, and says its width
        CHECK(thin.us.warm_barrier == 1u);       // the cap, because the cap bound
        CHECK(thin.us.warm_width == kWidth);     // ...with the width beside it, so that the two are not confused
        CHECK(alt.us.warm_barrier == ((block.header.number & kWarmBarrierBit) != 0 ? 1u : kWidth));
        // What the arm is made to do: hold the drain to one thread, and still warm every path the block published.
        CHECK(thin.us.warm_done == thin.us.warm_distinct);
        CHECK(thin.us.warm_distinct == open.us.warm_distinct);
        CHECK(thin.us.warm_peak >= 1u);
    }
}

TEST_CASE("BlockPipeline: a worker publishes after each transaction, so the paths it touched first are warmed while it runs",
          "[node][warm][pipeline]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // One sender sends a long chain of transfers to accounts nobody has touched: one worker runs them all, and the others,
    // with a few transactions each, are done long before it is. Published after each transaction, the first of its paths
    // are warmed by those others (and by the helpers) in the first moments of the speculative pass. Published only when
    // the worker is done, nothing of its would be warmed before the serial pass is released.
    // Without reuse and with the ancestors read from the database, a block with a wrong root is answered by the run that
    // executed it, not by a second one (which is what a block that applied captures, or whose ancestors a cache supplied,
    // gets before any verdict): the stretches in its outcome are those of the run the hook saw.
    Rig rig{"incremental", /*shared=*/true, /*helpers=*/3, /*workers=*/8, /*max_readers=*/0, /*reuse=*/0, /*width=*/-1, sched};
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
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // The hook fails every 7th path, on whichever thread has it: a worker that is done and drains, a helper, or (per
    // worker) a worker with a list of its own. That thread leaves, the others go on, and every worker still tells the
    // queue that it is done, so that none of the threads left waits for it for ever.
    const int arm = GENERATE(0, 1, 2);  // per worker, shared, shared with helpers
    CAPTURE(arm);
    Rig plain{"fail_plain", false, 0, 8, 0, 2, -1, sched};
    Rig rig{"fail_rig", arm != 0, arm == 2 ? 2u : 0u, 8, 0, 2, -1, sched};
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
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // The reader table of the database is filled but for three slots (each thread that reads keeps one for life), so that
    // five of the eight workers find begin_read() failing and leave at once, before any transaction: each still has to
    // tell the queue it is done, or the three that did get a slot would wait for it for ever.
    const bool shared = GENERATE(false, true);
    CAPTURE(shared);
    constexpr unsigned kSlots = 64, kFree = 3;
    Rig plain{"full_plain", false, 0, 8, 0, 2, -1, sched};
    Rig rig{"full_rig", shared, 0, 8, /*max_readers=*/kSlots, 2, -1, sched};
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
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // A thread that is done waits for every worker to have published, so every worker needs a pool thread of its own: here the
    // pool has exactly one for each of the 64. (Twins checks that every arm answers alike and warms the same paths.)
    Twins twins{/*workers=*/64, /*senders=*/20, /*helpers_in_last=*/0, /*narrow=*/false, sched};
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
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    // The serial pass rejects a block at a transaction placed at random, with the paths of the others taking up to 3 ms each,
    // so that the stop comes while a worker publishes, while threads wait for paths, and in the middle of a chunk. The
    // block is answered without the warming, nothing is warmed after execute() has returned, and the node goes on.
    Twins twins{/*workers=*/8, /*senders=*/6, /*helpers_in_last=*/0, /*narrow=*/true, sched};
    std::mt19937_64 rng{101};
    twins.fund();
    twins.run({}, twins.random_txs(rng, 6));  // after it the ancestors come from the cache, as in the node
    for (int i = 0; i < 30; ++i) {
        // the shared queue as the node runs it, and at a width of 2 (where most of the threads wait for a place)
        Rig& rig = *twins.rigs[i % 2 == 0 ? 1 : 3];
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

TEST_CASE("BlockPipeline: blocks of any shape, with or without helpers, never wait for ever and always agree",
          "[node][warm][pipeline]") {
    const auto sched = GENERATE(SpecSchedule::kStatic, SpecSchedule::kChains);
    CAPTURE(sched);
    const unsigned workers = GENERATE(3u, 16u);
    const unsigned helpers = GENERATE(0u, 3u);
    CAPTURE(workers, helpers);
    Twins twins{workers, /*senders=*/7, /*helpers_in_last=*/helpers, /*narrow=*/true, sched};
    std::mt19937_64 rng{workers * 100 + helpers};
    twins.fund();
    for (int blk = 0; blk < 8; ++blk) {
        const auto txs = twins.random_txs(rng, 4 + rng() % 40);
        twins.set_delay(rng() % 3 == 0 ? 50 + static_cast<int>(rng() % 600) : 0, nullptr);
        twins.run({}, txs);
    }
    twins.set_delay(0, nullptr);
}
