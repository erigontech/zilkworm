// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Sender chains for the speculative pass (spec_chains.hpp) and the use BlockPipeline makes of them.
//
// The first half drives SpecChains alone: the chains of a block (one per sender, its transactions in index order), their
// claim order (heaviest first by the sum of their gas limits, ties by the first index), the bound of e1a1a585 held at the
// claim (a worker never takes more than the cap of gas limits; a chain whose own sum is over it is left out as a whole -- or,
// admitted, charged the cap, so that only a fresh worker takes it and its gas used is what stops it; one
// that does not fit what is left of a worker's cap is left for another, and only one that no worker could take is left out
// and counted), and the claim under threads: across thousands of random blocks, with workers that stop at random, every
// transaction of a chain that was claimed is run once, in order, on one thread, or is given back (unqueued) -- none is lost,
// none runs twice -- and a chain is left out only if no worker that looked had room for it.
// The second half runs whole blocks through BlockPipeline::execute with the chains: the state, the
// witness and the root must be the same whatever the claim order the workers happen to take, a block whose speculation is
// deterministic must reuse the same captures, every speculated transaction is run once, in its sender's order, a stop at
// any moment leaves nothing waiting, the VALID line carries the pass's figures, and a block with one heavy sender and
// many light ones, with each read slow, takes the heaviest chain's time.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>  // keccak256
#include <zilk_core/core/execution/soak_seed.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/spec_pass.hpp>
#include <zilk_core/node/warm_stream.hpp>  // StreamRing
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/spec_chains.hpp>

using namespace zilkworm::host;

namespace {

using Clock = std::chrono::steady_clock;

evmc::address who(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xB2;
    return a;
}

//! One transaction as the scheduler sees it.
struct Tx {
    size_t index;
    uint64_t sender;
    uint64_t gas;
};

//! The chains the plan should have, by the rules in spec_chains.hpp, computed the plain way: a map from sender to its
//! transactions in index order; claim order by (gas desc, first asc); those over `cap` apart.
struct Expected {
    struct Chain {
        uint64_t sender;
        std::vector<size_t> indices;
        uint64_t gas{0};
        size_t first{0};
    };
    std::vector<Chain> claimable, over;
    size_t built{0};
};

Expected expect(const std::vector<Tx>& txs, uint64_t cap) {
    std::map<uint64_t, Expected::Chain> by;
    std::vector<Tx> sorted = txs;
    std::sort(sorted.begin(), sorted.end(), [](const Tx& a, const Tx& b) { return a.index < b.index; });
    for (const Tx& t : sorted) {
        auto& c = by[t.sender];
        c.sender = t.sender;
        if (c.indices.empty()) c.first = t.index;
        c.indices.push_back(t.index);
        c.gas = t.gas > UINT64_MAX - c.gas ? UINT64_MAX : c.gas + t.gas;
    }
    Expected e;
    for (auto& [s, c] : by) {
        ++e.built;
        (c.gas > cap ? e.over : e.claimable).push_back(c);
    }
    std::sort(e.claimable.begin(), e.claimable.end(), [](const auto& a, const auto& b) {
        return a.gas != b.gas ? a.gas > b.gas : a.first < b.first;
    });
    return e;
}

//! A plan over `txs`, offered in `order`.
std::unique_ptr<SpecChains> plan_of(const std::vector<Tx>& txs, uint64_t cap, std::mt19937_64* shuffle = nullptr,
                                     bool admit_over_cap = false) {
    auto p = std::make_unique<SpecChains>(cap, admit_over_cap);
    std::vector<Tx> offered = txs;
    if (shuffle != nullptr) std::shuffle(offered.begin(), offered.end(), *shuffle);
    for (const Tx& t : offered) p->add(t.index, who(t.sender), t.gas);
    p->seal();
    return p;
}

std::vector<size_t> to_vec(std::span<const size_t> s) { return {s.begin(), s.end()}; }

//! A random block: `n` transactions, senders skewed (a few send many), gas limits of every size up to `max_gas`.
std::vector<Tx> random_block(std::mt19937_64& rng, size_t n, size_t senders, uint64_t max_gas) {
    std::vector<Tx> txs;
    for (size_t i = 0; i < n; ++i) {
        // Skewed: the square of a uniform number picks low senders more often.
        const double u = static_cast<double>(rng() % 10000) / 10000.0;
        const auto s = static_cast<uint64_t>(u * u * static_cast<double>(senders));
        const uint64_t gas = rng() % 5 == 0 ? rng() % (max_gas + 1) : 21000 + rng() % 80000;
        txs.push_back(Tx{i, s, gas});
    }
    return txs;
}

}  // namespace

// ------------------------------------------------------------------------------------------------- the chains

TEST_CASE("SpecChains: a sender's transactions are one chain, in index order, and the chains are claimed heaviest first",
          "[node][spec][chains]") {
    // A: 0, 2, 5 (gas 10 + 10 + 10 = 30)   B: 1, 4 (50 + 1 = 51)   C: 3 (30)   D: 6 (30)   E: 7 (200)
    const std::vector<Tx> txs{{0, 1, 10}, {1, 2, 50}, {2, 1, 10}, {3, 3, 30}, {4, 2, 1}, {5, 1, 10}, {6, 4, 30}, {7, 5, 200}};
    for (const bool shuffled : {false, true}) {
        CAPTURE(shuffled);
        std::mt19937_64 rng{5};
        const auto p = plan_of(txs, 1000, shuffled ? &rng : nullptr);
        CHECK(p->chains() == 5);
        CHECK(p->txs() == 8);
        CHECK(p->claimable_chains() == 5);
        CHECK(p->claimable_txs() == 8);
        CHECK(p->over_cap_chains() == 0);
        const auto order = p->in_claim_order();
        REQUIRE(order.size() == 5);
        // E (200), B (51), then A, C, D at 30 each, by first index: A (0), C (3), D (6).
        const std::array<uint64_t, 5> want_gas{200, 51, 30, 30, 30};
        const std::array<std::vector<size_t>, 5> want_idx{std::vector<size_t>{7}, std::vector<size_t>{1, 4},
                                                          std::vector<size_t>{0, 2, 5}, std::vector<size_t>{3},
                                                          std::vector<size_t>{6}};
        for (size_t k = 0; k < want_gas.size(); ++k) {
            CAPTURE(k);
            CHECK(order[k].gas == want_gas[k]);
            CHECK(to_vec(p->indices(order[k])) == want_idx[k]);
            CHECK(order[k].first == want_idx[k].front());
        }
        // A single worker with room for everything is handed them in that order, and then nothing.
        SpecChains::Claimer me;
        for (size_t k = 0; k < want_idx.size(); ++k) {
            const SpecChains::Chain* c = p->claim(me);
            REQUIRE(c != nullptr);
            CHECK(to_vec(p->indices(*c)) == want_idx[k]);
        }
        CHECK(p->claim(me) == nullptr);
        CHECK(p->exhausted());
        CHECK(p->unclaimed_chains() == 0);
        CHECK(p->left_out_chains() == 0);
    }
}

TEST_CASE("SpecChains: the plan is what the plain way of grouping says, for random blocks", "[node][spec][chains]") {
    std::mt19937_64 rng{silkworm::test::soak_seed(99)};
    for (int round = 0; round < 300; ++round) {
        const size_t n = rng() % 150;
        const size_t senders = 1 + rng() % 40;
        const uint64_t cap = round % 3 == 0 ? UINT64_MAX : 1 + rng() % 2'000'000;
        const auto txs = random_block(rng, n, senders, 500'000);
        const auto want = expect(txs, cap);
        const auto p = plan_of(txs, cap, &rng);
        INFO("round " << round << ", " << n << " transactions, " << senders << " senders, cap " << cap);
        CHECK(p->chains() == want.built);
        CHECK(p->txs() == n);
        REQUIRE(p->claimable_chains() == want.claimable.size());
        REQUIRE(p->over_cap_chains() == want.over.size());
        size_t claimable_txs = 0;
        for (size_t k = 0; k < want.claimable.size(); ++k) {
            const auto c = p->in_claim_order()[k];
            CHECK(c.gas == want.claimable[k].gas);
            CHECK(c.first == want.claimable[k].first);
            CHECK(to_vec(p->indices(c)) == want.claimable[k].indices);
            CHECK(c.gas <= cap);
            claimable_txs += c.size();
        }
        CHECK(p->claimable_txs() == claimable_txs);
        CHECK(p->over_cap_txs() == n - claimable_txs);
        for (const auto& c : p->over_cap()) CHECK(c.gas > cap);
        // The order is total: no two chains compare equal, so it is the same on every run.
        const auto order = p->in_claim_order();
        for (size_t k = 1; k < order.size(); ++k) {
            const auto& a = order[k - 1];
            const auto& b = order[k];
            CHECK((a.gas > b.gas || (a.gas == b.gas && a.first < b.first)));
        }
    }
}

TEST_CASE("SpecChains: admitting the chains over the cap keeps every chain claimable, charged the cap and marked",
          "[node][spec][chains][cap]") {
    std::mt19937_64 rng{silkworm::test::soak_seed(1001)};
    size_t rounds_with_over = 0;
    for (int round = 0; round < 300; ++round) {
        const size_t n = rng() % 150;
        const size_t senders = 1 + rng() % 40;
        const uint64_t cap = 1 + rng() % 1'000'000;
        const auto txs = random_block(rng, n, senders, 500'000);
        const auto want = expect(txs, cap);
        const auto p = plan_of(txs, cap, &rng, /*admit_over_cap=*/true);
        INFO("round " << round << ", " << n << " transactions, " << senders << " senders, cap " << cap);
        CHECK(p->chains() == want.built);
        CHECK(p->over_cap_chains() == 0);
        CHECK(p->claimable_chains() == want.built);
        CHECK(p->claimable_txs() == n);
        CHECK(p->admitted_over_cap_chains() == want.over.size());
        // Every chain is in the order once, charged the lesser of its declared gas and the cap, marked exactly when it
        // was over it, its transactions in index order; the order is by the charged gas.
        std::map<size_t, const Expected::Chain*> by_first;
        for (const auto& c : want.claimable) by_first[c.first] = &c;
        for (const auto& c : want.over) by_first[c.first] = &c;
        const auto order = p->in_claim_order();
        REQUIRE(order.size() == by_first.size());
        for (size_t k = 0; k < order.size(); ++k) {
            const auto& c = order[k];
            const auto* w = by_first.at(c.first);
            CHECK(c.gas == std::min<uint64_t>(w->gas, cap));
            CHECK(c.over_cap == (w->gas > cap));
            CHECK(to_vec(p->indices(c)) == w->indices);
            if (k > 0) {
                const auto& a = order[k - 1];
                CHECK((a.gas > c.gas || (a.gas == c.gas && a.first < c.first)));
            }
        }
        if (!want.over.empty()) ++rounds_with_over;
    }
    CHECK(rounds_with_over > 100);
}

TEST_CASE("SpecChains: no transactions, one transaction, and gas limits that overflow a sum", "[node][spec][chains]") {
    SECTION("nothing offered") {
        const auto p = plan_of({}, 100);
        CHECK(p->chains() == 0);
        CHECK(p->claimable_chains() == 0);
        CHECK(p->exhausted());
        SpecChains::Claimer me;
        CHECK(p->claim(me) == nullptr);
        CHECK(p->left_out_chains() == 0);
    }
    SECTION("one transaction, exactly the cap, and one more than it") {
        const auto fits = plan_of({{4, 1, 100}}, 100);
        CHECK(fits->claimable_chains() == 1);
        SpecChains::Claimer me;
        REQUIRE(fits->claim(me) != nullptr);
        CHECK(me.gas == 100);
        const auto over = plan_of({{4, 1, 101}}, 100);
        CHECK(over->claimable_chains() == 0);
        CHECK(over->over_cap_chains() == 1);
        CHECK(over->left_out_chains() == 1);
        SpecChains::Claimer you;
        CHECK(over->claim(you) == nullptr);
    }
    SECTION("a sum that would wrap saturates, and is over any cap") {
        const auto p = plan_of({{0, 1, UINT64_MAX - 5}, {1, 1, UINT64_MAX - 5}, {2, 2, 7}}, UINT64_MAX - 1);
        REQUIRE(p->chains() == 2);
        CHECK(p->over_cap_chains() == 1);
        CHECK(p->over_cap()[0].gas == UINT64_MAX);
        CHECK(p->claimable_chains() == 1);
        // ...but a cap of everything holds it.
        const auto all = plan_of({{0, 1, UINT64_MAX - 5}, {1, 1, UINT64_MAX - 5}}, UINT64_MAX);
        CHECK(all->claimable_chains() == 1);
        CHECK(all->in_claim_order()[0].gas == UINT64_MAX);
    }
}

// ------------------------------------------------------------------------------------------------- the cap, at the claim

TEST_CASE("SpecChains: a chain over the cap is left out as a whole, and counted", "[node][spec][chains][cap]") {
    // X: 60 + 70 = 130 over a cap of 100, though each transaction is within it. Y: 40.
    const auto p = plan_of({{0, 1, 60}, {1, 2, 40}, {2, 1, 70}}, 100);
    CHECK(p->chains() == 2);
    CHECK(p->over_cap_chains() == 1);
    CHECK(p->over_cap_txs() == 2);
    CHECK(to_vec(p->indices(p->over_cap()[0])) == std::vector<size_t>{0, 2});
    CHECK(p->claimable_chains() == 1);
    SpecChains::Claimer me;
    const auto* y = p->claim(me);
    REQUIRE(y != nullptr);
    CHECK(to_vec(p->indices(*y)) == std::vector<size_t>{1});
    CHECK(p->claim(me) == nullptr);  // nothing else, whoever asks
    SpecChains::Claimer other;
    CHECK(p->claim(other) == nullptr);
    CHECK(p->unclaimed_chains() == 0);
    CHECK(p->left_out_chains() == 1);
}

TEST_CASE("SpecChains: a chain over the cap is admitted charged the whole cap, so only a fresh worker takes it",
          "[node][spec][chains][cap]") {
    // X: 60 + 70 = 130 over a cap of 100, though each transaction is within it. Y: 40, Z: 60. Admitting X gives it to the
    // first worker with nothing taken, and its gas is the cap: that worker can take nothing else.
    const auto p = plan_of({{0, 1, 60}, {1, 2, 40}, {2, 1, 70}, {3, 3, 60}}, 100, nullptr, /*admit_over_cap=*/true);
    CHECK(p->chains() == 3);
    CHECK(p->over_cap_chains() == 0);
    CHECK(p->over_cap_txs() == 0);
    CHECK(p->admitted_over_cap_chains() == 1);
    CHECK(p->claimable_chains() == 3);
    CHECK(p->claimable_txs() == 4);
    // First in claim order (the cap), marked, its transactions in index order; charged the cap.
    const auto& x = p->in_claim_order()[0];
    CHECK(x.over_cap);
    CHECK(x.gas == 100);
    CHECK(x.first == 0);
    CHECK(to_vec(p->indices(x)) == std::vector<size_t>{0, 2});
    SpecChains::Claimer fresh;
    const auto* got = p->claim(fresh);
    REQUIRE(got != nullptr);
    CHECK(got->first == x.first);
    CHECK(fresh.gas == 100);
    CHECK(p->claim(fresh) == nullptr);  // no room left at all
    // A worker that has taken something never takes X: the second claims what it fits, the third gets the rest.
    SpecChains::Claimer second, third;
    const auto* y = p->claim(second);
    REQUIRE(y != nullptr);
    CHECK(y->first == 3);  // Z 60, then Y 40 makes exactly the cap
    const auto* y2 = p->claim(second);
    REQUIRE(y2 != nullptr);
    CHECK(y2->first == 1);
    CHECK(p->claim(second) == nullptr);
    CHECK(p->claim(third) == nullptr);
    CHECK(p->unclaimed_chains() == 0);
    CHECK(p->left_out_chains() == 0);
    // The stop's rule: used gas past the cap, exactly the cap not.
    CHECK_FALSE(SpecChains::used_past_cap(100, 100));
    CHECK(SpecChains::used_past_cap(101, 100));
}

TEST_CASE("SpecChains: a chain that does not fit what is left of a worker's cap is left for another worker",
          "[node][spec][chains][cap]") {
    // Claim order: A 60, B 50, C 40, D 30 (each its sender's only transaction), cap 100.
    const auto p = plan_of({{0, 1, 60}, {1, 2, 50}, {2, 3, 40}, {3, 4, 30}}, 100);
    REQUIRE(p->claimable_chains() == 4);
    SpecChains::Claimer first, second;
    // The first worker takes A (60). B would make 110: left. C makes exactly 100: taken. D: no room left at all.
    const auto* a = p->claim(first);
    REQUIRE(a != nullptr);
    CHECK(a->gas == 60);
    const auto* c = p->claim(first);
    REQUIRE(c != nullptr);
    CHECK(c->gas == 40);
    CHECK(first.gas == 100);
    CHECK(p->claim(first) == nullptr);
    // B was not lost: the second worker takes it, and D after it (50 + 30 = 80).
    CHECK(p->unclaimed_chains() == 2);
    const auto* b = p->claim(second);
    REQUIRE(b != nullptr);
    CHECK(b->gas == 50);
    const auto* d = p->claim(second);
    REQUIRE(d != nullptr);
    CHECK(d->gas == 30);
    CHECK(second.gas == 80);
    CHECK(p->claim(second) == nullptr);
    CHECK(p->unclaimed_chains() == 0);
    CHECK(p->left_out_chains() == 0);
    // Each worker's total is within the cap.
    CHECK(first.gas <= 100);
    CHECK(second.gas <= 100);
}

TEST_CASE("SpecChains: a worker that cannot fit a chain goes on to lighter ones; what nobody can take is left out, counted",
          "[node][spec][chains][cap]") {
    SECTION("one worker, three chains of 60 under a cap of 100") {
        const auto p = plan_of({{0, 1, 60}, {1, 2, 60}, {2, 3, 60}}, 100);
        SpecChains::Claimer me;
        const auto* first = p->claim(me);
        REQUIRE(first != nullptr);
        CHECK(first->first == 0);  // equal gas: the first index
        CHECK(p->claim(me) == nullptr);
        CHECK(p->unclaimed_chains() == 2);
        CHECK(p->unclaimed_txs() == 2);
        CHECK(p->left_out_chains() == 2);
        std::set<size_t> left;
        p->for_each_unclaimed([&](const SpecChains::Chain& c) { left.insert(c.first); });
        CHECK(left == std::set<size_t>{1, 2});
    }
    SECTION("a worker with little room passes the heavy chains and takes the light one behind them") {
        const auto p = plan_of({{0, 1, 90}, {1, 2, 80}, {2, 3, 20}, {3, 4, 10}}, 100);
        SpecChains::Claimer me;
        CHECK(p->claim(me)->gas == 90);
        const auto* next = p->claim(me);  // 80 and 20 do not fit (90 + 20 > 100); 10 does
        REQUIRE(next != nullptr);
        CHECK(next->gas == 10);
        CHECK(me.gas == 100);
        CHECK(p->claim(me) == nullptr);
        SpecChains::Claimer you;  // what it passed is still there
        CHECK(p->claim(you)->gas == 80);
        CHECK(p->claim(you)->gas == 20);
        CHECK(p->claim(you) == nullptr);
        CHECK(p->left_out_chains() == 0);
    }
    SECTION("a worker's cap is its own: every worker gets the whole of it") {
        const auto p = plan_of({{0, 1, 60}, {1, 2, 60}, {2, 3, 60}}, 100);
        std::vector<SpecChains::Claimer> workers(3);
        for (auto& w : workers) REQUIRE(p->claim(w) != nullptr);
        CHECK(p->unclaimed_chains() == 0);
        for (auto& w : workers) CHECK(w.gas == 60);
    }
}

TEST_CASE("SpecChains: the cursor only moves forward and never passes a chain that is free", "[node][spec][chains]") {
    std::vector<Tx> txs;
    for (size_t i = 0; i < 20; ++i) txs.push_back(Tx{i, i, 1000 - 10 * i});
    const auto p = plan_of(txs, 1'000'000);
    CHECK(p->cursor() == 0);
    SpecChains::Claimer a, b;
    size_t last = 0;
    for (int k = 0; k < 20; ++k) {
        REQUIRE(p->claim(k % 2 == 0 ? a : b) != nullptr);
        const size_t now = p->cursor();
        CHECK(now >= last);
        CHECK(now <= static_cast<size_t>(k) + 1);  // never past a chain nobody took
        last = now;
    }
    CHECK(p->cursor() == 20);
    CHECK(p->exhausted());
    // A chain that is passed over for want of room is not passed by the cursor.
    const auto q = plan_of({{0, 1, 90}, {1, 2, 80}}, 100);
    SpecChains::Claimer full;
    REQUIRE(q->claim(full) != nullptr);  // 90
    CHECK(q->claim(full) == nullptr);    // 80 does not fit
    CHECK(q->cursor() == 1);
    CHECK_FALSE(q->exhausted());
    SpecChains::Claimer fresh;
    CHECK(q->claim(fresh)->gas == 80);
    CHECK(q->exhausted());
}

// ------------------------------------------------------------------------------------------------- claiming under threads

namespace {

//! What a worker thread of the model did. The model stands in for BlockPipeline's workers: a chain is claimed, its
//! transactions are run one after another (each marked published, as ReuseTable::publish does), and what was queued and not run
//! is given back (ReuseTable::unqueue). The last worker to stop claiming gives back every chain nobody took.
struct Model {
    enum State : uint8_t { kNone = 0, kQueued = 1, kPublished = 2 };
    struct Seen {
        std::atomic<int> times{0};
        std::atomic<int> thread{-1};
        std::atomic<int> seq{-1};
    };
    explicit Model(size_t n) : state(n), seen(n) {
        for (auto& s : state) s.store(kNone);
    }
    std::vector<std::atomic<uint8_t>> state;
    std::vector<Seen> seen;
    void queue(size_t i) { state[i].store(kQueued); }
    void publish(size_t i) { state[i].store(kPublished); }
    void unqueue(size_t i) {
        uint8_t q = kQueued;
        state[i].compare_exchange_strong(q, kNone);
    }
};

}  // namespace

TEST_CASE("SpecChains: across thousands of random blocks, with workers that stop at random, nothing is lost or run twice",
          "[node][spec][chains][race]") {
    constexpr int kRounds = 2500;
    std::mt19937_64 rng{silkworm::test::soak_seed(12345)};
    size_t with_cancel = 0, with_left_out = 0, with_unclaimed = 0, with_over_cap = 0, admitted_rounds = 0,
        rounds_all_ran = 0;
    for (int round = 0; round < kRounds; ++round) {
        const size_t n = 1 + rng() % 120;
        const size_t senders = 1 + rng() % 30;
        const unsigned workers = 1 + static_cast<unsigned>(rng() % 12);
        const bool admit = round % 3 == 1;  // --overcap-chains: a third of the blocks admit the chains over the cap
        // A cap that holds everything, one that holds a few chains, and one that holds less than a chain.
        const uint64_t cap = round % 4 == 0   ? UINT64_MAX
                             : round % 4 == 1 ? 100'000 + rng() % 400'000
                             : round % 4 == 2 ? 1'000'000 + rng() % 3'000'000
                                              : 21'000 + rng() % 90'000;
        const auto txs = random_block(rng, n, senders, cap == UINT64_MAX ? 500'000 : cap);
        const auto want = expect(txs, cap);
        const auto plan = plan_of(txs, cap, &rng, admit);
        // 0: no stop; 1: a stop before any worker starts; 2: a stop after some transaction, by whichever runs it
        const int cancel_mode = round % 5 == 3 ? 2 : round % 17 == 0 ? 1 : 0;
        const size_t cancel_after = 1 + rng() % (n + 1);
        INFO("round " << round << ": " << n << " transactions, " << senders << " senders, " << workers << " workers, cap "
                      << cap << ", cancel mode " << cancel_mode << " after " << cancel_after);

        Model model{n};
        std::atomic<bool> cancel{cancel_mode == 1};
        std::atomic<size_t> run_count{0};
        std::atomic<unsigned> claimers_left{workers};
        std::atomic<unsigned> swept{0};
        std::vector<SpecChains::Claimer> final_state(workers);
        std::vector<std::vector<std::pair<size_t, uint64_t>>> took(workers);  // per worker: (first index, gas) of each chain
        for (const auto& c : plan->in_claim_order()) {
            for (const size_t i : plan->indices(c)) model.queue(i);
        }
        std::atomic<unsigned> go{0};
        std::vector<std::thread> threads;
        for (unsigned w = 0; w < workers; ++w) {
            threads.emplace_back([&, w] {
                std::mt19937_64 mine{static_cast<uint64_t>(round) * 977 + w};
                while (go.load() == 0) std::this_thread::yield();
                SpecChains::Claimer me;
                int seq = 0;
                bool stopped = false;
                while (!stopped && !cancel.load(std::memory_order_relaxed)) {
                    const SpecChains::Chain* c = plan->claim(me);
                    if (c == nullptr) break;
                    took[w].emplace_back(c->first, c->gas);
                    const auto idx = plan->indices(*c);
                    for (const size_t i : idx) {
                        if (cancel.load(std::memory_order_relaxed)) {
                            stopped = true;
                            break;
                        }
                        model.seen[i].times.fetch_add(1);
                        model.seen[i].thread.store(static_cast<int>(w));
                        model.seen[i].seq.store(seq++);
                        if (mine() % 3 == 0) std::this_thread::yield();
                        model.publish(i);
                        if (cancel_mode == 2 && run_count.fetch_add(1) + 1 == cancel_after) cancel.store(true);
                    }
                    // Whatever of the chain was not run is given back (the published ones are not touched).
                    for (const size_t i : idx) model.unqueue(i);
                }
                final_state[w] = me;
                // Stops claiming: the last one out gives back what nobody took.
                if (claimers_left.fetch_sub(1) == 1) {
                    swept.fetch_add(1);
                    plan->for_each_unclaimed([&](const SpecChains::Chain& c) {
                        for (const size_t i : plan->indices(c)) model.unqueue(i);
                    });
                }
            });
        }
        go.store(1);
        for (auto& t : threads) t.join();

        CHECK(swept.load() == 1);
        // Every transaction offered to a chain over the cap was never queued, so is neither run nor waiting.
        std::set<size_t> over_cap_idx;
        for (const auto& c : plan->over_cap()) {
            for (const size_t i : plan->indices(c)) over_cap_idx.insert(i);
        }
        size_t ran = 0;
        for (size_t i = 0; i < n; ++i) {
            const int times = model.seen[i].times.load();
            const auto st = model.state[i].load();
            REQUIRE(times <= 1);                  // never run twice
            REQUIRE(st != Model::kQueued);        // nothing still waits for a capture that will not come
            REQUIRE((times == 1) == (st == Model::kPublished));
            if (over_cap_idx.count(i) != 0) REQUIRE(times == 0);
            ran += static_cast<size_t>(times);
        }
        // A chain is run by one thread, in order, from its first transaction on: what ran is a prefix of it.
        for (const auto& c : plan->in_claim_order()) {
            const auto idx = plan->indices(c);
            CHECK_FALSE((c.over_cap && !admit));  // only an admitting plan has them
            if (c.over_cap) CHECK(c.gas == cap);  // charged the cap: one fresh worker's whole share
            bool gap = false;
            int thread = -1, seq = -1;
            for (const size_t i : idx) {
                const bool did = model.seen[i].times.load() == 1;
                if (!did) {
                    gap = true;
                    continue;
                }
                REQUIRE_FALSE(gap);  // a later one ran though an earlier one did not
                if (thread == -1) thread = model.seen[i].thread.load();
                REQUIRE(model.seen[i].thread.load() == thread);
                REQUIRE(model.seen[i].seq.load() > seq);
                seq = model.seen[i].seq.load();
            }
        }
        // The bound: no worker was given more than the cap, and each chain was taken by one worker.
        std::set<size_t> taken_firsts;
        size_t taken = 0;
        for (unsigned w = 0; w < workers; ++w) {
            uint64_t sum = 0;
            for (const auto& [first, gas] : took[w]) {
                sum += gas;
                CHECK(taken_firsts.insert(first).second);
                ++taken;
            }
            CHECK(sum <= cap);
            CHECK(sum == final_state[w].gas);
        }
        CHECK(taken + plan->unclaimed_chains() == plan->claimable_chains());
        CHECK(plan->left_out_chains() == plan->over_cap_chains() + plan->unclaimed_chains());
        CHECK(plan->admitted_over_cap_chains() == (admit ? want.over.size() : 0u));
        if (!want.over.empty()) ++with_over_cap;
        if (admit && !want.over.empty()) ++admitted_rounds;
        if (plan->unclaimed_chains() != 0) ++with_unclaimed;
        if (plan->left_out_chains() != 0) ++with_left_out;
        if (cancel_mode != 0) ++with_cancel;
        if (cancel_mode == 0) {
            // Every worker ran to the end: a chain was left out only because no worker had room for it.
            plan->for_each_unclaimed([&](const SpecChains::Chain& c) {
                for (unsigned w = 0; w < workers; ++w) CHECK(final_state[w].gas + c.gas > cap);
            });
            // ...and with nothing left out, everything ran.
            if (plan->unclaimed_chains() == 0) {
                CHECK(ran == plan->claimable_txs());
                ++rounds_all_ran;
            } else {
                CHECK(ran == plan->claimable_txs() - plan->unclaimed_txs());
            }
        }
        if (cancel_mode == 1) CHECK(ran == 0);
    }
    // The generator exercised what it was meant to.
    INFO(with_cancel << " with a stop, " << with_over_cap << " with a chain over the cap, " << admitted_rounds
                     << " of them admitted, " << with_unclaimed << " with a chain nobody could take, " << rounds_all_ran
                     << " in which everything ran");
    CHECK(with_cancel > 300);
    CHECK(with_over_cap > 100);
    CHECK(admitted_rounds > 30);
    CHECK(with_unclaimed > 50);
    CHECK(rounds_all_ran > 500);
}

TEST_CASE("SpecChains: many threads claiming from a long list take each chain once; the cursor never passes a free one",
          "[node][spec][chains][race]") {
    constexpr size_t kChains = 3000;
    std::mt19937_64 rng{silkworm::test::soak_seed(2024)};
    std::vector<Tx> txs;
    for (size_t i = 0; i < kChains; ++i) txs.push_back(Tx{i, i, 21'000 + rng() % 1'000'000});
    for (const unsigned threads : {2u, 8u, 32u}) {
        CAPTURE(threads);
        const auto plan = plan_of(txs, UINT64_MAX, &rng);
        std::vector<std::atomic<int>> times(kChains);
        for (auto& t : times) t.store(0);
        std::atomic<bool> done{false};
        std::atomic<size_t> violations{0};
        // A thread that watches the cursor: the flags only ever go from free to taken, so a chain seen free after the cursor
        // was read was free when it was read, and must not be below it.
        std::thread watcher{[&] {
            while (!done.load()) {
                const size_t c = plan->cursor();
                plan->for_each_unclaimed([&](const SpecChains::Chain& chain) {
                    const auto pos = static_cast<size_t>(&chain - plan->in_claim_order().data());
                    if (pos < c) violations.fetch_add(1);
                });
                std::this_thread::yield();
            }
        }};
        std::vector<std::thread> pool;
        std::vector<size_t> got(threads, 0);
        for (unsigned w = 0; w < threads; ++w) {
            pool.emplace_back([&, w] {
                SpecChains::Claimer me;
                while (const SpecChains::Chain* c = plan->claim(me)) {
                    times[c->first].fetch_add(1);
                    ++got[w];
                }
            });
        }
        for (auto& t : pool) t.join();
        done.store(true);
        watcher.join();
        CHECK(violations.load() == 0);
        size_t total = 0;
        for (const size_t g : got) total += g;
        CHECK(total == kChains);
        for (size_t i = 0; i < kChains; ++i) REQUIRE(times[i].load() == 1);
        CHECK(plan->exhausted());
        CHECK(plan->unclaimed_chains() == 0);
    }
}

// ------------------------------------------------------------------------------------------------- the pipeline, end to end

namespace {

using std::chrono::microseconds;
using std::chrono::milliseconds;
using Status = BlockPipeline::Outcome::Status;
using silkworm::Bytes;
using silkworm::ByteView;

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        // The process id too: ctest runs each test case as a process of its own, and in parallel.
        path = std::filesystem::temp_directory_path() /
               ("z6m_spec_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++) + ".mdbx");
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

evmc::bytes32 word(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    return h;
}

//! An account of the test: no key behind it, the transaction is told its sender.
evmc::address acct(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xC3;
    return a;
}

//! A transfer of `value` wei that declares `gas_limit` and uses 21,000. Its sender is set, not recovered: the pipeline takes
//! the sender the transaction has, as it does the ones it recovered itself, so no key is needed and a block costs no signing.
silkworm::Transaction make_tx(const evmc::address& from, uint64_t nonce, const evmc::address& to, uint64_t value = 1,
                              uint64_t gas_limit = 21000) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = gas_limit;
    tx.to = to;
    tx.value = value;
    // A signature in range (zilkworm's pre_validate_transaction checks r and s, which the code these tests were
    // written against had commented out); the sender is set, not recovered.
    tx.r = 1;
    tx.s = 1;
    tx.set_sender(from);
    return tx;
}

//! A block of `txs` (transfers: 21,000 gas used each, no logs) and `withdrawals`.
silkworm::Block make_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                           std::vector<silkworm::Transaction> txs, const evmc::bytes32& state_root) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    b.transactions = std::move(txs);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = acct(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (const auto& tx : b.transactions) {
        cumulative += 21000;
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

//! What the speculative workers did, as BlockPipeline's hooks saw it: the transactions they ran (how often, on which thread, in
//! what order) and the reads they sent to the database, each of which can be made slow, as a cold read is.
struct Probe {
    static constexpr size_t kMax = 512;
    std::array<std::atomic<int>, kMax> times{};
    std::array<std::atomic<size_t>, kMax> thread{};
    std::array<std::atomic<int>, kMax> seq{};
    std::atomic<int> next_seq{0};
    std::atomic<bool> returned{false};  //!< execute() has returned: a call after this outlived its block
    std::atomic<uint64_t> late{0};
    std::atomic<int> run_delay_us{0};    //!< each transaction takes this long...
    std::atomic<int> run_jitter_us{0};   //!< ...and up to this much more, by the transaction's index and the block's
    std::atomic<uint64_t> salt{0};
    std::atomic<int> read_delay_us{0};   //!< the first read of a row takes this long (it is in the page cache after)
    std::atomic<uint64_t> reads{0}, cold_reads{0};
    std::atomic<size_t> throw_at{SIZE_MAX};  //!< the hook throws when it is called for this index, once (a worker that fails)
    std::atomic<bool> threw{false};
    std::atomic<size_t> slow_at{SIZE_MAX};  //!< the hook holds this transaction this long before going on
    std::atomic<int> slow_us{0};            //!< (a worker's kRunning mark, for the serial pass to wait under)
    std::array<std::atomic<int>, kMax> warm{}, warm_done{};  //!< --chain-warm: warm-only runs begun / ended per index
    std::atomic<uint64_t> warm_late{0};      //!< warm hook calls after execute() returned
    std::atomic<int> warm_delay_us{0};       //!< each warm-only run waits this long before it runs
    std::atomic<int> path_delay_us{0};       //!< each warm-queue path waits this long before it is warmed
    std::atomic<uint64_t> late_drained{0};   //!< paths warmed after the reply (--root-writes-only late_work, class 2)
    std::function<void(size_t)> on_warm_done;  //!< called after each warm-only run, on its thread
    std::mutex mu;
    std::set<std::string> cold;

    void begin(size_t n) {
        for (size_t i = 0; i < std::min(n, kMax); ++i) {
            times[i].store(0);
            thread[i].store(0);
            seq[i].store(-1);
        }
        for (size_t i = 0; i < std::min(n, kMax); ++i) {
            warm[i].store(0);
            warm_done[i].store(0);
        }
        warm_late.store(0);
        next_seq.store(0);
        late.store(0);
        returned.store(false);
        reads.store(0);
        cold_reads.store(0);
        threw.store(false);
        std::lock_guard lk{mu};
        cold.clear();
    }
    void ran(size_t i) {
        if (returned.load()) late.fetch_add(1);
        if (i >= kMax) return;
        times[i].fetch_add(1);
        thread[i].store(std::hash<std::thread::id>{}(std::this_thread::get_id()));
        seq[i].store(next_seq.fetch_add(1));
        if (i == slow_at.load()) {
            // Held before the throw check, so a transaction can be slow AND then fail: the pass waits for the
            // capture being made, and what ends the wait is what the worker does next.
            std::this_thread::sleep_for(microseconds{slow_us.load()});
        }
        if (i == throw_at.load() && !threw.exchange(true)) throw std::runtime_error{"the hook was told to fail"};
        int us = run_delay_us.load();
        if (const int jitter = run_jitter_us.load(); jitter > 0) {
            us += static_cast<int>((salt.load() * 2654435761u + i * 40503u) % static_cast<uint64_t>(jitter + 1));
        }
        if (us > 0) std::this_thread::sleep_for(microseconds{us});
    }
    void warmed(size_t i, bool done) {
        if (returned.load()) warm_late.fetch_add(1);
        if (i < kMax) (done ? warm_done : warm)[i].fetch_add(1);
        if (done && on_warm_done) on_warm_done(i);
        if (!done && warm_delay_us.load() > 0) std::this_thread::sleep_for(microseconds{warm_delay_us.load()});
    }
    void read(unsigned kind, const evmc::address& a, const evmc::bytes32& k) {
        reads.fetch_add(1);
        const int d = read_delay_us.load();
        if (d <= 0) return;
        std::string key(1, static_cast<char>(kind));
        key.append(reinterpret_cast<const char*>(a.bytes), sizeof a.bytes);
        key.append(reinterpret_cast<const char*>(k.bytes), sizeof k.bytes);
        bool first = false;
        {
            std::lock_guard lk{mu};
            first = cold.insert(std::move(key)).second;
        }
        if (first) {
            cold_reads.fetch_add(1);
            std::this_thread::sleep_for(microseconds{d});
        }
    }
};

struct RigOptions {
    unsigned workers{4};
    unsigned reuse{2};  //!< 0 off, 1 shadow (validated and compared, never applied), 2 apply
    bool race{false};   //!< Config::spec_race: the serial pass released at the cap, running beside the workers
    uint64_t race_reexec_max_gas{0};  //!< Config::spec_race_reexec_max_gas (0: the race's bounded waits, as today)
    uint32_t race_wait_us{0};         //!< Config::spec_race_wait_us (0: the default 2000)
    uint32_t race_budget_us{0};       //!< Config::spec_race_budget_us (0: the default 6000)
    uint32_t race_run_cap_us{0};      //!< Config::spec_race_run_cap_us (0: the default 200'000)
    uint32_t exec_start_cap_ms{0};    //!< Config::exec_start_cap_ms (0: the race's default 4 ms release)
    std::optional<uint32_t> exec_start_cap_us;  //!< Config::exec_start_cap_us (unset: the ms cap)
    std::vector<uint32_t> exec_start_cap_us_choices;  //!< Config::exec_start_cap_us_choices (empty: off)
    bool respec{false};  //!< Config::respec; its threads default to Config's
    unsigned respec_threads{0};        //!< Config::respec_threads (0: the default 8)
    uint32_t respec_wait_budget_us{0};  //!< Config::respec_wait_budget_us (0: the default 6000)
    bool respec_late_sweep{false};     //!< Config::respec_late_sweep (the race's plan kept going beside the pass)
    bool respec_late_sweep_random{false};  //!< Config::respec_late_sweep_random (each block draws on/off)
    uint8_t respec_rounds{0};           //!< Config::respec_rounds (0: the default 2)
    bool map3_async{false};             //!< Config::map3_async (needs 3 rounds)
    bool fed_defer{false};              //!< Config::fed_defer (needs 3 rounds)
    uint32_t respec_claim_grace_us{0};  //!< Config::respec_claim_grace_us (0: the pass takes a queued job at once)
    bool witness{true};
    bool ancestor_cache{true};
    unsigned prefetch_threads{4};    //!< Config::prefetch_threads
    std::vector<unsigned> io_width_choices;  //!< Config::io_width_choices (empty: off)
    bool rwo{false};                 //!< Config::root_writes_only (with witness_defer)
    bool skip_warmed{false};         //!< Config::prefetch_skip_warmed
    bool read_probe{false};  //!< TestHooks::spec_read_probe_for_test is set (to Probe::read)
    uint32_t max_readers{0}; //!< the database's reader table (0: the default)
    bool race_serial{false};         //!< Config::spec_race_serial
    bool race_serial_random{false};  //!< Config::spec_race_serial_random
    bool pass_ahead{false};          //!< Config::pass_ahead
    bool pass_ahead_random{false};   //!< Config::pass_ahead_random
    bool walker_never{false};        //!< Config::walker_never
    bool walker_never_random{false}; //!< Config::walker_never_random
    bool overcap{false};             //!< Config::overcap_chains
    bool overcap_random{false};      //!< Config::overcap_chains_random
    uint64_t base_gas_limit{0};      //!< block 1's gas limit (0: base_header's 30,000,000)
    bool chain_warm{false};          //!< Config::chain_warm
    bool chain_warm_random{false};   //!< Config::chain_warm_random
    bool warm_stream{false};         //!< Config::warm_stream
    bool warm_stream_random{false};  //!< Config::warm_stream_random
    bool warm_reads_late{false};     //!< Config::warm_reads_late
    bool nocap_ahead{false};         //!< Config::nocap_ahead (min gas 100,000)
    bool nocap_ahead_random{false};  //!< Config::nocap_ahead_random
    uint32_t nocap_ahead_wide_at{32};  //!< Config::nocap_ahead_wide_at
    bool nocap_ahead_adapt{false};     //!< Config::nocap_ahead_adapt
    bool nocap_ahead_adapt_random{false};  //!< Config::nocap_ahead_adapt_random
    uint64_t chain_warm_min_gas{50'000}, chain_warm_chain_gas{200'000};  //!< test-sized thresholds
    size_t flat_cache_bytes{0};      //!< Config::flat_cache_bytes (0: off)
    bool read_memo{false};           //!< Config::read_memo
    BlockPipeline::Config::Scout scout{BlockPipeline::Config::Scout::kOff};  //!< Config::spec_scout
    uint32_t scout_miss_budget{0};   //!< Config::spec_scout_miss_budget
    bool log_detail{true};           //!< Config::log_detail
};

//! A pipeline as the node runs it (speculative workers with reuse and deltas), over a database that holds block 1.
struct Rig {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::shared_ptr<Probe> probe = std::make_shared<Probe>();
    BlockPipeline::TestHooks hooks;  // the pipeline points at this: it must outlive the pipeline
    std::unique_ptr<BlockPipeline> pipe;

    Rig(const char* tag, const RigOptions& o) : tmp{tag} {
        db = tmp.open(o.max_readers);
        auto ws = make_ws(1, evmc::bytes32{}, evmc::bytes32{});
        ws.header = base_header();
        if (o.base_gas_limit != 0) {
            ws.header.gas_limit = o.base_gas_limit;
            ws.header.gas_used = 0;
        }
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        commit(*db, ws);
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = o.witness;
        pc.keep_witness = 0;
        pc.async_commit = false;
        pc.prefetch_threads = o.prefetch_threads;
        pc.witness_defer = o.rwo;
        pc.root_writes_only = o.rwo;
        pc.prefetch_skip_warmed = o.skip_warmed;
        pc.prewarm_threads = o.workers;
        pc.reuse_mode = static_cast<uint8_t>(o.reuse);
        pc.spec_race = o.race;
        pc.spec_race_reexec_max_gas = o.race_reexec_max_gas;
        if (o.race_wait_us != 0) pc.spec_race_wait_us = o.race_wait_us;
        if (o.race_budget_us != 0) pc.spec_race_budget_us = o.race_budget_us;
        if (o.race_run_cap_us != 0) pc.spec_race_run_cap_us = o.race_run_cap_us;
        pc.exec_start_cap_ms = o.exec_start_cap_ms;
        pc.exec_start_cap_us = o.exec_start_cap_us;
        pc.exec_start_cap_us_choices = o.exec_start_cap_us_choices;
        pc.io_width_choices = o.io_width_choices;
        pc.respec = o.respec;
        if (o.respec_threads != 0) pc.respec_threads = o.respec_threads;
        if (o.respec_wait_budget_us != 0) pc.respec_wait_budget_us = o.respec_wait_budget_us;
        pc.respec_late_sweep = o.respec_late_sweep;
        pc.respec_late_sweep_random = o.respec_late_sweep_random;
        if (o.respec_rounds != 0) pc.respec_rounds = o.respec_rounds;
        pc.map3_async = o.map3_async;
        pc.fed_defer = o.fed_defer;
        pc.respec_claim_grace_us = o.respec_claim_grace_us;
        pc.spec_race_serial = o.race_serial;
        pc.spec_race_serial_random = o.race_serial_random;
        pc.pass_ahead = o.pass_ahead;
        pc.pass_ahead_random = o.pass_ahead_random;
        pc.nocap_ahead = o.nocap_ahead;
        pc.nocap_ahead_random = o.nocap_ahead_random;
        pc.nocap_ahead_threads = 4;
        pc.nocap_ahead_min_gas = 100'000;
        pc.nocap_ahead_wide_at = o.nocap_ahead_wide_at;
        pc.nocap_ahead_adapt = o.nocap_ahead_adapt;
        pc.nocap_ahead_adapt_random = o.nocap_ahead_adapt_random;
        pc.walker_never = o.walker_never;
        pc.walker_never_random = o.walker_never_random;
        pc.overcap_chains = o.overcap;
        pc.overcap_chains_random = o.overcap_random;
        pc.chain_warm = o.chain_warm;
        pc.chain_warm_random = o.chain_warm_random;
        pc.warm_stream = o.warm_stream;
        pc.warm_stream_random = o.warm_stream_random;
        pc.warm_reads_late = o.warm_reads_late;
        pc.chain_warm_min_gas = o.chain_warm_min_gas;
        pc.chain_warm_chain_gas = o.chain_warm_chain_gas;
        pc.flat_cache_bytes = o.flat_cache_bytes;
        pc.read_memo = o.read_memo;
        pc.ancestor_cache = o.ancestor_cache;
        pc.spec_scout = o.scout;
        pc.spec_scout_miss_budget = o.scout_miss_budget;
        pc.log_detail = o.log_detail;
        pc.test_hooks = &hooks;
        hooks.spec_run_probe_for_test = [p = probe](size_t i) { p->ran(i); };
        hooks.chain_warm_probe_for_test = [p = probe](size_t i, bool done) { p->warmed(i, done); };
        hooks.warm_probe_for_test = [p = probe](const auto&) {
            if (const int d = p->path_delay_us.load(); d > 0) std::this_thread::sleep_for(microseconds{d});
        };
        hooks.warm_class_probe_for_test = [p = probe](const auto&, uint8_t klass) {
            if (klass == 2) p->late_drained.fetch_add(1);
        };
        if (o.read_probe) {
            hooks.spec_read_probe_for_test = [p = probe](unsigned kind, const evmc::address& a, const evmc::bytes32& k) {
                p->read(kind, a, k);
            };
        }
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

    //! One block, with the hooks' books kept for it alone, and how long it took.
    BlockPipeline::Outcome run(const silkworm::Block& b, std::chrono::microseconds* took = nullptr) {
        probe->begin(b.transactions.size());
        silkworm::Block copy = b;
        const auto t0 = std::chrono::steady_clock::now();
        auto out = pipe->execute(std::move(copy));
        if (took != nullptr) *took = std::chrono::duration_cast<microseconds>(std::chrono::steady_clock::now() - t0);
        probe->returned.store(true);
        return out;
    }
};

//! Pipelines over the same chain, fed the same blocks.
struct Rigs {
    std::vector<std::unique_ptr<Rig>> rigs;
    std::vector<evmc::address> universe;
    uint64_t number{1};  //!< the head of every rig

    Rig& add(const char* tag, const RigOptions& o) {
        rigs.push_back(std::make_unique<Rig>(tag, o));
        return *rigs.back();
    }

    //! The block as the chain has it: its root is found by running it with a wrong one on the first rig (answered INVALID,
    //! nothing kept), then it is run on every rig. Everything they produce must be the same.
    std::vector<BlockPipeline::Outcome> run_valid(const std::vector<silkworm::Withdrawal>& w,
                                                  const std::vector<silkworm::Transaction>& txs) {
        const auto parent = rigs[0]->header(number);
        const auto probe = rigs[0]->run(make_block(parent, w, txs, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block(parent, w, txs, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.size(); ++k) {
            REQUIRE(rigs[k]->header(number) == parent);
            outs.push_back(rigs[k]->run(block));
            INFO("rig " << k << ", block " << number + 1 << ": " << outs.back().validation_error);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK_FALSE(outs.back().reuse_fallback);
        }
        ++number;
        for (size_t k = 1; k < rigs.size(); ++k) {
            INFO("rig " << k << " against rig 0, block " << number);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs[k]->witness(number) == rigs[0]->witness(number));
            CHECK(rigs[k]->state(universe) == rigs[0]->state(universe));
            CHECK(rigs[k]->header(number) == rigs[0]->header(number));
        }
        return outs;
    }

    //! The block with a wrong state root on every rig: each answers INVALID once it has run it all, and keeps nothing, so the
    //! next block is on the same state. Returns what each said.
    std::vector<BlockPipeline::Outcome> run_wrong(const std::vector<silkworm::Transaction>& txs,
                                                  silkworm::Block* built = nullptr) {
        const auto parent = rigs[0]->header(number);
        const auto block = make_block(parent, {}, txs, evmc::bytes32{});
        if (built != nullptr) *built = block;
        std::vector<BlockPipeline::Outcome> outs;
        for (auto& r : rigs) outs.push_back(r->run(block));
        return outs;
    }

    //! Block `number + 1` funds `who` (a withdrawal is paid in gwei): 100 ETH each.
    void fund(const std::vector<evmc::address>& who_) {
        std::vector<silkworm::Withdrawal> w;
        for (size_t i = 0; i < who_.size(); ++i) w.push_back({i, 1000 + i, who_[i], 100'000'000'000ull});
        run_valid(w, {});
    }
};

//! Groups the indices of `txs` by sender, in index order: what a chain is.
std::map<std::string, std::vector<size_t>> chains_of(const silkworm::Block& b) {
    std::map<std::string, std::vector<size_t>> by;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        const auto s = b.transactions[i].sender();
        REQUIRE(s.has_value());
        by[std::string(reinterpret_cast<const char*>(s->bytes), sizeof s->bytes)].push_back(i);
    }
    return by;
}

}  // namespace

TEST_CASE("BlockPipeline's speculation hooks are unset by default", "[node][spec][pipeline]") {
    CHECK(BlockPipeline::Config{}.test_hooks == nullptr);
}

TEST_CASE("BlockPipeline: the chains reuse the same captures and make the same block when nothing depends on anything "
          "else",
          "[node][spec][pipeline]") {
    // Every transaction sends to an account nobody has touched, and the senders are not recipients: the only state two
    // transactions share is the beneficiary's balance, which every fee credits and no transaction reads (a delta, rebased).
    // So whichever worker runs a transaction after whichever others, its capture is the same, and every one holds.
    const unsigned workers = GENERATE(2u, 5u, 16u);
    CAPTURE(workers);
    Rigs rigs;
    rigs.add("agree_chains", {.workers = workers});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 12; ++i) senders.push_back(acct(100 + i));
    rigs.universe = senders;
    rigs.universe.push_back(acct(7));
    // The beneficiary has an account before the first transaction: a worker whose first transaction credits an account that
    // does not exist yet records that it does not, which the serial pass finds untrue for every transaction but the first.
    auto funded = senders;
    funded.push_back(acct(7));
    rigs.fund(funded);
    std::vector<uint64_t> nonces(senders.size(), 0);
    std::mt19937_64 rng{workers};
    uint64_t fresh = 5000;
    size_t with_unshared_workers = 0;
    for (int blk = 0; blk < 12; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::set<size_t> used;
        const size_t n = 4 + rng() % 56;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % 3 == 0 ? 0 : rng() % senders.size();  // sender 0 sends a long chain
            used.insert(s);
            const uint64_t gas = rng() % 4 == 0 ? 21000 + rng() % 200000 : 21000;
            txs.push_back(make_tx(senders[s], nonces[s]++, acct(fresh++), 1 + rng() % 100, gas));
        }
        const auto outs = rigs.run_valid({}, txs);
        for (size_t k = 0; k < outs.size(); ++k) {
            const auto& o = outs[k];
            INFO("rig " << k << ", block " << rigs.number << ": " << n << " transactions, " << used.size() << " senders");
            CHECK(o.reuse_used);
            CHECK(o.reuse_ready == n);       // a capture for every transaction...
            CHECK(o.reuse_valid == n);       // ...every one of which holds...
            CHECK(o.reuse_conflict == 0);
            CHECK(o.reuse_applied == n);     // ...and is applied
            CHECK(o.us.spec_chains == used.size());
            CHECK(o.us.spec_left_out == 0);
            // How the pass went: it ran something, its last transaction ended before the serial pass began, and the workers
            // were busy for no more than all of them for as long as the pass lasted (a millisecond each for the rounding).
            CHECK(o.us.spec_wait > 0);
            CHECK(o.us.spec_last_ms <= (o.us.spec_wait + 500) / 1000);
            CHECK(o.us.spec_busy_ms <= static_cast<uint64_t>(workers) * (o.us.spec_last_ms + 1) + 1);
        }
        if (used.size() >= 2) ++with_unshared_workers;
    }
    CHECK(with_unshared_workers > 0);
}

namespace {

//! The contract of the pipeline tests that need transactions to depend on each other: it reads the slot named by the first
//! word of its call data and sets it to 1 (PUSH0 CALLDATALOAD DUP1 SLOAD POP PUSH1 1 SWAP1 SSTORE STOP), so a second call on a
//! slot finds it set: what the first one speculated on another worker did not see.
const Bytes kRuntime{0x5f, 0x35, 0x80, 0x54, 0x50, 0x60, 0x01, 0x90, 0x55, 0x00};
Bytes init_code() {
    Bytes c{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    c += kRuntime;
    return c;
}
//! What they cost, Shanghai rules. Creation: 53,000 + 308 for the data + 2 for the initcode word + 22 for the constructor +
//! 2,000 for the code deposit. A call: 21,000 + 140 for the data (31 zero bytes and one other) + the code (2 + 3 + 3 + 2,100
//! for a cold SLOAD + 2 + 3 + 3) + the store: 20,000 to set a slot that was 0, 100 if it was 1 already.
constexpr uint64_t kCreateGas = 55'332;
constexpr uint64_t kSetGas = 43'256;
constexpr uint64_t kRepeatGas = 23'356;

silkworm::Transaction create_tx(const evmc::address& from, uint64_t nonce) {
    silkworm::Transaction tx = make_tx(from, nonce, evmc::address{}, 0, 100'000);
    tx.to.reset();
    tx.set_data(init_code());
    return tx;
}
silkworm::Transaction call_tx(const evmc::address& from, uint64_t nonce, const evmc::address& contract, uint8_t slot) {
    silkworm::Transaction tx = make_tx(from, nonce, contract, 0, 60'000);
    Bytes d(32, 0);
    d[31] = slot;
    tx.set_data(std::move(d));
    return tx;
}

//! A block of transactions that use `used[i]` each (make_block's are 21,000), and withdrawals.
silkworm::Block make_block_using(const silkworm::BlockHeader& parent, std::vector<silkworm::Transaction> txs,
                                 const std::vector<uint64_t>& used, const evmc::bytes32& state_root) {
    silkworm::Block b = make_block(parent, {}, std::move(txs), state_root);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        cumulative += used[i];
        silkworm::Receipt r;
        r.type = b.transactions[i].type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    auto& h = b.header;
    h.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    h.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    return b;
}

}  // namespace

TEST_CASE("BlockPipeline: transactions that depend on each other conflict, are run again, and make the same block",
          "[node][spec][pipeline]") {
    // Calls on a small set of slots of one contract: the second call on a slot finds it set, which a capture speculated on a
    // worker that did not run the first does not know. Which pairs share a worker depends on which chains the workers
    // happened to claim, so the number of captures that hold does too; the block they make must not differ. Shadow mode
    // (the second run) runs every transaction for real and compares it with its capture, which must never differ.
    const unsigned workers = GENERATE(3u, 8u);
    const unsigned reuse = GENERATE(1u, 2u);
    CAPTURE(workers, reuse);
    Rigs rigs;
    rigs.add("dep_chains", {.workers = workers, .reuse = reuse});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 8; ++i) senders.push_back(acct(200 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(acct(7));
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        // the contract, made by sender 0 in a block that has too few transactions to be speculated
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) {
            REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        }
        ++nonces[0];
        ++rigs.number;
    }
    std::mt19937_64 rng{workers * 7 + reuse};
    std::set<uint8_t> set_slots;  // the slots that are 1 by now
    size_t conflicts = 0, applied = 0;
    for (int blk = 0; blk < 10; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        const size_t n = 6 + rng() % 30;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % senders.size();
            const auto slot = static_cast<uint8_t>(1 + rng() % 12);
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            // in index order, as the serial pass runs them
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (auto& r : rigs.rigs) outs.push_back(r->run(block));
        ++rigs.number;
        for (size_t k = 0; k < outs.size(); ++k) {
            INFO("rig " << k << ", block " << rigs.number << ": " << n << " calls");
            REQUIRE(outs[k].status == Status::kValid);
            CHECK_FALSE(outs[k].reuse_fallback);
            CHECK(outs[k].reuse_mismatch == 0);  // shadow: a capture that held was exactly what running it gives
            CHECK(outs[k].reuse_ready == n);
            CHECK(outs[k].reuse_valid + outs[k].reuse_conflict == n);
            conflicts += outs[k].reuse_conflict;
            applied += outs[k].reuse_applied;
        }
    }
    INFO(conflicts << " conflicts, " << applied << " captures applied");
    CHECK(conflicts > 0);                  // the dependencies were real
    if (reuse == 2) CHECK(applied > 0);    // and not every capture failed
}

TEST_CASE("BlockPipeline --read-memo: reads after writes, reverted and self-destructed state, and re-runs make the same block",
          "[node][spec][pipeline][read-memo]") {
    // The memo holds pre-block backend answers; every write of the block lives above it (DirectState). Calls set a
    // few slots of one contract (a second call reads the first's write: conflicts, re-runs), some run out of gas after
    // the SLOAD (rolled back), and contracts self-destruct and then receive a wei (deleted, then a plain account).
    // A memo rig must make the blocks the memo-off rig makes, and serve reads.
    const bool race = GENERATE(false, true);
    CAPTURE(race);
    const RigOptions off{.workers = 4, .reuse = 2, .race = race, .respec = race, .respec_late_sweep = race,
                         .flat_cache_bytes = size_t{64} << 20};
    RigOptions on = off;
    on.read_memo = true;
    RigOptions on_noflat = on;
    on_noflat.flat_cache_bytes = 0;
    Rigs rigs;
    rigs.add("memo_off", off);
    rigs.add("memo_on", on);
    rigs.add("memo_on_noflat", on_noflat);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 8; ++i) senders.push_back(acct(400 + i));
    const evmc::address store = silkworm::create_address(senders[0], 0);
    // PUSH2 0x5fff PUSH0 MSTORE PUSH1 2 PUSH1 30 RETURN: deploys PUSH0 SELFDESTRUCT (to 0x0, cold: 5,000 + 2,600 + 2).
    const Bytes sd_init{0x61, 0x5f, 0xff, 0x5f, 0x52, 0x60, 0x02, 0x60, 0x1e, 0xf3};
    constexpr uint64_t kSdCreateGas = 53'000 + 160 + 2 + 17 + 400, kSdGas = 21'000 + 7'602, kOogLimit = 30'000;
    std::vector<evmc::address> doomed;
    for (uint64_t i = 1; i <= 3; ++i) doomed.push_back(silkworm::create_address(senders[i], 0));
    rigs.universe = senders;
    rigs.universe.push_back(store);
    for (const auto& d : doomed) rigs.universe.push_back(d);
    rigs.fund(senders);
    std::vector<uint64_t> nonces(senders.size(), 0);

    size_t memo_hits[3]{}, conflicts = 0;
    auto run = [&](const std::vector<silkworm::Transaction>& txs, const std::vector<uint64_t>& used,
                   const std::vector<bool>& ok) {
        auto build = [&](const silkworm::BlockHeader& parent, const evmc::bytes32& root) {
            silkworm::Block b = make_block_using(parent, txs, used, root);
            std::vector<silkworm::Receipt> receipts;
            uint64_t cumulative = 0;
            for (size_t i = 0; i < txs.size(); ++i) {
                cumulative += used[i];
                silkworm::Receipt r;
                r.type = b.transactions[i].type;
                r.success = ok[i];
                r.cumulative_gas_used = cumulative;
                receipts.push_back(r);
            }
            static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
            b.header.receipts_root = silkworm::trie::root_hash(receipts, kEncoder);
            return b;
        };
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(build(parent, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = build(parent, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (auto& r : rigs.rigs) outs.push_back(r->run(block));
        ++rigs.number;
        for (size_t k = 0; k < outs.size(); ++k) {
            INFO("rig " << k << ", block " << rigs.number << ": " << outs[k].validation_error);
            REQUIRE(outs[k].status == Status::kValid);
            CHECK_FALSE(outs[k].reuse_fallback);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number) == rigs.rigs[0]->witness(rigs.number));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK(rigs.rigs[k]->header(rigs.number) == rigs.rigs[0]->header(rigs.number));
            memo_hits[k] += outs[k].memo_hits;
        }
        conflicts += outs[1].reuse_conflict;
    };
    auto create = [&](size_t s, const Bytes& code) {
        silkworm::Transaction tx = make_tx(senders[s], nonces[s]++, evmc::address{}, 0, 100'000);
        tx.to.reset();
        tx.set_data(code);
        return tx;
    };
    run({create(0, init_code()), create(1, sd_init), create(2, sd_init), create(3, sd_init)},
        {kCreateGas, kSdCreateGas, kSdCreateGas, kSdCreateGas}, {true, true, true, true});

    std::mt19937_64 rng{race ? 11u : 5u};
    std::set<uint8_t> set_slots;
    for (size_t blk = 0; blk < 8; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        std::vector<bool> ok;
        auto push = [&](silkworm::Transaction tx, uint64_t gas, bool success) {
            txs.push_back(std::move(tx));
            used.push_back(gas);
            ok.push_back(success);
        };
        if (blk < 3) {
            // A contract every sender's worker saw with code destroys itself; a wei sent after finds no account.
            const size_t s = 4 + rng() % 4;
            push(make_tx(senders[s], nonces[s]++, doomed[blk], 0, 60'000), kSdGas, true);
        }
        const size_t n = 10 + rng() % 20;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % senders.size();
            const unsigned kind = rng() % 10;
            const auto slot = static_cast<uint8_t>(1 + rng() % 12);
            if (kind < 6) {  // set or re-set: a read of what an earlier call of the block may have written
                silkworm::Transaction tx = call_tx(senders[s], nonces[s]++, store, slot);
                push(std::move(tx), set_slots.insert(slot).second ? kSetGas : kRepeatGas, true);
            } else if (kind < 8 && !set_slots.contains(slot)) {  // out of gas at the SSTORE: rolled back, slot still 0
                silkworm::Transaction tx = make_tx(senders[s], nonces[s]++, store, 0, kOogLimit);
                Bytes d(32, 0);
                d[31] = slot;
                tx.set_data(std::move(d));
                push(std::move(tx), kOogLimit, false);
            } else {  // a transfer between senders: balances read after the block's writes
                push(make_tx(senders[s], nonces[s]++, senders[(s + 1) % senders.size()], 1 + rng() % 100), 21'000,
                     true);
            }
        }
        for (size_t j = 0; j < doomed.size(); ++j) {  // a wei to each destroyed one: this block's, and the recreated
            if (j > blk) continue;  // still has its code
            const size_t s = rng() % senders.size();
            push(make_tx(senders[s], nonces[s]++, doomed[j], 1), 21'000, true);
        }
        run(txs, used, ok);
        if (blk == 4) {
            // A block whose root is wrong: INVALID on every rig after its re-run (no memo), nothing kept.
            std::vector<silkworm::Transaction> bad;
            for (size_t s = 0; s < senders.size(); ++s) bad.push_back(make_tx(senders[s], nonces[s], doomed[0], 5));
            const auto wrong = rigs.run_wrong(bad);
            for (const auto& o : wrong) CHECK(o.status == Status::kInvalid);
        }
    }
    INFO(conflicts << " conflicts; memo hits " << memo_hits[1] << " / " << memo_hits[2]);
    CHECK(memo_hits[0] == 0);
    CHECK(memo_hits[1] > 0);
    CHECK(memo_hits[2] > 0);
    CHECK(conflicts > 0);
}

TEST_CASE("--ser-trace: a traced block is the untraced one, and its re-executed rows name their writers",
          "[node][spec][pipeline][ser-trace]") {
    const int mode = GENERATE(0, 1, 2);  // 1: race + respec + late sweep; 2: also --spec-race-serial
    const bool race = mode > 0;
    CAPTURE(mode);
    Rigs rigs;
    const RigOptions o{.workers = 3, .reuse = 2, .race = race, .respec = race, .respec_late_sweep = race,
                       .race_serial = mode == 2};
    rigs.add("sertrace_on", o);
    rigs.add("sertrace_off", o);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 8; ++i) senders.push_back(acct(300 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[1]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    const auto path = std::filesystem::temp_directory_path() /
                      ("z6m_ser_trace_" + std::to_string(::getpid()) + "_" + std::to_string(mode) + ".jsonl");
    std::FILE* const f = std::fopen(path.c_str(), "w");
    REQUIRE(f != nullptr);
    std::mt19937_64 rng{7u + 4u * static_cast<unsigned>(mode)};
    std::set<uint8_t> set_slots;
    size_t conflicts = 0;
    for (int blk = 0; blk < 8; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        const size_t n = 12 + rng() % 20;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % senders.size();
            const auto slot = static_cast<uint8_t>(1 + rng() % 6);
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[1]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        silkworm::ser_trace_file() = f;
        const auto on = rigs.rigs[0]->run(block);
        silkworm::ser_trace_file() = nullptr;
        const auto off = rigs.rigs[1]->run(block);
        ++rigs.number;
        INFO("block " << rigs.number << ": " << n << " calls");
        REQUIRE(on.status == Status::kValid);
        REQUIRE(off.status == Status::kValid);
        CHECK(on.state_root == off.state_root);
        CHECK(on.witness_bytes == off.witness_bytes);
        CHECK(rigs.rigs[0]->witness(rigs.number) == rigs.rigs[1]->witness(rigs.number));
        CHECK(rigs.rigs[0]->header(rigs.number) == rigs.rigs[1]->header(rigs.number));  // receipts root, bloom, gas
        CHECK(rigs.rigs[0]->state(rigs.universe) == rigs.rigs[1]->state(rigs.universe));
        conflicts += on.reuse_conflict;
    }
    REQUIRE(std::fclose(f) == 0);
    CHECK(conflicts > 0);
    // every block header is followed by its ntx rows, i = 0..ntx-1; a re-executed row names a writer before it
    std::ifstream in{path};
    std::string line;
    size_t headers = 0, rows = 0, re = 0, named = 0, expect = 0, next_i = 0;
    std::string unnamed;
    std::vector<std::string> paths;  // the block's rows so far
    size_t raced = 0;
    while (std::getline(in, line)) {
        const auto j = nlohmann::json::parse(line);
        if (j.contains("blk")) {
            CHECK(next_i == expect);
            ++headers;
            expect = j["ntx"].get<size_t>();
            next_i = 0;
            paths.clear();
            continue;
        }
        ++rows;
        CHECK(j["i"].get<size_t>() == next_i);
        ++next_i;
        const std::string p = j["p"].get<std::string>();
        paths.push_back(p);
        if (j.contains("rc")) {
            CHECK((j["rc"] == 1) == (p == "rs"));
            CHECK(mode == 2);
        }
        if (p == "rs") ++raced;
        if (p != "re") continue;
        ++re;
        REQUIRE(j.contains("cl"));
        const long wl = j["wl"].get<long>();
        CHECK(wl < static_cast<long>(j["i"].get<size_t>()));
        CHECK(j["wf"].get<long>() <= wl);
        CHECK(j["nk"].get<unsigned>() >= 1);
        const std::string cl = j["cl"].get<std::string>();
        CHECK(std::string("RLEN").find(cl) != std::string::npos);
        if (wl >= 0) {
            ++named;
            CHECK(j["tt"].get<long long>() >= j["wa"].get<long long>());
            const std::string& wp = paths[static_cast<size_t>(wl)];
            CHECK((cl == "R") == (wp == "re" || wp == "no" || wp == "rs"));  // a raced writer is a re-executed one
        } else {
            CHECK(j["nw"].get<unsigned>() == j["nk"].get<unsigned>());  // no key with an in-block writer
            CHECK(cl == "N");
            unnamed += line + "\n";
        }
    }
    CHECK(next_i == expect);
    std::filesystem::remove(path);
    INFO(headers << " blocks, " << rows << " rows, " << re << " re-executed, " << named << " with a writer, " << raced
                 << " raced\n" << unnamed);
    CHECK(headers > 0);
    CHECK(re > 0);
    CHECK(named * 2 > re);  // most conflicts are slots another call of this block set; the rest a prior block's (stale worker state)
}

TEST_CASE("BlockPipeline: senders that pay each other, and accounts funded in the block that spend in it, make the same block "
          "whichever order a worker's state saw them in",
          "[node][spec][pipeline]") {
    // What the chains make possible: a worker's state holds the effects of whichever chains it ran before, in the order it
    // took them and not in the block's, so a capture can have read a balance or a nonce that a LATER transaction wrote.
    // The serial pass has to find that out by value, every time. Here the senders are also recipients (of one another and
    // of accounts that do not exist yet, with and without value: touched, then deleted), and three accounts a block are
    // funded in it by a sender and then spend, so that a worker that ran such an account's chain before the funder's finds
    // nothing to spend. Three pipelines run every block: the chains applying captures, the chains comparing them with a
    // real execution (shadow: a capture that held must be what running the transaction gives), and one without reuse.
    // Their state, root and witness must be the same.
    const unsigned workers = GENERATE(3u, 8u);
    CAPTURE(workers);
    Rigs rigs;
    rigs.add("x_apply", {.workers = workers, .reuse = 2});
    rigs.add("x_shadow", {.workers = workers, .reuse = 1});
    rigs.add("x_off", {.workers = workers, .reuse = 0});
    std::vector<evmc::address> senders, recipients;
    for (uint64_t i = 0; i < 8; ++i) senders.push_back(acct(1100 + i));
    for (uint64_t i = 0; i < 6; ++i) recipients.push_back(acct(1200 + i));
    rigs.universe = senders;
    rigs.universe.insert(rigs.universe.end(), recipients.begin(), recipients.end());
    rigs.universe.push_back(acct(7));
    rigs.fund(senders);
    std::vector<uint64_t> nonces(senders.size(), 0);
    std::mt19937_64 rng{workers * 31};
    uint64_t fresh = 40'000, newcomer = 3000 + uint64_t{workers} * 1000;
    size_t conflicts = 0, applied = 0, blocks = 0;
    for (int blk = 0; blk < 24; ++blk) {
        // Three accounts nobody has used, funded by a sender early in the block and spending after that.
        std::vector<evmc::address> fresh_senders;
        for (int j = 0; j < 3; ++j) {
            fresh_senders.push_back(acct(newcomer++));
            rigs.universe.push_back(fresh_senders.back());
        }
        std::vector<uint64_t> fresh_nonce(fresh_senders.size(), 0);
        std::vector<bool> funded(fresh_senders.size(), false);
        std::vector<silkworm::Transaction> txs;
        const size_t n = 14 + rng() % 40;
        auto any_recipient = [&]() -> evmc::address {
            switch (rng() % 4) {
                case 0: return senders[rng() % senders.size()];
                case 1: return recipients[rng() % recipients.size()];
                case 2: return fresh_senders[rng() % fresh_senders.size()];
                default: return acct(fresh++);  // an account that does not exist, and never will keep anything
            }
        };
        for (size_t i = 0; i < n; ++i) {
            const size_t unfunded = static_cast<size_t>(std::count(funded.begin(), funded.end(), false));
            if (unfunded > 0 && (rng() % 5 == 0 || i + unfunded >= n)) {
                // fund the next one that is not: 0.5 ETH from a sender
                size_t f = 0;
                while (funded[f]) ++f;
                funded[f] = true;
                const size_t s = rng() % senders.size();
                txs.push_back(make_tx(senders[s], nonces[s]++, fresh_senders[f], 500'000'000'000'000'000ull));
                continue;
            }
            // a payer: a sender, or an account funded earlier in this block
            std::vector<size_t> spenders;
            for (size_t f = 0; f < funded.size(); ++f) {
                if (funded[f]) spenders.push_back(f);
            }
            const uint64_t value = rng() % 3 == 0 ? 0 : (1 + rng() % 1000) * 1'000'000'000ull;  // up to 1000 gwei
            if (!spenders.empty() && rng() % 2 == 0) {
                const size_t f = spenders[rng() % spenders.size()];
                txs.push_back(make_tx(fresh_senders[f], fresh_nonce[f]++, any_recipient(), value));
            } else {
                const size_t s = rng() % senders.size();
                txs.push_back(make_tx(senders[s], nonces[s]++, any_recipient(), value));
            }
        }
        const auto outs = rigs.run_valid({}, txs);
        ++blocks;
        for (size_t k = 0; k < outs.size(); ++k) {
            const auto& o = outs[k];
            INFO("rig " << k << ", block " << rigs.number << ": " << txs.size() << " transactions");
            if (k == 2) {
                CHECK_FALSE(o.reuse_used);
                continue;
            }
            CHECK(o.reuse_used);
            CHECK(o.reuse_ready == txs.size());                         // every transaction was speculated...
            CHECK(o.reuse_valid + o.reuse_conflict == txs.size());      // ...and each capture held or did not
            CHECK(o.reuse_mismatch == 0);                               // shadow: what held was what running it gives
            if (k < 1) {
                CHECK(o.reuse_applied == o.reuse_valid);
                conflicts += o.reuse_conflict;
                applied += o.reuse_applied;
            }
        }
    }
    INFO(blocks << " blocks, " << conflicts << " captures that did not hold, " << applied << " applied");
    CHECK(conflicts > 0);  // a worker's state did differ from the block's order
    CHECK(applied > 0);
}

TEST_CASE("BlockPipeline: a block with too few transactions is not speculated, and says so on the VALID line's figures",
          "[node][spec][pipeline]") {
    Rigs rigs;
    rigs.add("few", {.workers = 4});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(300 + i));
    rigs.universe = senders;
    rigs.fund(senders);
    const auto outs = rigs.run_valid({}, {make_tx(senders[0], 0, acct(900)), make_tx(senders[1], 0, acct(901)),
                                          make_tx(senders[2], 0, acct(902))});
    CHECK(outs[0].us.spec_chains == 0);
    CHECK(outs[0].us.spec_busy_ms == 0);
    CHECK(outs[0].us.spec_last_ms == 0);
    CHECK(outs[0].us.spec_left_out == 0);
    CHECK(outs[0].us.spec_wait == 0);
    // Four are speculated, and the figures are there.
    const auto four = rigs.run_valid({}, {make_tx(senders[0], 1, acct(910)), make_tx(senders[1], 1, acct(911)),
                                          make_tx(senders[2], 1, acct(912)), make_tx(senders[0], 2, acct(913))});
    CHECK(four[0].us.spec_chains == 3);
}

TEST_CASE("BlockPipeline: across a thousand random blocks every speculated transaction runs once, in its sender's order, "
          "on one thread, and a stop leaves nothing running or waiting",
          "[node][spec][pipeline][race]") {
    // Blocks with a wrong state root, so that every one is answered INVALID after the whole pass and nothing is kept: the next
    // is on the same state, and a thousand cost seconds. Shadow reuse (every capture is compared with a real execution, none
    // is applied: no second run of the block before the verdict), and no ancestor cache for the same reason: the chains,
    // with the serial pass after the workers. A fifth of the
    // blocks begin with a transaction whose nonce the sender has not reached: the serial pass rejects it at once, while the
    // workers (made slow, a little, by the hook) are in the middle of their chains: the stop reaches them there.
    constexpr int kBlocks = 1100;
    constexpr unsigned kWorkers = 6;
    const RigOptions base{.workers = kWorkers, .reuse = 1, .witness = false, .ancestor_cache = false};
    Rigs rigs;
    rigs.add("race_chains", base);
    // The second rig releases the serial pass at the race's cap, beside the workers (it was the pipelined walk's rig
    // until that was deleted): with the first one waiting for every worker, only this one can meet the stop mid-chain.
    RigOptions raced = base;
    raced.race = true;
    rigs.add("race_chains_raced", raced);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 24; ++i) senders.push_back(acct(400 + i));
    std::vector<evmc::address> shared;
    for (uint64_t i = 0; i < 30; ++i) shared.push_back(acct(800 + i));
    rigs.universe = senders;
    rigs.fund(senders);
    std::mt19937_64 rng{777};
    uint64_t fresh = 100'000;
    size_t stopped_blocks = 0, partial = 0, multi_sender_blocks = 0;
    for (int blk = 0; blk < kBlocks; ++blk) {
        const bool stop_block = blk % 5 == 4;
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> next(senders.size(), 0);
        const size_t n = 4 + rng() % (blk % 50 == 0 ? 100 : 40);
        std::set<size_t> used;
        for (size_t i = 0; i < n; ++i) {
            const double u = static_cast<double>(rng() % 1000) / 1000.0;
            const auto s = static_cast<size_t>(u * u * static_cast<double>(senders.size()));  // a few send most
            used.insert(s);
            const uint64_t gas = rng() % 6 == 0 ? 21000 + rng() % 1'000'000 : 21000;
            const evmc::address& to = rng() % 2 == 0 ? shared[rng() % shared.size()] : acct(fresh++);
            txs.push_back(make_tx(senders[s], next[s]++, to, 1 + rng() % 100, gas));
        }
        if (stop_block) txs.insert(txs.begin(), make_tx(senders[0], 50, shared[0]));  // a nonce it has not reached
        for (auto& r : rigs.rigs) {
            r->probe->run_delay_us.store(0);
            r->probe->run_jitter_us.store(stop_block ? 400 : 60);
            r->probe->salt.store(static_cast<uint64_t>(blk));
        }
        silkworm::Block built;
        const auto outs = rigs.run_wrong(txs, &built);
        if (used.size() >= 2) ++multi_sender_blocks;
        const auto by = chains_of(built);
        for (size_t k = 0; k < outs.size(); ++k) {
            const auto& o = outs[k];
            const Rig& r = *rigs.rigs[k];
            INFO("rig " << k << ", block " << blk << ": " << txs.size() << " transactions, " << by.size() << " senders"
                        << (stop_block ? ", a stop" : ""));
            REQUIRE(o.status == Status::kInvalid);
            if (stop_block) {
                REQUIRE(o.validation_error != "state root mismatch");
            } else {
                REQUIRE(o.validation_error == "state root mismatch");
                REQUIRE_FALSE(o.reuse_fallback);
                CHECK(o.reuse_mismatch == 0);
                // every transaction was speculated and its capture found (the raced rig may run one itself first)
                if (k == 0) CHECK(o.reuse_ready == txs.size());
                CHECK(o.us.spec_chains == by.size());
                CHECK(o.us.spec_left_out == 0);
                if (k > 0) CHECK(o.state_root == outs[0].state_root);
            }
            // Each transaction at most once; each sender's, if they ran at all, a prefix of its chain, one thread, in order.
            size_t ran = 0;
            for (const auto& [sender, idx] : by) {
                bool gap = false, seen = false;
                size_t thread = 0;
                int seq = -1;
                for (const size_t i : idx) {
                    const int times = r.probe->times[i].load();
                    REQUIRE(times <= 1);
                    if (!stop_block && k == 0) REQUIRE(times == 1);  // the raced rig may have run it itself
                    if (times == 0) {
                        gap = true;
                        continue;
                    }
                    ++ran;
                    REQUIRE_FALSE(gap);  // a later one ran though an earlier one did not
                    if (!seen) {
                        thread = r.probe->thread[i].load();
                        seen = true;
                    }
                    REQUIRE(r.probe->thread[i].load() == thread);
                    REQUIRE(r.probe->seq[i].load() > seq);
                    seq = r.probe->seq[i].load();
                }
            }
            CHECK(r.probe->late.load() == 0);  // nothing ran after execute() returned
            if (stop_block && ran < txs.size()) ++partial;
        }
        if (stop_block) ++stopped_blocks;
    }
    // After all that the pipelines still work: a block with the right state root is valid, and the same in all four.
    {
        std::vector<silkworm::Transaction> txs;
        for (size_t s = 0; s < 8; ++s) txs.push_back(make_tx(senders[s], 0, acct(fresh++)));
        for (auto& r : rigs.rigs) r->probe->run_jitter_us.store(0);
        const auto outs = rigs.run_valid({}, txs);
        CHECK(outs[0].reuse_ready == txs.size());
    }
    INFO(stopped_blocks << " blocks with a stop, in " << partial << " (block, pipeline) pairs of which a transaction did not "
                        << "run; " << multi_sender_blocks << " blocks with several senders");
    CHECK(stopped_blocks > 200);
    CHECK(multi_sender_blocks > 1000);
    CHECK(partial > 0);  // the stop did come while a chain was running, at least once
}

TEST_CASE("BlockPipeline: a chain beyond a worker's share is left out whole, one that fits none is left out and counted, "
          "and no capture is awaited for either",
          "[node][spec][pipeline][cap]") {
    // Two workers, so each may be given 30,000,000 of gas limits (the block's limit). Chain X has two of 20,000,000:
    // together over the share of any worker, so left out as a whole, though each is within it. A, B and C declare 20,000,000
    // each: a worker can take one, so two are taken and the third, whichever workers ask, is left out (C: the claim order is by
    // weight and then by the first index). D declares 5,000,000 and E and F 21,000: they fit what is left of any worker.
    Rigs rigs;
    rigs.add("cap_chains", {.workers = 2});
    std::vector<evmc::address> who_;
    for (uint64_t i = 0; i < 7; ++i) who_.push_back(acct(500 + i));
    const evmc::address &X = who_[0], &A = who_[1], &B = who_[2], &C = who_[3], &D = who_[4], &E = who_[5], &F = who_[6];
    rigs.universe = who_;
    rigs.fund(who_);
    constexpr uint64_t kBig = 20'000'000;
    for (int round = 0; round < 3; ++round) {
        const uint64_t fresh = 9000 + static_cast<uint64_t>(round) * 100;
        const std::vector<silkworm::Transaction> txs{
            make_tx(A, static_cast<uint64_t>(round), acct(fresh + 0), 1, kBig),     // 0
            make_tx(B, static_cast<uint64_t>(round), acct(fresh + 1), 1, kBig),     // 1
            make_tx(X, static_cast<uint64_t>(round) * 2, acct(fresh + 2), 1, kBig),  // 2
            make_tx(C, static_cast<uint64_t>(round), acct(fresh + 3), 1, kBig),     // 3
            make_tx(D, static_cast<uint64_t>(round), acct(fresh + 4), 1, 5'000'000),  // 4
            make_tx(X, static_cast<uint64_t>(round) * 2 + 1, acct(fresh + 5), 1, kBig),  // 5
            make_tx(E, static_cast<uint64_t>(round), acct(fresh + 6)),              // 6
            make_tx(F, static_cast<uint64_t>(round), acct(fresh + 7)),              // 7
        };
        const auto outs = rigs.run_valid({}, txs);
        INFO("round " << round);
        const Rig& r = *rigs.rigs[0];
        const auto& o = outs[0];
        // The chains: 7 senders; the pass ran A, B, D, E, F, left out X as a whole and C for want of a worker with room.
        CHECK(o.us.spec_chains == 7);
        CHECK(o.us.spec_left_out == 2);
        // Plan 6 idea 0's split: X over the cap, C unclaimed.
        CHECK(o.us.spec_left_out_over_cap == 1);
        CHECK(o.us.spec_left_out_unclaimed == 1);
        CHECK(o.us.spec_left_out_over_cap + o.us.spec_left_out_unclaimed == o.us.spec_left_out);
        const std::array<int, 8> want{1, 1, 0, 0, 1, 0, 1, 1};
        for (size_t i = 0; i < want.size(); ++i) {
            INFO("transaction " << i);
            CHECK(r.probe->times[i].load() == want[i]);
        }
        CHECK(o.reuse_ready == 5);       // no capture for them: the serial pass runs them
        CHECK(o.reuse_applied == o.reuse_valid);
        CHECK_FALSE(o.reuse_fallback);
        // Plan 6 idea 0's top-nocap rows: the three left-out transactions (X's 2 and 5, C's 3), each with
        // its chain's length and place, none with a worker on it (a left-out chain is never queued).
        CHECK(o.us.ser.nocap_n == 3);
        CHECK(o.us.ser.nocap_top_n == 3);
        std::set<uint32_t> top;
        for (uint32_t k = 0; k < o.us.ser.nocap_top_n; ++k) {
            const auto& t = o.us.ser.nocap_top[k];
            INFO("top " << k << ": tx " << t.index << ", chain " << t.chain_n << " at " << t.chain_pos
                 << ", over cap " << int{t.over_cap});
            top.insert(t.index);
            CHECK(t.gas_limit == kBig);
            CHECK(t.gas_used > 0);
            CHECK(t.first > 0);  // its reads reached the backend: nothing was captured for it
            // Neither had a worker on it: X's chain is never queued (over the cap), and the pass unqueues
            // the chains nobody claimed once its last claimer stops (SpecPass's ClaimEnd).
            CHECK(t.pending == 0);
            CHECK(t.worker_reads == 0);
            CHECK(t.scout_keys == 0);  // the scout is off
            const bool in_x = t.index == 2 || t.index == 5;
            CHECK(t.chain_n == (in_x ? 2u : 1u));
            CHECK(t.chain_pos == (t.index == 5 ? 1u : 0u));
            CHECK(t.over_cap == (in_x ? 1u : 0u));
        }
        CHECK(top == std::set<uint32_t>{2, 3, 5});
    }
}

TEST_CASE("BlockPipeline: the top-nocap rows are kept without --log-detail", "[node][spec][pipeline][nocap]") {
    // One sender's two transactions declare 20,000,000 each: over either worker's share, so the pass leaves the chain
    // out whole and runs both itself. The rows are the serial meter's, not --log-detail's: they must name them with
    // the reads they made, and no transition time (that clock is --log-detail's alone).
    Rigs rigs;
    rigs.add("nocap_nodetail", {.workers = 2, .log_detail = false});
    std::vector<evmc::address> who_;
    for (uint64_t i = 0; i < 3; ++i) who_.push_back(acct(700 + i));
    rigs.universe = who_;
    rigs.fund(who_);
    const std::vector<silkworm::Transaction> txs{
        make_tx(who_[0], 0, acct(9100), 1, 20'000'000),
        make_tx(who_[0], 1, acct(9101), 1, 20'000'000),
        make_tx(who_[1], 0, acct(9102), 1, 5'000'000),
        make_tx(who_[2], 0, acct(9103)),  // the pipeline speculates a block of four or more transactions
    };
    const auto outs = rigs.run_valid({}, txs);
    const auto& o = outs[0];
    CHECK(o.us.ser.nocap_n == 2);
    CHECK(o.us.ser.nocap_top_n == 2);
    for (uint32_t k = 0; k < o.us.ser.nocap_top_n; ++k) {
        const auto& t = o.us.ser.nocap_top[k];
        INFO("top " << k << ": tx " << t.index << ", db " << t.db_us << " us, first " << t.first);
        CHECK(t.index == k);       // the over-cap chain's two, in index order
        CHECK(t.first > 0);        // its reads reached the backend: nothing was captured for it
        CHECK(t.mdbx > 0);         // and the database answered them (db_us rounds to 0 on a warm store)
        CHECK(t.evm_us == 0);      // no --log-detail, so no transition clock
        if (k > 0) CHECK(o.us.ser.nocap_top[k - 1].cost() >= t.cost());  // costliest first
    }
}

TEST_CASE("BlockPipeline with --scout-miss-budget: a chain inside its budget never discards", "[node][spec][pipeline][scout]") {
    // Four one-transaction chains, cold on every key: a scout run sees only misses, so without a budget it is discarded
    // (v1); with a budget of 8 its misses are real reads and its capture publishes. All three rigs -- serial, v1, budget -- must
    // end on the same state, the block's root and witness.
    Rigs rigs;
    rigs.add("scout_serial", {.workers = 2});
    rigs.add("scout_v1", {.workers = 2, .scout = BlockPipeline::Config::Scout::kOn});
    rigs.add("scout_budget8", {.workers = 2, .scout = BlockPipeline::Config::Scout::kOn, .scout_miss_budget = 8});
    std::vector<evmc::address> who_;
    for (uint64_t i = 0; i < 8; ++i) who_.push_back(acct(800 + i));
    rigs.universe = who_;
    rigs.fund(who_);
    std::vector<silkworm::Transaction> txs;
    for (uint64_t i = 0; i < 4; ++i) txs.push_back(make_tx(who_[i], 0, who_[4 + i], 1));
    const auto outs = rigs.run_valid({}, txs);
    const auto& serial = outs[0];
    const auto& v1 = outs[1];
    const auto& budgeted = outs[2];
    CHECK(serial.us.scout_runs == 0);         // nothing scouts
    CHECK(v1.us.scout_budget == 0);
    CHECK(v1.us.scout_budget_reads == 0);
    CHECK(v1.us.scout_discard > 0);            // every placeholder kills its run
    CHECK(budgeted.us.scout_budget == 8);
    CHECK(budgeted.us.scout_budget_reads > 0);
    CHECK(budgeted.us.scout_discard == 0);     // its chains fit the budget: no run and no chain discarded
    CHECK(budgeted.us.scout_keys < v1.us.scout_keys);  // the budget's misses were read, not queued
}

TEST_CASE("BlockPipeline: --overcap-chains admits a chain whose declared gas is over the limit, clamped, and the block is "
          "the one without it",
          "[node][spec][pipeline][cap]") {
    // Three workers. X's two transfers declare 20,000,000 each (40,000,000 together, over the block's 30,000,000) but use
    // 21,000: a valid block. Off, X is left out whole and has no capture; on, one fresh worker takes it charged the whole
    // limit, runs both and captures both. Random draws the arm by the block's number.
    Rigs rigs;
    rigs.add("overcap_off", {.workers = 3});
    rigs.add("overcap_on", {.workers = 3, .overcap = true});
    rigs.add("overcap_random", {.workers = 3, .overcap_random = true});
    std::vector<evmc::address> who_;
    for (uint64_t i = 0; i < 6; ++i) who_.push_back(acct(700 + i));
    const evmc::address &X = who_[0], &A = who_[1], &B = who_[2], &L = who_[3], &M = who_[4], &N = who_[5];
    rigs.universe = who_;
    rigs.fund(who_);
    constexpr uint64_t kBig = 20'000'000;
    size_t random_on = 0, random_off = 0;
    for (int round = 0; round < 6; ++round) {
        const uint64_t fresh = 9500 + static_cast<uint64_t>(round) * 100;
        const std::vector<silkworm::Transaction> txs{
            make_tx(X, static_cast<uint64_t>(round) * 2, acct(fresh + 0), 1, kBig),      // 0: X, 40,000,000 declared
            make_tx(A, static_cast<uint64_t>(round), acct(fresh + 1), 1, kBig),          // 1
            make_tx(X, static_cast<uint64_t>(round) * 2 + 1, acct(fresh + 2), 1, kBig),  // 2
            make_tx(B, static_cast<uint64_t>(round), acct(fresh + 3), 1, kBig),          // 3
            make_tx(L, static_cast<uint64_t>(round), acct(fresh + 4)),                   // 4
            make_tx(M, static_cast<uint64_t>(round), acct(fresh + 5)),                   // 5
            make_tx(N, static_cast<uint64_t>(round), acct(fresh + 6)),                   // 6
        };
        const uint64_t number = rigs.number + 1;
        const auto outs = rigs.run_valid({}, txs);  // every rig: the same root, witness and state
        INFO("round " << round << ", block " << number);
        CHECK(outs[0].us.spec_chains == 6);
        CHECK(outs[0].us.spec_left_out == 1);
        CHECK(outs[0].us.overcap_chains == 0);
        CHECK(outs[0].us.overcap_txs_run == 0);
        CHECK(outs[0].reuse_ready == txs.size() - 2);
        CHECK(rigs.rigs[0]->probe->times[0].load() == 0);
        CHECK(rigs.rigs[0]->probe->times[2].load() == 0);
        CHECK(outs[1].overcap_arm == std::optional<bool>{true});
        CHECK(outs[1].us.spec_left_out == 0);
        CHECK(outs[1].us.overcap_chains == 1);
        CHECK(outs[1].us.overcap_txs_run == 2);
        CHECK(outs[1].reuse_ready == txs.size());
        CHECK(rigs.rigs[1]->probe->times[0].load() == 1);
        CHECK(rigs.rigs[1]->probe->times[2].load() == 1);
        const bool arm = overcap_chains_arm(number);
        CHECK(outs[2].overcap_arm == std::optional<bool>{arm});
        CHECK(outs[2].us.overcap_chains == (arm ? 1u : 0u));
        CHECK(outs[2].us.overcap_txs_run == (arm ? 2u : 0u));
        CHECK(outs[2].reuse_ready == txs.size() - (arm ? 0u : 2u));
        ++(arm ? random_on : random_off);
    }
    CHECK(random_on > 0);   // the random rig drew both arms over the six blocks
    CHECK(random_off > 0);
}

TEST_CASE("BlockPipeline: --overcap-chains stops a chain once its gas used passes the cap", "[node][spec][pipeline][cap]") {
    // Block 1 holds 50,000 gas. The block below claims 1,000 used -- a header that lies -- but its one sender's six transfers
    // use 21,000 each: an invalid block whose chain burns past the cap. On, the worker runs three (63,000 > 50,000) and stops;
    // off, the chain is left out and nothing runs. The serial pass's own error (the gas inclusion rule) comes after the
    // barrier, which waits for the worker, so the stop is the only thing that can end the chain at three. The spec figures
    // are not read here: an insert_block error returns before the pass's meters are written (spec_pass.cpp's figures
    // share that exit on every block the serial pass rejects early).
    Rigs rigs;
    const RigOptions stop{.workers = 2, .reuse = 1, .witness = false, .ancestor_cache = false, .base_gas_limit = 50'000};
    rigs.add("overcap_stop_off", stop);
    RigOptions stop_on = stop;
    stop_on.overcap = true;
    rigs.add("overcap_stop_on", stop_on);
    const evmc::address X = acct(800);
    rigs.universe = {X};
    rigs.fund({X});
    const auto parent = rigs.rigs[0]->header(rigs.number);
    std::vector<silkworm::Transaction> txs;
    for (uint64_t k = 0; k < 6; ++k) txs.push_back(make_tx(X, k, acct(9800 + k)));
    auto block = make_block(parent, {}, txs, evmc::bytes32{});
    block.header.gas_used = 1'000;
    const auto off = rigs.rigs[0]->run(block);
    REQUIRE(off.status == BlockPipeline::Outcome::Status::kInvalid);
    const auto on = rigs.rigs[1]->run(block);
    REQUIRE(on.status == BlockPipeline::Outcome::Status::kInvalid);
    for (size_t i = 0; i < txs.size(); ++i) {
        INFO("transaction " << i);
        CHECK(rigs.rigs[0]->probe->times[i].load() == 0);       // left out whole: no capture, no run
        CHECK(rigs.rigs[1]->probe->times[i].load() == (i < 3 ? 1 : 0));  // admitted: the first three, then the stop
    }
    CHECK(rigs.rigs[1]->probe->late.load() == 0);  // nothing ran after execute() returned
}

TEST_CASE("BlockPipeline: with one heavy sender, many light ones and every cold read slow, the pass's tail is the "
          "heaviest chain, and the figures say so",
          "[node][spec][pipeline][critical-path]") {
    // Four workers. The heavy sender sends 40 transfers to accounts nobody has touched, each a cold read of 1.5 ms (the hook:
    // the first read of a row waits, as a page that is not in memory does): a chain of some 60 ms. The twelve light senders
    // send four each: the chains put the heavy one on a worker of its own, and the others take the light ones between them,
    // so the last transaction is the heavy chain's last and the busiest worker spent the chain's time in its transactions.
    constexpr unsigned kWorkers = 4;
    constexpr int kReadUs = 1500;
    constexpr size_t kHeavyTxs = 40, kLight = 12, kLightTxs = 4;
    const evmc::address heavy = acct(600);
    std::vector<evmc::address> lights;
    for (uint64_t n = 601; lights.size() < kLight; ++n) lights.push_back(acct(n));

    Rigs rigs;
    // Shadow reuse and no ancestor cache: a block with a wrong root is answered by the run that executed it, not by a second
    // (which would find every row in memory and report its own, instant, pass).
    RigOptions path{.workers = kWorkers, .reuse = 1, .witness = false, .ancestor_cache = false, .read_probe = true};
    rigs.add("path_chains", path);
    std::vector<evmc::address> senders = lights;
    senders.push_back(heavy);
    rigs.universe = senders;
    rigs.fund(senders);
    for (auto& r : rigs.rigs) r->probe->read_delay_us.store(kReadUs);

    uint64_t fresh = 20'000;
    for (int round = 0; round < 5; ++round) {
        std::vector<silkworm::Transaction> txs;
        for (size_t k = 0; k < kHeavyTxs; ++k) txs.push_back(make_tx(heavy, k, acct(fresh++)));
        for (const auto& l : lights) {
            for (size_t k = 0; k < kLightTxs; ++k) txs.push_back(make_tx(l, k, acct(fresh++)));
        }
        const auto outs = rigs.run_wrong(txs);
        REQUIRE(outs[0].status == Status::kInvalid);
        REQUIRE(outs[0].validation_error == "state root mismatch");
        CHECK(outs[0].us.spec_chains == kLight + 1);
        // The last transaction ended before the serial pass began; the pass ended, at the least, with the heavy chain.
        CHECK(outs[0].us.spec_last_ms <= (outs[0].us.spec_wait + 500) / 1000);
        CHECK(outs[0].us.spec_last_ms >= 50);
        CHECK(rigs.rigs[0]->probe->cold_reads.load() > kHeavyTxs);
        // The tail is the heavy chain, and the figures say so: the heaviest chain a worker could take is its
        // kHeavyTxs transactions of 21,000 gas limits, no transaction is heavier, the busiest worker spent the
        // chain's time inside its transactions, and the last transaction published is the block's last.
        CHECK(outs[0].us.spec_max_chain_txs == kHeavyTxs);
        CHECK(outs[0].us.spec_max_chain_gas == kHeavyTxs * 21'000);
        CHECK(outs[0].us.spec_max_tx_gas == 21'000);
        CHECK(outs[0].us.spec_straggler_ms >= 50);
        CHECK(outs[0].us.spec_last_index == txs.size() - 1);
        // The barrier waits for every worker, so the pass found a capture for each transaction.
        CHECK(outs[0].us.spec_exec_missing == 0);
    }
}

TEST_CASE("BlockPipeline: with no reader slot for any worker, or a worker that fails mid-chain, nothing is waited for",
          "[node][spec][pipeline][cancel]") {
    // The serial pass here starts at once and waits (up to 50 ms) for the capture of each transaction that is still queued, so
    // a transaction that was queued and that nobody will run, and was not given back, would show as time: twelve, 600 ms.
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(700 + i));
    auto funded = senders;
    funded.push_back(acct(7));
    // Six senders, two transactions each: twelve, the chains {k, k + 6}.
    auto block_of = [&](uint64_t first_nonce, uint64_t fresh) {
        std::vector<silkworm::Transaction> txs;
        for (size_t k = 0; k < 12; ++k) {
            txs.push_back(make_tx(senders[k % senders.size()], first_nonce + k / senders.size(), acct(fresh + k)));
        }
        return txs;
    };

    SECTION("every reader slot is taken: no worker can read, the serial pass runs the block, and waits for nothing") {
        constexpr unsigned kSlots = 64;
        Rigs rigs;
        Rig& rig = rigs.add("fail_a", {.workers = 4, .max_readers = kSlots});
        rigs.universe = funded;
        struct Holder {
            std::thread thread;
            std::atomic<bool> leave{false};
        };
        std::deque<Holder> holders;
        // The table is filled before the pipeline has used a pool thread for anything (the fold's prefetch is one: it reads,
        // so a thread that has run it keeps a slot for life). The engine thread has its slot already.
        for (;;) {  // until begin_read() fails: the table is full
            std::atomic<int> state{0};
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
        rigs.fund(funded);
        const auto txs = block_of(0, 7000);
        const auto parent = rig.header(rigs.number);
        const auto probe = rig.run(make_block(parent, {}, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        std::chrono::microseconds took{};
        const auto out = rig.run(make_block(parent, {}, txs, probe.state_root), &took);
        for (auto& h : holders) h.leave.store(true);
        for (auto& h : holders) h.thread.join();
        REQUIRE(out.status == Status::kValid);
        CHECK(out.reuse_ready == 0);  // no capture: no worker ran
        CHECK(took < milliseconds{300});
        for (size_t i = 0; i < txs.size(); ++i) CHECK(rig.probe->times[i].load() == 0);
    }

    SECTION("a worker fails in the middle of its chain: the rest of it is given back, the other chains are run") {
        Rigs rigs;
        Rig& rig = rigs.add("fail_b", {.workers = 4});
        rigs.universe = funded;
        rigs.fund(funded);
        const auto txs = block_of(0, 7000);
        const auto parent = rig.header(rigs.number);
        const auto probe = rig.run(make_block(parent, {}, txs, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block(parent, {}, txs, probe.state_root);
        // The second transaction of the chain {2, 8}: index 8. Whoever runs it stops there, and index 8 has no capture (the
        // hook failed before it ran). That is all the failure costs: the worker's other chains are run by the
        // others, so the other eleven have captures.
        rig.probe->throw_at.store(8);
        std::chrono::microseconds took{};
        const auto out = rig.run(block, &took);
        rig.probe->throw_at.store(SIZE_MAX);
        REQUIRE(out.status == Status::kValid);
        CHECK(rig.probe->threw.load());
        CHECK(out.reuse_ready == txs.size() - 1);
        for (size_t i = 0; i < txs.size(); ++i) {
            INFO("transaction " << i);
            CHECK(rig.probe->times[i].load() == 1);  // each was reached once; index 8 is the one that failed
        }
        CHECK(took < milliseconds{300});
        // and the node goes on: the next block (the nonces are on 2 now), with nothing failing, is run in full
        const auto next_txs = block_of(2, 8000);
        const auto next = rig.run(make_block(rig.header(rigs.number + 1), {}, next_txs, evmc::bytes32{}));
        CHECK(next.validation_error == "state root mismatch");
        CHECK(next.reuse_ready == next_txs.size());
    }
}

TEST_CASE("BlockPipeline: --spec-race releases the serial pass at the cap, and the block it makes is the one the "
          "waiting pass makes",
          "[node][spec][pipeline][race]") {
    // One sender's chain of forty transfers, every first read of a row a cold 1.5 ms: the chain is the pass's
    // straggler, some sixty milliseconds. Waiting for it, as the control does, holds the serial pass back for all
    // of it. The race releases the pass at the cap -- 4 ms here, what the flag defaults to when no cap is asked
    // for -- and it takes the captures as they are published, waits (within its budget) for the one being made,
    // and runs the rest itself. Whatever it did, the block is the control's: same root, witness, post-state and
    // header, round after round.
    Rigs rigs;
    rigs.add("race_off", {.workers = 4, .reuse = 2, .read_probe = true});
    rigs.add("race_on", {.workers = 4, .reuse = 2, .race = true, .read_probe = true});
    const evmc::address heavy = acct(600);
    std::vector<evmc::address> lights;
    for (uint64_t n = 601; lights.size() < 8; ++n) lights.push_back(acct(n));
    std::vector<evmc::address> senders = lights;
    senders.push_back(heavy);
    rigs.universe = senders;
    rigs.fund(senders);
    for (auto& r : rigs.rigs) r->probe->read_delay_us.store(1500);
    for (int round = 0; round < 3; ++round) {
        uint64_t fresh = 20'000 + static_cast<uint64_t>(round) * 200;
        std::vector<silkworm::Transaction> txs;
        for (size_t k = 0; k < 40; ++k) txs.push_back(make_tx(heavy, static_cast<uint64_t>(round) * 40 + k, acct(fresh++)));
        for (const auto& l : lights) {
            for (size_t k = 0; k < 4; ++k) txs.push_back(make_tx(l, static_cast<uint64_t>(round) * 4 + k, acct(fresh++)));
        }
        const auto outs = rigs.run_valid({}, txs);
        INFO("round " << round << ": control waited " << outs[0].us.spec_wait << " us, raced " << outs[1].us.spec_wait
                      << " us; the chain ended at " << outs[0].us.spec_last_ms << " ms");
        // The straggler is real, and the race's pass did not wait for it: it started at the cap, while the control
        // started when the chain ended (spec_wait is microseconds, spec_last_ms milliseconds).
        CHECK(outs[0].us.spec_last_ms >= 50);
        CHECK(outs[1].us.spec_wait < outs[0].us.spec_last_ms * 1000u);
        CHECK(outs[1].us.spec_wait < outs[1].us.spec_last_ms * 1000u);
        // Its waits are the budget's, not the chain's: what it spent waiting for captures that were being made
        // cannot pass the block's 6 ms by more than a yield's overshoot.
        CHECK(outs[1].us.spec_await1_us <= 10'000);
        // And the chain was longer than the budget, so the pass ran its tail itself for lack of a capture.
        CHECK(outs[1].us.spec_exec_missing > 0);
    }
}

TEST_CASE("BlockPipeline: --spec-race: a worker that throws mid-transaction leaves nothing for the pass to wait for",
          "[node][spec][pipeline][race][cancel]") {
    // A worker marks the transaction it has begun (ReuseTable::start), and the serial pass waits for a capture that
    // is being made. A mark that outlived its worker would be waited for for the whole limit -- so the mark is
    // cleared when the worker gives the chain back, which is what a throw at the hook, after the mark, exercises.
    Rigs rigs;
    Rig& rig = rigs.add("race_fail", {.workers = 4, .reuse = 2, .race = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(700 + i));
    auto funded = senders;
    funded.push_back(acct(7));
    rigs.universe = funded;
    rigs.fund(funded);
    // Six senders, two transactions each: twelve, the chains {k, k + 6}. Index 8 is the second of {2, 8}.
    std::vector<silkworm::Transaction> txs;
    for (size_t k = 0; k < 12; ++k) txs.push_back(make_tx(senders[k % senders.size()], k / senders.size(), acct(7500 + k)));
    const auto parent = rig.header(rigs.number);
    const auto probe = rig.run(make_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.validation_error == "state root mismatch");
    const auto block = make_block(parent, {}, txs, probe.state_root);
    rig.probe->throw_at.store(8);
    std::chrono::microseconds took{};
    const auto out = rig.run(block, &took);
    rig.probe->throw_at.store(SIZE_MAX);
    REQUIRE(out.status == Status::kValid);
    CHECK(rig.probe->threw.load());
    // Index 8 has no capture and the other eleven do, every one of which holds.
    CHECK(out.reuse_ready == txs.size() - 1);
    CHECK(out.reuse_applied == txs.size() - 1);
    CHECK(out.us.spec_exec_missing == 1);
    // The pass waited for nothing: the mark the thrower left was gone before it got there. A mark that stayed would
    // have cost it the limit, 2 ms, for a capture that will never come.
    CHECK(out.us.spec_await1_us < 1'000);
    CHECK(took < milliseconds{300});
    // and the node goes on: the next block (the nonces are on 2 now), with nothing failing, is run in full
    std::vector<silkworm::Transaction> next_txs;
    for (size_t k = 0; k < 12; ++k) {
        next_txs.push_back(make_tx(senders[k % senders.size()], 2 + k / senders.size(), acct(7600 + k)));
    }
    const auto next = rig.run(make_block(rig.header(rigs.number + 1), {}, next_txs, evmc::bytes32{}));
    CHECK(next.validation_error == "state root mismatch");
    CHECK(next.reuse_ready == next_txs.size());
}

TEST_CASE("BlockPipeline: --spec-race with the re-speculation plans on what has published, and the block is the one "
          "the full plan makes",
          "[node][spec][pipeline][race][respec]") {
    // The version map is built from the captures that have published when the serial pass is released. With the
    // race that can be fewer than the workers will publish: the runs the prediction starts for the missing ones
    // are wasted, never wrong -- every capture is checked against the serial state before it is used, whoever
    // made it and however late it came. Calls on a shared set of slots make the conflicts the prediction is for;
    // whatever the map knew, the block is the control's (the same re-speculation without the race), root and
    // witness and post-state alike.
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    rigs.add("respec_off", {.workers = 4, .reuse = 2, .respec = true, .read_probe = true});
    rigs.add("respec_race", {.workers = 4, .reuse = 2, .race = true, .respec = true,
                             .read_probe = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 8; ++i) senders.push_back(acct(200 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(acct(7));
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (auto& r : rigs.rigs) r->probe->read_delay_us.store(300);
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        // the contract, made by sender 0 in a block that has too few transactions to be speculated
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) {
            REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        }
        ++nonces[0];
        ++rigs.number;
    }
    std::mt19937_64 rng{11};
    std::set<uint8_t> set_slots;  // the slots that are 1 by now
    size_t predicted = 0, run = 0, held = 0;
    
    for (int blk = 0; blk < 8; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        const size_t n = 16 + rng() % 20;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % senders.size();
            const auto slot = static_cast<uint8_t>(1 + rng() % 12);
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1 << ": " << n << " calls");
            REQUIRE(outs.back().status == Status::kValid);
            if (k == 0) continue;  // plain: it finds the root, the others must make its block
            CHECK(outs[k].reuse_mismatch == 0);
            CHECK(outs[k].us.respec.mode == 1);  // the race did not put the re-speculation off
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK(rigs.rigs[k]->header(rigs.number + 1) == rigs.rigs[0]->header(rigs.number + 1));
        }
        ++rigs.number;
        predicted += outs[2].us.respec.predicted;
        run += outs[2].us.respec.run;
        held += outs[2].us.respec.held;
    }
    INFO("raced: predicted " << predicted << ", second captures made " << run << ", applied or verified " << held);
    CHECK(predicted > 0);  // the conflicts were real, and the race's plan saw some of them
    CHECK(held > 0);
}

TEST_CASE("BlockPipeline: --respec-late-sweep and --respec-claim-grace-us beside the race: the block is the one the "
          "flags off make, and their counters move",
          "[node][spec][pipeline][race][respec]") {
    // Both flags ride on the race (--respec-late-sweep stands down without it): the pass is released at the cap
    // while workers are still making their captures, the plan sweeps on what has published, and the sweep kept
    // going revisits the rest as they publish -- a transaction the pass has not passed is predicted and queued for
    // the second round, one it has passed puts its versions in the maps and queues nothing. The block is built so
    // that both ends of that are met: four senders, five calls each, every call one of the block's three fresh
    // slots -- so every call from the second of its chain on reads what a call of another chain, three earlier,
    // wrote over the parent's zero, and a prediction has a conflict to find wherever the captures are when it
    // looks (a slot stays at 1 once set, so the slots must be fresh every block for the stale reads to be there).
    // Each speculated call takes 1.2 ms (the held worker, the run probe), so the plan at the 4 ms release sees the
    // first two calls of every chain and the rest publish beside the pass -- while its cursor is still behind
    // them. Whatever the sweeps and the grace do, the block is the control's: root, witness, BAL and post-state
    // alike.
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    rigs.add("respec_race", {.workers = 4, .reuse = 2, .race = true, .respec = true, .read_probe = true});
    rigs.add("respec_race_late", {.workers = 4, .reuse = 2, .race = true, .respec = true, .respec_late_sweep = true,
                                  .read_probe = true});
    rigs.add("respec_race_grace", {.workers = 4, .reuse = 2, .race = true, .respec = true, .respec_threads = 1,
                                   .respec_wait_budget_us = 100'000, .respec_claim_grace_us = 30'000,
                                   .read_probe = true});
    rigs.add("respec_race_late_grace",
             {.workers = 4, .reuse = 2, .race = true, .respec = true, .respec_threads = 1,
              .respec_wait_budget_us = 100'000, .respec_late_sweep = true, .respec_claim_grace_us = 30'000,
              .read_probe = true});
    rigs.add("respec_late_norace", {.workers = 4, .reuse = 2, .respec = true, .respec_late_sweep = true,
                                    .read_probe = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(300 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(acct(7));
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (auto& r : rigs.rigs) {
        r->probe->read_delay_us.store(300);
        r->probe->run_delay_us.store(1'200);  // the held worker: every speculated call takes this long
    }
    // The grace rigs' rounds have ONE thread, and each of its runs takes 10 ms (the probe): the plan and the
    // late sweep queue far more jobs than it can hold -- a claim only when a run ends -- so the pass, which
    // steps faster than the thread runs wherever it walks, meets queued jobs nobody has claimed and gives them
    // the grace. The grace (30 ms, on a 100 ms block budget) is longer than a run: the thread's next claim --
    // its lowest ready queued job, the one the pass is at -- lands inside it, and the pass waits for the run
    // instead of executing the transaction. More or faster threads would claim every job before the pass
    // arrives, and the grace would never be given at all.
    for (const size_t k : {size_t{3}, size_t{4}}) {
        rigs.rigs[k]->hooks.respec_probe_for_test = [](uint32_t) {
            std::this_thread::sleep_for(std::chrono::microseconds(10'000));
        };
    }
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        // the contract, made by sender 0 in a block that has too few transactions to be speculated
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) {
            REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        }
        ++nonces[0];
        ++rigs.number;
    }
    const auto bal_of = [&](const Rig& r, uint64_t n) {
        auto rt = r.db->begin_read();
        REQUIRE(rt.has_value());
        const auto b = r.db->get_bal(*rt, n);
        return b ? *b : Bytes{};
    };
    std::set<uint8_t> set_slots;
    uint64_t late_txs = 0, late_queued = 0, late_us = 0, grace_n = 0, grace_claimed = 0;

    for (int blk = 0; blk < 8; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        // Four chains of five calls, the call at i on the sender i % 4 and one of the block's three fresh slots:
        // the call three earlier set that slot from another chain (the contract writes 1 over the parent's 0), so
        // the calls from the second of each chain on read stale zeros, and a prediction -- the plan's or the late
        // sweep's -- has the conflict to find wherever the captures are when it looks. The slots are fresh every
        // block (the block's number picks them): a slot stays at 1 once set, and a read of 1 agrees with every
        // later write of it -- the stale reads are what the conflict needs.
        const size_t n = 4 * senders.size();
        for (size_t i = 0; i < n; ++i) {
            const size_t s = i % senders.size();
            const auto slot = static_cast<uint8_t>(1 + (blk * 3 + static_cast<int>(i) % 3));
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1 << ": " << n << " calls");
            REQUIRE(outs.back().status == Status::kValid);
        }
        for (size_t k = 1; k < rigs.rigs.size(); ++k) {
            INFO("rig " << k << ", block " << rigs.number + 1);
            // The plain run's block, and byte-identical to the flags-off control: the block, its witness, its
            // BAL and its post-state.
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK(rigs.rigs[k]->header(rigs.number + 1) == rigs.rigs[0]->header(rigs.number + 1));
            CHECK(outs[k].state_root == outs[1].state_root);
            CHECK(outs[k].witness_bytes == outs[1].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[1]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->header(rigs.number + 1) == rigs.rigs[1]->header(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[1]->state(rigs.universe));
            CHECK(bal_of(*rigs.rigs[k], rigs.number + 1) == bal_of(*rigs.rigs[1], rigs.number + 1));
        }
        // The flags-off control: neither figure ever moves. Without the race the late sweep stands down (the
        // plan waits for every worker, so it has nothing to revisit, and the flag is told off for the block).
        CHECK(outs[1].us.respec.late_txs == 0);
        CHECK(outs[1].us.respec.late_queued == 0);
        CHECK(outs[1].us.respec.grace_n == 0);
        CHECK(outs[5].us.respec.late_txs == 0);
        CHECK(outs[5].us.respec.late_queued == 0);
        CHECK(outs[5].us.respec.late_us == 0);
        // The late sweep (rigs 2 and 4) and the grace (rigs 3 and 4) move, every one of them.
        for (const size_t k : {size_t{2}, size_t{3}, size_t{4}}) {
            late_txs += outs[k].us.respec.late_txs;
            late_queued += outs[k].us.respec.late_queued;
            late_us += outs[k].us.respec.late_us;
            grace_n += outs[k].us.respec.grace_n;
            grace_claimed += outs[k].us.respec.grace_claimed;
        }
        ++rigs.number;
    }
    INFO("late: predicted " << late_txs << ", queued " << late_queued << ", " << late_us << " us; grace " << grace_n
                            << " given, " << grace_claimed << " claimed");
    CHECK(late_txs > 0);  // the sweep kept going predicted captures the plan had left where they stood
    CHECK(late_queued > 0);  // ...and queued the ones the pass had not passed for the second round
    CHECK(late_us > 0);
    // The grace's own mechanic is the directed grace test's, and its wiring at the node is what the runs
    // without the sanitizer prove below. Under ThreadSanitizer the figures stay at zero, and that is the
    // scheduler's verdict, not the code's: there the pass is many transactions behind when a capture
    // publishes -- its own steps are as instrumented as the workers' runs -- so a thread's claim, which only
    // waits for the run it is on, always precedes the pass's arrival, and no queued job is ever one the grace
    // is given to. The late sweep's figures, which wait on no such race, move all the same.
#if !(defined(__SANITIZE_THREAD__) || (defined(__has_feature) && __has_feature(thread_sanitizer)))
    CHECK(grace_n > 0);      // the pass found queued jobs and gave their threads a moment
    CHECK(grace_claimed > 0);  // ...and a thread took one within it
#endif
}

TEST_CASE("BlockPipeline: --spec-race-reexec-max-gas: the pass waits for a monster a worker is running, and the block "
          "is the one the waiting pass makes",
          "[node][spec][pipeline][race]") {
    // One monster transaction, one light one per of three more senders: the monster's single-tx chain is claimed
    // first (ties by the first index) and its worker holds the mark ReuseTable::start left for as long as the
    // hook holds the transaction -- 40 ms, far past the race's own bounds (2 ms a transaction, 6 ms a block).
    // Without the cap (--spec-race-reexec-max-gas 0) the pass times out and executes the monster itself: the
    // worker runs it a second time beside it, and what the worker publishes behind is never read. With the cap
    // the pass waits the 40 ms out and applies the capture. With a cap a tenth of the monster, the safety cap
    // ends the wait and the pass does the transaction itself: the block is the control's all the same.
    Rigs rigs;
    rigs.add("reexec_off", {.workers = 4, .reuse = 2});
    rigs.add("reexec_bounded", {.workers = 4, .reuse = 2, .race = true,
                                .exec_start_cap_ms = 1});
    rigs.add("reexec_max", {.workers = 4, .reuse = 2, .race = true,
                            .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1});
    rigs.add("reexec_capped", {.workers = 4, .reuse = 2, .race = true,
                               .race_reexec_max_gas = 100'000, .race_run_cap_us = 10'000, .exec_start_cap_ms = 1});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(900 + i));
    senders.push_back(acct(7));
    rigs.universe = senders;
    rigs.fund(senders);
    for (auto& r : rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(40'000);
    }
    // Index 0 the monster (its hook holds it 40 ms); 1 to 3 transfers, run in well under a millisecond.
    std::vector<silkworm::Transaction> txs;
    txs.push_back(make_tx(senders[0], 0, acct(9500)));
    for (size_t k = 1; k < 4; ++k) txs.push_back(make_tx(senders[k], 0, acct(9500 + k)));
    const auto outs = rigs.run_valid({}, txs);
    // The control waited for the monster's whole run (the barrier holds it); the raced passes were released at
    // the cap, a millisecond in.
    INFO("control spec_wait " << outs[0].us.spec_wait << " us");
    CHECK(outs[0].us.spec_wait > 30'000);
    CHECK(outs[1].us.spec_wait < outs[0].us.spec_wait);
    // Today's bounds: the pass waited its 2 ms for the capture, missed, and ran the monster itself.
    CHECK(outs[1].us.spec_exec_missing == 1);
    CHECK(outs[1].us.spec_await1_us >= 1'500);
    CHECK(outs[1].us.spec_await1_us <= 6'000);
    CHECK(outs[1].us.spec_race_run_n == 0);
    // With the cap: the pass waited for the capture the worker went on to publish, and applied it.
    CHECK(outs[2].us.spec_race_run_n == 1);
    CHECK(outs[2].us.spec_race_run_us >= 30'000);
    CHECK(outs[2].us.spec_race_queued_n == 0);
    CHECK(outs[2].us.spec_race_fallback_n == 0);
    CHECK(outs[2].us.spec_race_run_caps == 0);
    CHECK(outs[2].us.spec_await1_us == 0);
    CHECK(outs[2].us.spec_exec_missing == 0);
    CHECK(outs[2].reuse_ready == txs.size());
    CHECK(outs[2].reuse_applied == txs.size());
    // With the safety cap below the monster: the wait was ended by the cap, the transaction done by the pass.
    CHECK(outs[3].us.spec_race_run_n == 1);
    CHECK(outs[3].us.spec_race_run_us >= 9'000);
    CHECK(outs[3].us.spec_race_run_us < 30'000);
    CHECK(outs[3].us.spec_race_run_caps == 1);
    CHECK(outs[3].us.spec_race_fallback_n == 1);
    CHECK(outs[3].us.spec_exec_missing == 1);
}

TEST_CASE("exec_cap_us_for: unset is unset, a fixed cap is fixed, choices are drawn evenly and by the number alone",
          "[node][spec][cap]") {
    BlockPipeline::Config c{};
    CHECK_FALSE(exec_cap_us_for(c, 7).has_value());
    c.exec_start_cap_us = 250;
    CHECK(exec_cap_us_for(c, 7) == 250u);
    c.exec_start_cap_us_choices = {0, 1000, 2000, 4000};
    size_t seen[4] = {0, 0, 0, 0};
    for (uint64_t n = 24'000'000; n < 24'002'000; ++n) {
        const auto v = exec_cap_us_for(c, n);
        REQUIRE(v.has_value());
        CHECK(v == exec_cap_us_for(c, n));
        ++seen[*v == 0 ? 0 : *v == 1000 ? 1 : *v == 2000 ? 2 : 3];
    }
    for (const size_t k : seen) {
        CHECK(k > 400);
        CHECK(k < 600);
    }
}

TEST_CASE("arm draws: the cap's coin is independent of the late sweep's, read memo's and code ref's; even, by the number alone",
          "[node][spec][cap][arms]") {
    BlockPipeline::Config c{};
    c.exec_start_cap_us_choices = {0, 1000, 2000, 4000};
    c.respec_late_sweep_random = true;
    constexpr size_t kBlocks = 100'000;  // 24 cells at +/-5%: 10k blocks leaves a ~5% chance that one cell falls outside
    size_t cell[4][2] = {}, memo_cell[4][2] = {}, ref_cell[4][2] = {};
    for (uint64_t n = 24'000'000; n < 24'000'000 + kBlocks; ++n) {
        const auto cap = exec_cap_us_for(c, n);
        REQUIRE(cap.has_value());
        const bool late = late_sweep_for(c, n);
        CHECK(late == late_sweep_for(c, n));
        const size_t k = *cap == 0 ? 0 : *cap == 1000 ? 1 : *cap == 2000 ? 2 : 3;
        ++cell[k][late ? 1 : 0];
        ++memo_cell[k][read_memo_arm(n) ? 1 : 0];
        ++ref_cell[k][loop_code_ref_arm(n) ? 1 : 0];
    }
    const auto check_grid = [&](const size_t (&grid)[4][2]) {
        for (const auto& row : grid) {
            for (const size_t k : row) {
                CHECK(k > kBlocks / 8 * 95 / 100);
                CHECK(k < kBlocks / 8 * 105 / 100);
            }
        }
    };
    check_grid(cell);
    check_grid(memo_cell);
    check_grid(ref_cell);
    // the flag alone, unless random
    c.respec_late_sweep_random = false;
    CHECK_FALSE(late_sweep_for(c, 5));
    c.respec_late_sweep = true;
    CHECK(late_sweep_for(c, 5));
    CHECK(late_sweep_for(c, 6));
    // the job gas's draw, by the number alone: even, and independent of the late sweep's
    c = BlockPipeline::Config{};
    c.respec_late_sweep_random = true;
    c.respec_job_gas_random = true;
    size_t cell_gas[2][2] = {};
    for (uint64_t n = 24'000'000; n < 24'000'000 + kBlocks; ++n) {
        const bool gas = job_gas_used_for(c, n);
        CHECK(gas == job_gas_used_for(c, n));
        ++cell_gas[late_sweep_for(c, n) ? 1 : 0][gas ? 1 : 0];
    }
    for (const auto& row : cell_gas) {
        for (const size_t k : row) {
            CHECK(k > kBlocks / 4 * 95 / 100);
            CHECK(k < kBlocks / 4 * 105 / 100);
        }
    }
    c.respec_job_gas_random = false;
    CHECK_FALSE(job_gas_used_for(c, 5));
    c.respec_job_gas_used = true;
    CHECK(job_gas_used_for(c, 5));
    CHECK(job_gas_used_for(c, 6));
    // the scan's draw, by a request counter: even
    size_t scanned = 0;
    for (uint64_t k = 0; k < kBlocks; ++k) scanned += payload_scan_arm(k) ? 1u : 0u;
    CHECK(scanned > kBlocks / 2 * 95 / 100);
    CHECK(scanned < kBlocks / 2 * 105 / 100);
}

TEST_CASE("io_width_for: unset is no cap, choices are drawn evenly and by the number alone", "[node][spec][io]") {
    BlockPipeline::Config c{};
    CHECK(io_width_for(c, 7) == 0u);
    c.io_width_choices = {32, 64};
    size_t cell[2][2] = {};  // the width x read-memo's coin: the two draws must be independent
    constexpr size_t kBlocks = 100'000;
    for (uint64_t n = 24'000'000; n < 24'000'000 + kBlocks; ++n) {
        const unsigned w = io_width_for(c, n);
        CHECK((w == 32 || w == 64));
        CHECK(w == io_width_for(c, n));
        ++cell[w == 32 ? 0 : 1][read_memo_arm(n) ? 1 : 0];
    }
    for (const auto& row : cell) {
        for (const size_t k : row) {
            CHECK(k > kBlocks / 4 * 95 / 100);
            CHECK(k < kBlocks / 4 * 105 / 100);
        }
    }
}

TEST_CASE("parse_knob: on and off as before, random only where allowed", "[node][arms]") {
    CHECK(parse_knob("on", false) == Knob::On);
    CHECK(parse_knob("off", false) == Knob::Off);
    CHECK(parse_knob("on", true) == Knob::On);
    CHECK(parse_knob("off", true) == Knob::Off);
    CHECK(parse_knob("random", true) == Knob::Random);
    CHECK_FALSE(parse_knob("random", false).has_value());
    CHECK_FALSE(parse_knob("", true).has_value());
    CHECK_FALSE(parse_knob("ON", true).has_value());
    CHECK_FALSE(parse_knob("1", true).has_value());
}

TEST_CASE("sweep_in_wait_arm: its own coin -- about half the blocks, independent of the other arms", "[node][arms]") {
    constexpr uint64_t kBlocks = 20'000;
    uint64_t ones = 0;
    for (uint64_t b = 1; b <= kBlocks; ++b) ones += sweep_in_wait_arm(b);
    CHECK(ones * 100 > kBlocks * 45);
    CHECK(ones * 100 < kBlocks * 55);
    struct Other {
        const char* name;
        bool (*arm)(uint64_t);
    };
    const Other others[] = {
        {"late_sweep", late_sweep_arm},
        {"plan_begin_early", plan_begin_early_arm},
        {"map3_async", map3_async_arm},
        {"fed_defer", fed_defer_arm},
        {"nocap_ahead", nocap_ahead_arm},
        {"walker_never", walker_never_arm},
    };
    for (const auto& o : others) {
        uint64_t agree = 0;
        for (uint64_t b = 1; b <= kBlocks; ++b) agree += sweep_in_wait_arm(b) == o.arm(b);
        INFO(o.name << ": agrees on " << agree << " of " << kBlocks);
        CHECK(agree * 100 > kBlocks * 45);
        CHECK(agree * 100 < kBlocks * 55);
    }
}

TEST_CASE("BlockPipeline: --respec-late-sweep random: each block's arm is drawn, shown on the line's outcome, and the "
          "block is the control's either way",
          "[node][spec][pipeline][race][respec][arms]") {
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    rigs.add("late_off", {.workers = 4, .reuse = 2, .race = true, .respec = true, .read_probe = true});
    rigs.add("late_on", {.workers = 4, .reuse = 2, .race = true, .respec = true, .respec_late_sweep = true,
                         .read_probe = true});
    rigs.add("late_random", {.workers = 4, .reuse = 2, .race = true, .respec = true,
                             .respec_late_sweep_random = true, .read_probe = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(500 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(acct(7));
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (auto& r : rigs.rigs) {
        r->probe->read_delay_us.store(300);
        r->probe->run_delay_us.store(1'200);
    }
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    std::mt19937_64 rng{23};
    std::set<uint8_t> set_slots;
    size_t arms_seen[2] = {0, 0};
    for (int blk = 0; blk < 12; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        for (size_t i = 0; i < 20; ++i) {
            const size_t s = i % senders.size();
            const auto slot = static_cast<uint8_t>(1 + rng() % 12);
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
        }
        // the field exists only under random, and is the block's hash draw
        CHECK_FALSE(outs[0].late_sweep_arm.has_value());
        CHECK_FALSE(outs[1].late_sweep_arm.has_value());
        CHECK_FALSE(outs[2].late_sweep_arm.has_value());
        REQUIRE(outs[3].late_sweep_arm.has_value());
        CHECK(*outs[3].late_sweep_arm == late_sweep_arm(rigs.number + 1));
        ++arms_seen[*outs[3].late_sweep_arm ? 1u : 0u];
        ++rigs.number;
    }
    CHECK(arms_seen[0] > 0);
    CHECK(arms_seen[1] > 0);
}

TEST_CASE("BlockPipeline: --exec-start-cap-us 0 releases the serial pass at once; every block is the control's",
          "[node][spec][pipeline][race][cap]") {
    CHECK_FALSE(BlockPipeline::Config{}.exec_start_cap_us.has_value());
    // One monster (its hook holds it 40 ms) and three light transactions. The default race cap holds the pass 4 ms
    // for the workers; --exec-start-cap-us 0 does not hold it at all. Respec rigs run the plan on what has published.
    Rigs rigs;
    rigs.add("cap_ctl", {.workers = 4, .reuse = 2, .race = true});
    rigs.add("cap_us0", {.workers = 4, .reuse = 2, .race = true, .exec_start_cap_us = 0});
    rigs.add("cap_us500", {.workers = 4, .reuse = 2, .race = true, .exec_start_cap_us = 500});
    rigs.add("cap_us4000", {.workers = 4, .reuse = 2, .race = true, .exec_start_cap_us = 4000});
    rigs.add("cap_us0_respec", {.workers = 4, .reuse = 2, .race = true, .exec_start_cap_us = 0, .respec = true});
    rigs.add("cap_us0_late", {.workers = 4, .reuse = 2, .race = true, .exec_start_cap_us = 0, .respec = true,
                              .respec_late_sweep = true});
    rigs.add("cap_off", {.workers = 4, .reuse = 2});
    rigs.add("cap_choices", {.workers = 4, .reuse = 2, .race = true,
                             .exec_start_cap_us_choices = {0, 500, 4000}});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(900 + i));
    senders.push_back(acct(7));
    rigs.universe = senders;
    rigs.fund(senders);
    for (auto& r : rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(40'000);
    }
    std::vector<silkworm::Transaction> txs;
    txs.push_back(make_tx(senders[0], 0, acct(9500)));
    for (size_t k = 1; k < 4; ++k) txs.push_back(make_tx(senders[k], 0, acct(9500 + k)));
    const auto outs = rigs.run_valid({}, txs);
    INFO("prewarm us: ctl " << outs[0].us.prewarm << ", cap0 " << outs[1].us.prewarm);
    CHECK(outs[0].us.prewarm >= 4'000);
    CHECK(outs[1].us.prewarm < 4'000);
    CHECK(outs[4].us.prewarm < 4'000);
    CHECK(outs[5].us.prewarm < 4'000);
    CHECK(outs[3].us.prewarm >= 4'000);
    // Released before the monster ran: the pass found it unfinished.
    CHECK(outs[1].spec_left > 0);
    // cap_us on the VALID line: only where a cap was asked for; a choice from the list, the one the block's number draws.
    CHECK_FALSE(outs[0].exec_cap_us.has_value());
    CHECK_FALSE(outs[6].exec_cap_us.has_value());
    CHECK(outs[1].exec_cap_us == 0u);
    CHECK(outs[2].exec_cap_us == 500u);
    const auto drawn = exec_cap_us_for(rigs.rigs[7]->pipe->config(), 3);
    REQUIRE(drawn.has_value());
    CHECK((*drawn == 0 || *drawn == 500 || *drawn == 4000));
    CHECK(outs[7].exec_cap_us == drawn);
    // A second block with a nonce chain per sender, run on the same rigs.
    std::vector<silkworm::Transaction> txs2;
    for (size_t k = 0; k < 4; ++k) {
        txs2.push_back(make_tx(senders[k], 1, acct(9600 + k)));
        txs2.push_back(make_tx(senders[k], 2, acct(9700 + k)));
    }
    (void)rigs.run_valid({}, txs2);
}

TEST_CASE("BlockPipeline: --io-width-choices caps the prefetch readers and the warming width per block; off is "
          "unchanged",
          "[node][spec][pipeline][io]") {
    // Four blocks, numbers 2..5: the draws from {2, 4} are 4, 4, 4, 2, so the width flips between blocks.
    Rigs rigs;
    RigOptions opts{.workers = 4, .reuse = 2, .prefetch_threads = 4};
    rigs.add("iow_off", opts);
    opts.io_width_choices = {2, 4};
    rigs.add("iow_on", opts);
    std::vector<unsigned> nt_seen;
    rigs.rigs[1]->hooks.prefetch_width_probe_for_test = [&nt_seen](unsigned n) { nt_seen.push_back(n); };
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(700 + i));  // four transactions: the speculative pass runs
    rigs.universe = senders;
    std::vector<BlockPipeline::Outcome> off_outs, on_outs;
    const auto take = [&](const std::vector<BlockPipeline::Outcome>& outs) {
        off_outs.push_back(outs[0]);
        on_outs.push_back(outs[1]);
    };
    std::vector<silkworm::Withdrawal> w;
    for (size_t i = 0; i < senders.size(); ++i) w.push_back({i, 1000 + i, senders[i], 100'000'000'000ull});
    (void)rigs.run_valid(w, {});  // block 2: the fund, no transactions: nothing warms, so not scored here
    nt_seen.clear();
    for (uint64_t k = 0; k < 3; ++k) {
        std::vector<silkworm::Transaction> txs;
        for (size_t s = 0; s < senders.size(); ++s) txs.push_back(make_tx(senders[s], k, acct(7600 + 10 * k + s)));
        take(rigs.run_valid({}, txs));  // blocks 3, 4, 5
    }
    BlockPipeline::Config exp{};
    exp.io_width_choices = {2, 4};
    CHECK(nt_seen.size() == on_outs.size());
    size_t drew[2] = {};  // how many blocks drew each width
    for (size_t i = 0; i < on_outs.size(); ++i) {
        const unsigned drew_w = io_width_for(exp, 3 + i);
        CHECK_FALSE(off_outs[i].io_w.has_value());
        REQUIRE(on_outs[i].io_w.has_value());
        CHECK(*on_outs[i].io_w == drew_w);
        CHECK(nt_seen[i] == std::min(4u, drew_w));   // the prefetch ran that many readers
        CHECK(on_outs[i].us.warm_width == drew_w);   // the warming's queue ran that width
        CHECK(off_outs[i].us.warm_width == 24);      // Config's default: every block, as before the flag
        ++drew[drew_w == 2 ? 0 : 1];
    }
    CHECK(drew[0] > 0);
    CHECK(drew[1] > 0);
}

TEST_CASE("BlockPipeline: --spec-race-reexec-max-gas: a worker that throws while the pass waits leaves it nothing "
          "to wait for, and the wait ends when it does",
          "[node][spec][pipeline][race][cancel]") {
    // The pass reaches a transaction whose mark a worker holds (kRunning), and waits -- with no limit but the
    // safety cap. The worker fails mid-transaction (the hook throws, after the hold): its exit unqueues the mark
    // (kNone), and that, not the cap, is what ends the pass's wait. A mark that outlived its worker would hold
    // the pass for the cap, 200 ms, on a transaction it could do at once.
    Rigs rigs;
    Rig& rig = rigs.add("reexec_throw", {.workers = 4, .reuse = 2, .race = true,
                                         .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(960 + i));
    auto funded = senders;
    funded.push_back(acct(7));
    rigs.universe = funded;
    rigs.fund(funded);
    // Four senders, three transactions each: twelve, the chains {k, k + 4, k + 8}, every one claimed in the
    // first wave, so that the pass finds every transaction but index 8 published. Index 8 is the third of
    // {0, 4, 8}.
    std::vector<silkworm::Transaction> txs;
    for (size_t k = 0; k < 12; ++k) txs.push_back(make_tx(senders[k % senders.size()], k / senders.size(), acct(9700 + k)));
    const auto parent = rig.header(rigs.number);
    const auto probe = rig.run(make_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(probe.validation_error == "state root mismatch");
    const auto block = make_block(parent, {}, txs, probe.state_root);
    rig.probe->slow_at.store(8);
    rig.probe->slow_us.store(30'000);
    rig.probe->throw_at.store(8);
    std::chrono::microseconds took{};
    const auto out = rig.run(block, &took);
    rig.probe->slow_at.store(SIZE_MAX);
    rig.probe->slow_us.store(0);
    rig.probe->throw_at.store(SIZE_MAX);
    REQUIRE(out.status == Status::kValid);
    CHECK(rig.probe->threw.load());
    // What the run must be, whatever the machine did to the workers' scheduling: every transaction either had a
    // capture that held (and was applied) or the serial pass executed it itself.
    CHECK(out.reuse_ready + out.us.spec_exec_missing == txs.size());
    CHECK(out.reuse_applied + out.us.spec_exec_missing == txs.size());
    // The wait's mechanism, where the run's premise held: the pass reached the held transaction with its
    // worker's mark up, and the only transaction it had to run itself is the held one. A loaded test run can
    // deny the premise -- the workers may not have been scheduled by the time the cap released the pass, and
    // the race's honest answer then is to execute everything itself (spec_exec_missing == 12 here) -- so the
    // premise is taken from the run's own figures, not assumed. The wait's DURATION is the hook's 30 ms hold,
    // not the code's, and is no assertion: what is asserted is that the pass waited (run_n), that what ended
    // it was the worker's exit -- the unqueue -- and never the 200 ms safety cap (run_caps; a mark that
    // outlived its worker would hold the pass for the cap and show there), and that the transaction was then
    // executed by the pass (fallback_n). A mark that never was -- cleared at start -- shows as run_n == 0
    // under this premise.
    if (out.us.spec_exec_missing == 1) {
        CHECK(out.us.spec_race_run_n == 1);
        CHECK(out.us.spec_race_run_caps == 0);
        CHECK(out.us.spec_race_fallback_n == 1);
        CHECK(out.us.spec_await1_us == 0);
    }
    CHECK(took < milliseconds{500});  // the safety cap is 200 ms; the block answers well inside it
    // and the node goes on: the next block (the nonces are on 3 now), with nothing failing, is run in full
    std::vector<silkworm::Transaction> next_txs;
    for (size_t k = 0; k < 12; ++k) {
        next_txs.push_back(make_tx(senders[k % senders.size()], 3 + k / senders.size(), acct(9800 + k)));
    }
    const auto next = rig.run(make_block(rig.header(rigs.number + 1), {}, next_txs, evmc::bytes32{}));
    CHECK(next.validation_error == "state root mismatch");
    // Every transaction again either had a capture or was the pass's own (a loaded run can leave one of the
    // twelve to the pass, which is not a difference the block could show: checked above, byte for byte).
    CHECK(next.reuse_ready + next.us.spec_exec_missing == next_txs.size());
}

TEST_CASE("BlockPipeline: --spec-race-reexec-max-gas: a heavy transaction nobody has begun is waited for until a "
          "worker takes it, a light one is done at once, and the block is the control's",
          "[node][spec][pipeline][race]") {
    // Four chains of three 60,000-gas transactions each outrank the single 150,000-gas one, so the four workers
    // claim the heavy chains in the first wave and the 150,000 one sits queued while the serial pass -- released
    // at a millisecond -- reaches it. At or above --spec-race-reexec-max-gas (100,000) it is waited for: the
    // worker that frees first takes it within the pass's bound, and the capture it makes is applied. Below it,
    // today's pass executes it at once -- and the worker's later capture is never read.
    Rigs rigs;
    rigs.add("queued_off", {.workers = 4, .reuse = 2});
    rigs.add("queued_bounded", {.workers = 4, .reuse = 2, .race = true,
                                .exec_start_cap_ms = 1});
    rigs.add("queued_max", {.workers = 4, .reuse = 2, .race = true,
                            .race_reexec_max_gas = 100'000, .race_wait_us = 20'000, .race_budget_us = 20'000,
                            .exec_start_cap_ms = 1});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 5; ++i) senders.push_back(acct(920 + i));
    senders.push_back(acct(7));
    rigs.universe = senders;
    rigs.fund(senders);
    for (auto& r : rigs.rigs) r->probe->run_delay_us.store(1'500);  // a worker's transaction, not the pass's
    std::vector<silkworm::Transaction> txs;
    txs.push_back(make_tx(senders[0], 0, acct(9500), 1, 150'000));  // heavy: queued for the pass
    for (size_t k = 1; k < 5; ++k) {
        for (uint64_t j = 0; j < 3; ++j) txs.push_back(make_tx(senders[k], j, acct(9500 + k), 1, 60'000));
    }
    const auto outs = rigs.run_valid({}, txs);
    // The raced passes were released at the cap, while the heavy transaction sat queued and the workers ran the
    // chains that outrank it; the control waited for all of them.
    INFO("control spec_wait " << outs[0].us.spec_wait << " us, raced " << outs[1].us.spec_wait);
    CHECK(outs[0].us.spec_wait > 4'000);
    CHECK(outs[1].us.spec_wait < outs[0].us.spec_wait);
    // Today's bounds: the queued transaction was the pass's to do at once, and much of what the chains ran
    // behind it with it (its 2 ms waits truncate on a chain that runs longer); its captures were never read.
    CHECK(outs[1].us.spec_race_queued_n == 0);
    CHECK(outs[1].us.spec_exec_missing >= 1);
    // With the cap: the pass waited for a worker to take it, then for the capture, and applied both.
    CHECK(outs[2].us.spec_race_queued_n == 1);
    CHECK(outs[2].us.spec_race_run_n == 1);
    CHECK(outs[2].us.spec_race_run_us > 0);
    CHECK(outs[2].us.spec_await1_us > 0);  // the wait for the worker to take it is the budgeted one
    CHECK(outs[2].us.spec_race_fallback_n == 0);
    CHECK(outs[2].us.spec_exec_missing == 0);
    CHECK(outs[2].reuse_ready == txs.size());
    CHECK(outs[2].reuse_applied == txs.size());
}

TEST_CASE("BlockPipeline: --spec-race-serial: the pass runs what a worker is making; whoever wins, the block is the "
          "control's, and the random arm is the block's draw",
          "[node][spec][pipeline][race][respec][srace][arms]") {
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    rigs.add("wait", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1, .exec_start_cap_ms = 1,
                      .read_probe = true});
    rigs.add("srace", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1, .exec_start_cap_ms = 1,
                       .read_probe = true, .race_serial = true});
    rigs.add("srace_respec", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1, .exec_start_cap_ms = 1,
                              .respec = true, .respec_late_sweep = true, .read_probe = true, .race_serial = true});
    rigs.add("srace_random", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1, .exec_start_cap_ms = 1,
                              .respec = true, .read_probe = true, .race_serial_random = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(600 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(acct(7));
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (auto& r : rigs.rigs) {
        r->probe->read_delay_us.store(300);
        r->probe->run_delay_us.store(1'200);
    }
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    std::mt19937_64 rng{29};
    std::set<uint8_t> set_slots;
    size_t arms_seen[2] = {0, 0};
    uint32_t raced = 0, ser = 0, wkr = 0;
    for (int blk = 0; blk < 12; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        for (size_t i = 0; i < 20; ++i) {
            const size_t s = i % senders.size();
            const auto slot = static_cast<uint8_t>(1 + rng() % 12);
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK_FALSE(outs[k].reuse_fallback);
        }
        // off: no figures; on: a race is won by one side
        CHECK_FALSE(outs[1].srace.has_value());
        CHECK_FALSE(outs[1].srace_arm.has_value());
        CHECK_FALSE(outs[2].srace_arm.has_value());
        for (size_t k : {size_t{2}, size_t{3}}) {
            REQUIRE(outs[k].srace.has_value());
            CHECK(outs[k].srace->ser + outs[k].srace->wkr + outs[k].srace->tie == outs[k].srace->n);
            CHECK(outs[k].us.spec_race_run_n == 0);  // nothing is waited for with no limit
            raced += outs[k].srace->n;
            ser += outs[k].srace->ser + outs[k].srace->tie;
            wkr += outs[k].srace->wkr;
        }
        REQUIRE(outs[4].srace_arm.has_value());
        CHECK(*outs[4].srace_arm == serial_race_arm(rigs.number + 1));
        CHECK(outs[4].srace.has_value() == *outs[4].srace_arm);
        ++arms_seen[*outs[4].srace_arm ? 1u : 0u];
        ++rigs.number;
    }
    INFO("raced " << raced << ", won by the pass " << ser << ", by the worker " << wkr);
    CHECK(raced > 0);
    CHECK(ser > 0);
    CHECK(arms_seen[0] > 0);
    CHECK(arms_seen[1] > 0);
}

TEST_CASE("BlockPipeline: --spec-race-serial: a monster a worker holds is run by the pass at once, the worker's run "
          "dropped, and the block is the control's",
          "[node][spec][pipeline][race][srace]") {
    Rigs rigs;
    rigs.add("reexec_off", {.workers = 4, .reuse = 2});
    rigs.add("reexec_max", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000,
                            .exec_start_cap_ms = 1});
    rigs.add("srace", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1,
                       .race_serial = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(950 + i));
    senders.push_back(acct(7));
    rigs.universe = senders;
    rigs.fund(senders);
    for (auto& r : rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(40'000);
    }
    std::vector<silkworm::Transaction> txs;
    txs.push_back(make_tx(senders[0], 0, acct(9600)));
    for (size_t k = 1; k < 4; ++k) txs.push_back(make_tx(senders[k], 0, acct(9600 + k)));
    const auto outs = rigs.run_valid({}, txs);
    CHECK(outs[1].us.spec_race_run_n == 1);
    CHECK(outs[1].us.spec_race_run_us >= 30'000);
    REQUIRE(outs[2].srace.has_value());
    CHECK(outs[2].srace->n == 1);
    CHECK(outs[2].srace->ser == 1);
    CHECK(outs[2].srace->wkr == 0);
    CHECK(outs[2].us.spec_race_run_n == 0);
    CHECK(outs[2].us.spec_exec_missing == 1);
    CHECK(outs[2].reuse_applied == txs.size() - 1);
}

TEST_CASE("BlockPipeline: --spec-race-serial: a worker that throws mid-chain while the pass races it stalls nothing, "
          "and the block is the control's",
          "[node][spec][pipeline][race][srace][cancel]") {
    Rigs rigs;
    rigs.add("control", {.workers = 4, .reuse = 2});
    rigs.add("srace_throw", {.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000,
                             .exec_start_cap_ms = 1, .race_serial = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(970 + i));
    auto funded = senders;
    funded.push_back(acct(7));
    rigs.universe = funded;
    rigs.fund(funded);
    // chains {k, k+4, k+8}; index 4 (mid-chain) is held 30 ms, then its hook throws
    for (auto& r : rigs.rigs) {
        r->probe->slow_at.store(4);
        r->probe->slow_us.store(30'000);
        r->probe->throw_at.store(4);
    }
    for (size_t blk = 0; blk < 2; ++blk) {
        std::vector<silkworm::Transaction> txs;
        for (size_t k = 0; k < 12; ++k) {
            txs.push_back(make_tx(senders[k % senders.size()], 3 * blk + k / senders.size(), acct(9900 + 12 * blk + k)));
        }
        const auto t0 = std::chrono::steady_clock::now();
        const auto outs = rigs.run_valid({}, txs);
        CHECK(std::chrono::steady_clock::now() - t0 < milliseconds{2000});
        REQUIRE(outs[1].srace.has_value());
        CHECK(outs[1].srace->ser + outs[1].srace->wkr + outs[1].srace->tie == outs[1].srace->n);
        CHECK(outs[1].us.spec_race_run_caps == 0);
        CHECK(outs[1].reuse_ready + outs[1].us.spec_exec_missing == txs.size());
        CHECK(outs[1].reuse_applied + outs[1].us.spec_exec_missing == txs.size());
        for (auto& r : rigs.rigs) CHECK(r->probe->threw.load());
    }
}

TEST_CASE("chain_warm_plan: later txs of heavy chains only, claimable and left out alike; the arm is even and its own",
          "[node][spec][warm]") {
    std::vector<silkworm::Transaction> txs;
    auto add = [&](uint64_t from, uint64_t gas) { txs.push_back(make_tx(acct(from), 0, acct(1), 1, gas)); };
    add(1, 21'000), add(1, 2'000'000), add(1, 2'000'000);       // 0-2 X: sum 4.021M: pos 1, 2
    add(2, 2'000'000), add(2, 500'000), add(2, 2'000'000);      // 3-5 Y: a later tx under the min
    add(3, 10'000'000);                                         // 6 Z: one tx
    add(4, 1'000'000), add(4, 1'000'000), add(4, 1'000'000);    // 7-9 W: sum under the chain's
    add(5, 20'000'000), add(5, 20'000'000);                     // 10-11 V: over the cap
    add(6, 2'000'000), add(6, 2'000'000), add(6, 2'000'000);    // 12-14 U: pos 1 has an authorization
    txs[13].authorizations.emplace_back();
    auto plan_of = [&](bool admit) {
        auto p = std::make_unique<SpecChains>(30'000'000, admit);
        for (size_t i = 0; i < txs.size(); ++i) p->add(i, *txs[i].sender(), txs[i].gas_limit);
        p->seal();
        return p;
    };
    const auto left = plan_of(false);
    // claim order Z U Y X W, then left-out V
    CHECK(chain_warm_plan(*left, txs, 1'000'000, 4'000'000) == std::vector<size_t>{14, 1, 2, 11});
    CHECK(chain_warm_plan(*left, txs, 0, 0) == std::vector<size_t>{14, 4, 5, 1, 2, 8, 9, 11});
    CHECK(chain_warm_plan(*left, txs, 2'000'001, 0) == std::vector<size_t>{11});  // only V's 20M later tx
    // admitted over the cap: V is charged the cap, first in claim order
    const auto admitted = plan_of(true);
    CHECK(chain_warm_plan(*admitted, txs, 1'000'000, 4'000'000) == std::vector<size_t>{11, 14, 1, 2});
    // the arm: even, by the number alone, independent of --overcap-chains'
    constexpr size_t kBlocks = 10'000;
    size_t cell[2][2] = {};
    for (uint64_t n = 24'000'000; n < 24'000'000 + kBlocks; ++n) {
        CHECK(chain_warm_arm(n) == chain_warm_arm(n));
        ++cell[overcap_chains_arm(n) ? 1 : 0][chain_warm_arm(n) ? 1 : 0];
    }
    for (const auto& row : cell) {
        for (const size_t k : row) {
            CHECK(k > kBlocks / 4 * 95 / 100);
            CHECK(k < kBlocks / 4 * 105 / 100);
        }
    }
}

namespace {

//! The pre-block values of `accounts` and of `contract`'s slots 1..12, as the database has them at the head.
struct PreState {
    std::map<evmc::address, std::optional<AccountRow>> accounts;
    std::map<uint8_t, std::optional<evmc::bytes32>> slots;
    evmc::address contract{};
};
PreState pre_state(const HostDb& db, const std::vector<evmc::address>& accounts, const evmc::address& contract) {
    PreState p;
    p.contract = contract;
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    for (const auto& a : accounts) p.accounts[a] = db.get_account(*rt, a);
    for (uint8_t s = 1; s <= 12; ++s) p.slots[s] = db.get_storage(*rt, contract, word(s));
    return p;
}

//! Every entry the flat cache answers for these keys equals the pre-block value: `checked` entries looked at, `bad` that differ.
void check_cache(FlatCache& cache, const PreState& p, std::atomic<uint64_t>& checked, std::atomic<uint64_t>& bad) {
    const auto r = cache.reader();
    for (const auto& [a, want] : p.accounts) {
        AccountRow row;
        switch (r.account(a, row)) {
            case FlatCache::Hit::kPresent: checked.fetch_add(1); if (!want || !(row == *want)) bad.fetch_add(1); break;
            case FlatCache::Hit::kAbsent: checked.fetch_add(1); if (want) bad.fetch_add(1); break;
            case FlatCache::Hit::kMiss: break;
        }
    }
    for (const auto& [s, want] : p.slots) {
        evmc::bytes32 v{};
        switch (r.storage(p.contract, word(s), v)) {
            case FlatCache::Hit::kPresent: checked.fetch_add(1); if (!want || v != *want) bad.fetch_add(1); break;
            case FlatCache::Hit::kAbsent: checked.fetch_add(1); if (want) bad.fetch_add(1); break;
            case FlatCache::Hit::kMiss: break;
        }
    }
}

}  // namespace

TEST_CASE("BlockPipeline: --chain-warm runs a heavy chain's later txs warm-only: nothing published, the cache holds only "
          "pre-block values, and the block is the one without it",
          "[node][spec][pipeline][warm][cache]") {
    // Four workers. X's four calls (60,000 declared each, 240,000 together) are the one qualifying chain; A and B send one
    // transfer each, so a task is idle from the start. Every real run waits 20 ms first; the warm-only runs do not, so they
    // run before X's worker reaches their txs. X's calls go in pairs on a fresh slot: the second reads what the first set,
    // which its warm run (pre-block state, nonce patched) does not see and writes itself, in its own state only.
    Rigs rigs;
    const RigOptions base{.workers = 4, .reuse = 2, .flat_cache_bytes = 8u << 20};
    rigs.add("warm_off", base);
    RigOptions on = base;
    on.chain_warm = true;
    rigs.add("warm_on", on);
    RigOptions rnd = base;
    rnd.chain_warm_random = true;
    rigs.add("warm_random", rnd);
    const evmc::address X = acct(1100), A = acct(1101), B = acct(1102);
    const evmc::address contract = silkworm::create_address(X, 0);
    rigs.universe = {X, A, B, acct(7), contract};
    rigs.fund({X, A, B});
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(X, 0)}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++rigs.number;
    }
    std::atomic<uint64_t> checked{0}, bad{0};
    for (auto& r : rigs.rigs) r->probe->run_delay_us.store(20'000);
    auto bal_of = [](Rig& r, uint64_t n) {
        auto rt = r.db->begin_read();
        REQUIRE(rt.has_value());
        return r.db->get_bal(*rt, n);
    };
    auto storage = [&](Rig& r) {
        const auto p = pre_state(*r.db, {}, contract);
        std::string s;
        for (const auto& [k, v] : p.slots) s += v ? silkworm::to_hex(ByteView{v->bytes, 32}) + ";" : "none;";
        return s;
    };
    uint64_t nonce = 1;
    size_t random_on = 0, random_off = 0;
    for (int round = 0; round < 6; ++round) {
        const auto s1 = static_cast<uint8_t>(1 + 2 * round), s2 = static_cast<uint8_t>(2 + 2 * round);
        const uint64_t fresh = 9700 + static_cast<uint64_t>(round) * 10;
        const std::vector<silkworm::Transaction> txs{
            call_tx(X, nonce, contract, s1),                         // 0: X pos 0, sets s1
            make_tx(A, static_cast<uint64_t>(round), acct(fresh)),   // 1
            call_tx(X, nonce + 1, contract, s1),                     // 2: X pos 1, reads s1 = 1 (warm run: 0)
            make_tx(B, static_cast<uint64_t>(round), acct(fresh + 1)),  // 3
            call_tx(X, nonce + 2, contract, s2),                     // 4: X pos 2
            call_tx(X, nonce + 3, contract, s2),                     // 5: X pos 3
        };
        const std::vector<uint64_t> used{kSetGas, 21'000, kRepeatGas, 21'000, kSetGas, kRepeatGas};
        nonce += 4;
        // Odd rounds: X's real worker fails at index 2, so 2, 4, 5 get no capture; a warm run that published one would show.
        const bool fail = round % 2 == 1;
        for (auto& r : rigs.rigs) r->probe->throw_at.store(fail ? 2 : SIZE_MAX);
        const PreState pre = pre_state(*rigs.rigs[0]->db, rigs.universe, contract);
        for (auto& r : rigs.rigs) {
            r->probe->on_warm_done = [&cache = r->pipe->flat_cache(), &pre, &checked, &bad](size_t) {
                check_cache(cache, pre, checked, bad);
            };
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (auto& r : rigs.rigs) outs.push_back(r->run(block));
        for (auto& r : rigs.rigs) r->probe->on_warm_done = nullptr;
        ++rigs.number;
        const uint64_t number = rigs.number;
        INFO("round " << round << ", block " << number);
        for (size_t k = 0; k < outs.size(); ++k) {
            INFO("rig " << k);
            REQUIRE(outs[k].status == Status::kValid);
            CHECK_FALSE(outs[k].reuse_fallback);
            // the capture table is the off rig's
            CHECK(outs[k].reuse_ready == outs[0].reuse_ready);
            CHECK(outs[k].reuse_valid == outs[0].reuse_valid);
            CHECK(outs[k].reuse_conflict == outs[0].reuse_conflict);
            CHECK(outs[k].reuse_applied == outs[0].reuse_applied);
            CHECK(outs[k].us.spec_exec_missing == outs[0].us.spec_exec_missing);
            CHECK(outs[k].reuse_ready == (fail ? 3u : 6u));
            // the block is the off rig's
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(number) == rigs.rigs[0]->witness(number));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK(storage(*rigs.rigs[k]) == storage(*rigs.rigs[0]));
            CHECK(rigs.rigs[k]->header(number) == rigs.rigs[0]->header(number));
            CHECK(bal_of(*rigs.rigs[k], number) == bal_of(*rigs.rigs[0], number));
        }
        const bool arm = chain_warm_arm(number);
        ++(arm ? random_on : random_off);
        CHECK_FALSE(outs[0].chain_warm_arm.has_value());
        CHECK(outs[0].us.chain_warm_txs == 0);
        CHECK(outs[1].chain_warm_arm == std::optional<bool>{true});
        CHECK(outs[2].chain_warm_arm == std::optional<bool>{arm});
        for (size_t k = 1; k < outs.size(); ++k) {
            INFO("rig " << k);
            const bool warm = k == 1 || arm;
            const auto& p = *rigs.rigs[k]->probe;
            CHECK(outs[k].us.chain_warm_txs == (warm ? 3u : 0u));
            if (warm) CHECK(outs[k].us.chain_warm_reads > 0);
            for (size_t i = 0; i < txs.size(); ++i) {
                INFO("tx " << i);
                const int want = warm && (i == 2 || i == 4 || i == 5) ? 1 : 0;
                CHECK(p.warm[i].load() == want);
                CHECK(p.warm_done[i].load() == want);
            }
            CHECK(p.warm_late.load() == 0);
        }
    }
    CHECK(random_on > 0);
    CHECK(random_off > 0);
    INFO(checked.load() << " cache entries checked");
    CHECK(checked.load() > 0);
    CHECK(bad.load() == 0);
}

TEST_CASE("BlockPipeline: --chain-warm: a block answered INVALID with warm-only runs in flight leaves none running and "
          "waits for none past the one in hand",
          "[node][spec][pipeline][warm][cancel]") {
    // Two workers: one takes X's eight transfers (60,000 declared each: seven warm jobs), the other A's one, then has no
    // chain left and takes the warm jobs one at a time, each held 30 ms before it runs. X's last real run is held 20 ms so
    // the barrier waits while the first warm run begins. No reuse (no published capture skips a job), no ancestor cache: the
    // run that executed the block answers it, with no second run.
    Rigs rigs;
    RigOptions o{.workers = 2, .reuse = 0, .witness = false, .ancestor_cache = false};
    o.chain_warm = true;
    rigs.add("warm_invalid", o);
    const evmc::address X = acct(1200), A = acct(1201);
    rigs.universe = {X, A};
    rigs.fund({X, A});
    Rig& rig = *rigs.rigs[0];
    rig.probe->warm_delay_us.store(30'000);
    rig.probe->slow_at.store(7);
    rig.probe->slow_us.store(20'000);
    std::vector<silkworm::Transaction> txs;
    for (uint64_t k = 0; k < 8; ++k) txs.push_back(make_tx(X, k, acct(9900 + k), 1, 60'000));
    txs.push_back(make_tx(A, 0, acct(9910)));
    auto sum = [](const auto& a) {
        int n = 0;
        for (const auto& v : a) n += v.load();
        return n;
    };
    // late: a wrong root, answered after the fold (the launcher's join stops the warm runs)
    const auto parent = rig.header(rigs.number);
    const auto wrong = rig.run(make_block(parent, {}, txs, evmc::bytes32{}));
    REQUIRE(wrong.status == Status::kInvalid);
    REQUIRE(wrong.validation_error == "state root mismatch");
    CHECK(rig.probe->warm_late.load() == 0);
    CHECK(sum(rig.probe->warm) >= 1);
    CHECK(sum(rig.probe->warm) < 7);
    CHECK(sum(rig.probe->warm_done) <= sum(rig.probe->warm));
    CHECK(wrong.us.chain_warm_txs == static_cast<uint32_t>(sum(rig.probe->warm_done)));
    // early: a header that lies about its gas, refused by the serial pass (the pass's destructor stops them)
    auto lying = make_block(parent, {}, txs, evmc::bytes32{});
    lying.header.gas_used = 1'000;
    const auto early = rig.run(lying);
    REQUIRE(early.status == Status::kInvalid);
    CHECK(rig.probe->warm_late.load() == 0);
    CHECK(sum(rig.probe->warm) < 7);
    // nothing left behind: the next block is valid
    rig.probe->warm_delay_us.store(0);
    rig.probe->slow_at.store(SIZE_MAX);
    const auto outs = rigs.run_valid({}, txs);
    CHECK(outs[0].us.chain_warm_txs <= 7);
    std::this_thread::sleep_for(milliseconds{50});
    CHECK(rig.probe->warm_late.load() == 0);
}

TEST_CASE("BlockPipeline: --chain-warm: the join stops the drains, so pf_join waits for no queued path past the one in hand, "
          "and the block is the same",
          "[node][spec][pipeline][warm][cancel]") {
    // Two workers: one runs X's eight transfers (seven warm jobs), the other A's one, then the warm jobs, then drains. Every
    // queued path takes kSlowUs, so a whole drain outlasts the serial pass. "cut" has a prefetch to warm what the drains
    // leave; "full" has none (prefetch_threads 1), so its drains finish inside pf_join.
    constexpr int kSlowUs = 5'000;
    Rigs rigs;
    RigOptions o;
    o.workers = 2;
    o.reuse = 0;
    o.ancestor_cache = false;
    o.chain_warm = true;
    rigs.add("cw_cut", o);
    o.prefetch_threads = 1;
    rigs.add("cw_full", o);
    const evmc::address X = acct(1300), A = acct(1301);
    rigs.universe = {X, A};
    rigs.fund({X, A});
    uint64_t nonce = 0;
    uint64_t cut_cw = 0, full_cw = 0, cut_left = 0;
    for (uint64_t blk = 0; blk < 3; ++blk) {
        std::vector<silkworm::Transaction> txs;
        for (uint64_t k = 0; k < 8; ++k) {
            rigs.universe.push_back(acct(9950 + 10 * blk + k));
            txs.push_back(make_tx(X, nonce++, rigs.universe.back(), 1, 60'000));
        }
        rigs.universe.push_back(acct(9990 + blk));
        txs.push_back(make_tx(A, blk, rigs.universe.back()));
        for (auto& r : rigs.rigs) r->probe->path_delay_us.store(kSlowUs);
        const auto outs = rigs.run_valid({}, txs);  // same root, witness and state on both
        const auto& cut = outs[0];
        const auto& full = outs[1];
        INFO("block " << rigs.number << ": cut pf_join " << cut.us.pf_join << " cw " << cut.us.pf_join_warm << " done "
                      << cut.us.warm_done << "/" << cut.us.warm_distinct << "; full pf_join " << full.us.pf_join << " cw "
                      << full.us.pf_join_warm << " done " << full.us.warm_done << "/" << full.us.warm_distinct);
        CHECK(cut.us.warm_distinct == full.us.warm_distinct);
        CHECK(full.us.warm_done == full.us.warm_distinct);  // no prefetch: nothing is cut
        CHECK(cut.us.pf_join_warm <= kSlowUs + 20'000);  // the path in hand, never the queue
        cut_cw += cut.us.pf_join_warm;
        full_cw += full.us.pf_join_warm;
        cut_left += cut.us.warm_distinct - cut.us.warm_done;
    }
    for (auto& r : rigs.rigs) r->probe->path_delay_us.store(0);
    INFO("pf_join_warm summed: cut " << cut_cw << " us, full " << full_cw << " us; paths cut " << cut_left);
    CHECK(cut_left > 0);
    CHECK(cut_cw * 4 < full_cw);
}

TEST_CASE("BlockPipeline: --chain-warm with --root-writes-only and --prefetch-skip-warmed: the prefetch skips what the cut "
          "drains warmed, and the read-only paths they left are warmed after the reply",
          "[node][spec][pipeline][warm][cancel][prefetch-skip]") {
    // X calls a contract on slot 50, set beforehand: each call reads the contract's account and the slot and writes neither
    // (the read-only class), and X's own account (written). Every queued path takes kSlowUs, so the join cuts the drains.
    constexpr int kSlowUs = 5'000;
    Rigs rigs;
    RigOptions o;
    o.workers = 2;
    o.reuse = 0;
    o.ancestor_cache = false;
    o.rwo = true;
    o.skip_warmed = true;
    rigs.add("cwr_off", o);
    o.chain_warm = true;
    Rig& cw = rigs.add("cwr_cut", o);
    const evmc::address X = acct(1400), A = acct(1401);
    const evmc::address contract = silkworm::create_address(X, 0);
    rigs.universe = {X, A, contract};
    rigs.fund({X, A});
    auto run_all = [&](const std::vector<silkworm::Transaction>& txs, const std::vector<uint64_t>& used) {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        cw.probe->late_drained.store(0);
        std::vector<BlockPipeline::Outcome> outs;
        for (auto& r : rigs.rigs) outs.push_back(r->run(block));
        ++rigs.number;
        for (size_t k = 0; k < outs.size(); ++k) {
            INFO("rig " << k << ", block " << rigs.number);
            REQUIRE(outs[k].status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number) == rigs.rigs[0]->witness(rigs.number));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK(outs[k].us.rwo_root_bad == 0);
        }
        return outs;
    };
    uint64_t nonce = 0;
    (void)run_all({create_tx(X, nonce)}, {kCreateGas});
    ++nonce;
    (void)run_all({call_tx(X, nonce, contract, 50)}, {kSetGas});
    ++nonce;
    uint64_t left = 0, skipped = 0, late = 0, ro_keys = 0;
    for (uint64_t blk = 0; blk < 3; ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        for (int k = 0; k < 8; ++k) {
            txs.push_back(call_tx(X, nonce++, contract, 50));
            used.push_back(kRepeatGas);
        }
        rigs.universe.push_back(acct(9970 + blk));
        txs.push_back(make_tx(A, blk, rigs.universe.back()));
        used.push_back(21'000);
        for (auto& r : rigs.rigs) r->probe->path_delay_us.store(kSlowUs);
        const auto outs = run_all(txs, used);
        const auto& c = outs[1];
        INFO("block " << rigs.number << ": done " << c.us.warm_done << "/" << c.us.warm_distinct << " (ro " << c.us.warm_ro_keys
                      << ") pf_skip " << c.us.pf_skip << " late " << cw.probe->late_drained.load() << " warm_late_keys "
                      << c.us.warm_late_keys);
        left += c.us.warm_distinct - c.us.warm_done;
        skipped += c.us.pf_skip;
        late += cw.probe->late_drained.load();
        ro_keys += c.us.warm_ro_keys;
        CHECK(cw.probe->late_drained.load() <= c.us.warm_distinct - c.us.warm_done);  // only paths the cut left
    }
    for (auto& r : rigs.rigs) r->probe->path_delay_us.store(0);
    INFO("left " << left << ", pf_skip " << skipped << ", late " << late << ", ro keys " << ro_keys);
    CHECK(ro_keys > 0);
    CHECK(left > 0);
    CHECK(skipped > 0);  // a cut drain no longer turns the skip off
    CHECK(late > 0);     // the read-only paths the cut left were warmed before the after-reply check
}

TEST_CASE("BlockPipeline: --pass-ahead: while the pass races a tx the walker runs the ones after it; the pass checks "
          "what it made, the block is the control's, and the random arm is the block's draw",
          "[node][spec][pipeline][race][respec][srace][pa][arms]") {
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    const RigOptions base{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1,
                          .respec = true, .respec_threads = 1, .respec_rounds = 3, .read_probe = true,
                          .race_serial = true};
    rigs.add("pa_off", base);
    RigOptions on = base;
    on.pass_ahead = true;
    rigs.add("pa_r3", on);
    on.respec_rounds = 2;
    rigs.add("pa_r2", on);
    RigOptions rnd = base;
    rnd.pass_ahead_random = true;
    rigs.add("pa_random", rnd);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(1300 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(contract);
    for (uint64_t b = 0; b < 10; ++b) rigs.universe.push_back(acct(9700 + b));
    rigs.fund(senders);
    for (size_t k = 1; k < rigs.rigs.size(); ++k) {
        rigs.rigs[k]->probe->slow_at.store(0);  // tx 0's worker holds: the pass races it
        rigs.rigs[k]->probe->slow_us.store(30'000);
        rigs.rigs[k]->hooks.pass_ahead_hold_us = 15'000;
    }
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    std::mt19937_64 rng{31};
    std::set<uint8_t> set_slots;
    size_t arms_seen[2] = {0, 0};
    uint32_t walks = 0, ran = 0, held = 0;
    // 10 blocks, then more (up to 40) until a walker capture was held: how far the walker gets is timing
    for (uint64_t blk = 0; blk < 40 && (blk < 10 || held == 0); ++blk) {
        // tx 0: a transfer nothing after it reads; then calls that read slots earlier calls of other senders set
        std::vector<silkworm::Transaction> txs{make_tx(senders[5], nonces[5]++, acct(9700 + blk))};
        std::vector<uint64_t> used{21'000};
        for (size_t i = 0; i < 20; ++i) {
            const size_t s = i % 5;
            const auto slot = static_cast<uint8_t>(1 + rng() % 8);
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(set_slots.insert(slot).second ? kSetGas : kRepeatGas);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK_FALSE(outs[k].reuse_fallback);
        }
        CHECK_FALSE(outs[1].pa.has_value());
        CHECK_FALSE(outs[1].pa_arm.has_value());
        CHECK_FALSE(outs[2].pa_arm.has_value());
        for (size_t k : {size_t{2}, size_t{3}}) {
            REQUIRE(outs[k].pa.has_value());
            const auto& a = *outs[k].pa;
            CHECK(a.held <= a.ran);  // the pass takes only what was published
            walks += a.walks;
            ran += a.ran;
            held += a.held;
        }
        REQUIRE(outs[4].pa_arm.has_value());
        CHECK(*outs[4].pa_arm == pass_ahead_arm(rigs.number + 1));
        CHECK(outs[4].pa.has_value() == *outs[4].pa_arm);
        ++arms_seen[*outs[4].pa_arm ? 1u : 0u];
        ++rigs.number;
    }
    INFO("walks " << walks << ", ran " << ran << ", held " << held);
    CHECK(walks > 0);
    CHECK(ran > 0);
    CHECK(held > 0);
    CHECK(arms_seen[0] > 0);
    CHECK(arms_seen[1] > 0);
}

namespace {

//! A counter: adds 1 to the slot its call data names (PUSH0 CALLDATALOAD DUP1 SLOAD PUSH1 1 ADD SWAP1 SSTORE STOP).
const Bytes kCounterRuntime{0x5f, 0x35, 0x80, 0x54, 0x60, 0x01, 0x01, 0x90, 0x55, 0x00};
silkworm::Transaction counter_create_tx(const evmc::address& from, uint64_t nonce) {
    silkworm::Transaction tx = create_tx(from, nonce);
    Bytes c{0x60, 0x0a, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x0a, 0x5f, 0xf3};
    c += kCounterRuntime;
    tx.set_data(std::move(c));
    return tx;
}
//! A call: 21,140 + the code (2 + 3 + 3 + 2,100 + 3 + 3 + 3) + the store: 20,000 from 0, else 2,900.
constexpr uint64_t kIncSetGas = 43'257;
constexpr uint64_t kIncGas = 26'157;

}  // namespace

TEST_CASE("BlockPipeline: --pass-ahead: a walker capture the raced tx makes wrong fails the pass's check; the pass "
          "executes the tx, feeds the map, and the block is the control's",
          "[node][spec][pipeline][race][respec][srace][pa]") {
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1,
                  .respec = true, .respec_threads = 1, .respec_rounds = 3, .read_probe = true, .race_serial = true,
                  .pass_ahead = true};
    rigs.add("pa_r3", on);
    on.respec_rounds = 2;
    rigs.add("pa_r2", on);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(1400 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (size_t k = 1; k < rigs.rigs.size(); ++k) {
        rigs.rigs[k]->probe->slow_at.store(0);  // tx 0's worker holds: the pass races it
        rigs.rigs[k]->probe->slow_us.store(30'000);
        rigs.rigs[k]->hooks.pass_ahead_hold_us = 15'000;
        // the respec rounds are slow: the walker, not they, runs the counter's txs on the map
        rigs.rigs[k]->hooks.respec_probe_for_test = [](uint32_t) {
            std::this_thread::sleep_for(std::chrono::microseconds(20'000));
        };
    }
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {counter_create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    std::map<uint8_t, uint64_t> count;
    uint32_t failed = 0, held = 0, ran = 0;
    // 4 blocks, then more (up to 30) until a walker capture failed: whether the walker runs first is timing
    for (uint64_t blk = 0; blk < 30 && (blk < 4 || failed == 0); ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        const auto inc = [&](size_t s, uint8_t slot) {
            txs.push_back(call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(count[slot]++ == 0 ? kIncSetGas : kIncGas);
        };
        // tx 0 (raced) and 1..3 count slot 1: the map lacks tx 0, so the walker's runs of 2 and 3 are one short
        for (size_t s = 0; s < 4; ++s) inc(s, 1);
        // a fresh slot counted twice: the walker's run of the second is right
        const auto fresh = static_cast<uint8_t>(10 + blk);
        inc(4, fresh);
        inc(5, fresh);
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK_FALSE(outs[k].reuse_fallback);
        }
        for (size_t k : {size_t{1}, size_t{2}}) {
            REQUIRE(outs[k].pa.has_value());
            const auto& a = *outs[k].pa;
            CHECK(a.held + a.failed <= a.ran);
            failed += a.failed;
            held += a.held;
            ran += a.ran;
        }
        ++rigs.number;
    }
    INFO("ran " << ran << ", held " << held << ", failed " << failed);
    CHECK(failed > 0);
}

namespace {

//! An increment of the counter's `slot` declaring 4 M gas: over the re-speculation's job gas, so a predicted one is
//! never queued (the planner's gas rule).
silkworm::Transaction heavy_inc_tx(const evmc::address& from, uint64_t nonce, const evmc::address& contract,
                                   uint8_t slot) {
    silkworm::Transaction tx = call_tx(from, nonce, contract, slot);
    tx.gas_limit = 4'000'000;
    return tx;
}

}  // namespace

TEST_CASE("BlockPipeline: --walker-never: the never-queued txs run on the walker from the plan on, any gas; the pass "
          "applies what holds, the block is the control's, and the random arm is the block's draw",
          "[node][spec][pipeline][race][respec][wn][arms]") {
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    const RigOptions base{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1,
                          .respec = true, .respec_threads = 1, .respec_rounds = 3, .read_probe = true};
    rigs.add("wn_off", base);
    RigOptions on = base;
    on.walker_never = true;
    rigs.add("wn_r3", on);
    on.respec_rounds = 2;
    rigs.add("wn_r2", on);
    RigOptions both = base;  // beside the pass-ahead walker, on the same slots
    both.walker_never = true;
    both.race_serial = true;
    both.pass_ahead = true;
    rigs.add("wn_pa", both);
    RigOptions rnd = base;
    rnd.walker_never_random = true;
    rigs.add("wn_random", rnd);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(1500 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (size_t k = 1; k < rigs.rigs.size(); ++k) rigs.rigs[k]->hooks.walker_never_hold_us = 15'000;
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {counter_create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    std::map<uint8_t, uint64_t> count;
    size_t arms_seen[2] = {0, 0};
    uint32_t ran = 0, held = 0;
    for (uint64_t blk = 0; blk < 30 && (blk < 10 || held == 0); ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        const auto inc = [&](size_t s, uint8_t slot, bool heavy) {
            txs.push_back(heavy ? heavy_inc_tx(senders[s], nonces[s]++, contract, slot)
                                : call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(count[slot]++ == 0 ? kIncSetGas : kIncGas);
        };
        // each pair: a light writer, then a heavy reader of its slot (predicted, never queued: over the job gas)
        for (size_t s = 0; s < 3; ++s) {
            const auto slot = static_cast<uint8_t>(1 + s);
            inc(2 * s, slot, false);
            inc(2 * s + 1, slot, true);
        }
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK_FALSE(outs[k].reuse_fallback);
        }
        CHECK_FALSE(outs[1].wn.has_value());
        CHECK_FALSE(outs[1].wn_arm.has_value());
        CHECK_FALSE(outs[2].wn_arm.has_value());
        for (size_t k : {size_t{2}, size_t{3}, size_t{4}}) {
            REQUIRE(outs[k].wn.has_value());
            const auto& w = *outs[k].wn;
            CHECK(w.held + w.failed <= w.run);  // the pass takes only what was published
            CHECK(w.gas <= silkworm::RespecRun::kNeverGasBudget + 4'000'000);
            ran += w.run;
            held += w.held;
        }
        REQUIRE(outs[5].wn_arm.has_value());
        CHECK(*outs[5].wn_arm == walker_never_arm(rigs.number + 1));
        CHECK(outs[5].wn.has_value() == *outs[5].wn_arm);
        ++arms_seen[*outs[5].wn_arm ? 1u : 0u];
        ++rigs.number;
    }
    INFO("ran " << ran << ", held " << held);
    CHECK(ran > 0);
    CHECK(held > 0);
    CHECK(arms_seen[0] > 0);
    CHECK(arms_seen[1] > 0);
}

TEST_CASE("BlockPipeline: --walker-never: a walker capture an earlier tx makes wrong fails the pass's check; the "
          "first capture's path follows, the pass executes the tx, and the block is the control's",
          "[node][spec][pipeline][race][respec][wn]") {
    Rigs rigs;
    rigs.add("plain", {.workers = 4, .reuse = 0, .read_probe = true});
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 100'000, .exec_start_cap_ms = 1,
                  .respec = true, .respec_threads = 1, .respec_rounds = 3, .read_probe = true, .walker_never = true};
    rigs.add("wn_r3", on);
    on.respec_rounds = 2;
    rigs.add("wn_r2", on);
    on.respec_rounds = 3;
    on.respec_late_sweep = true;  // tx 0's late capture moves the map under the walker
    rigs.add("wn_late", on);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(1600 + i));
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    rigs.universe = senders;
    rigs.universe.push_back(contract);
    rigs.fund(senders);
    for (size_t k = 1; k < rigs.rigs.size(); ++k) {
        rigs.rigs[k]->probe->slow_at.store(0);  // tx 0's capture is not in when the plan sweeps
        rigs.rigs[k]->probe->slow_us.store(30'000);
        rigs.rigs[k]->hooks.walker_never_hold_us = 15'000;
    }
    std::vector<uint64_t> nonces(senders.size(), 0);
    {
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto creation = [&](const evmc::bytes32& root) {
            return make_block_using(parent, {counter_create_tx(senders[0], nonces[0])}, {kCreateGas}, root);
        };
        const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
        ++nonces[0];
        ++rigs.number;
    }
    std::map<uint8_t, uint64_t> count;
    uint32_t failed = 0, held = 0, ran = 0, redo = 0;
    for (uint64_t blk = 0; blk < 30 && (blk < 4 || failed == 0); ++blk) {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        const auto inc = [&](size_t s, uint8_t slot, bool heavy) {
            txs.push_back(heavy ? heavy_inc_tx(senders[s], nonces[s]++, contract, slot)
                                : call_tx(senders[s], nonces[s]++, contract, slot));
            used.push_back(count[slot]++ == 0 ? kIncSetGas : kIncGas);
        };
        // tx 0 counts slot 1 but the map lacks it: the walker's runs of the heavy 2 and 3 are one short
        inc(0, 1, false);
        inc(1, 1, false);
        inc(2, 1, true);
        inc(3, 1, true);
        // a fresh slot: the walker's run of the heavy second is right
        const auto fresh = static_cast<uint8_t>(10 + blk);
        inc(4, fresh, false);
        inc(5, fresh, true);
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
        REQUIRE(probe.validation_error == "state root mismatch");
        const auto block = make_block_using(parent, txs, used, probe.state_root);
        std::vector<BlockPipeline::Outcome> outs;
        for (size_t k = 0; k < rigs.rigs.size(); ++k) {
            outs.push_back(rigs.rigs[k]->run(block));
            INFO("rig " << k << ", block " << rigs.number + 1);
            REQUIRE(outs.back().status == Status::kValid);
            CHECK(outs[k].state_root == outs[0].state_root);
            CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK_FALSE(outs[k].reuse_fallback);
        }
        for (size_t k : {size_t{1}, size_t{2}, size_t{3}}) {
            REQUIRE(outs[k].wn.has_value());
            const auto& w = *outs[k].wn;
            CHECK(w.held + w.failed <= w.run);
            failed += w.failed;
            held += w.held;
            ran += w.run;
            redo += w.redo;
        }
        ++rigs.number;
    }
    INFO("ran " << ran << ", held " << held << ", failed " << failed << ", redo " << redo);
    CHECK(failed > 0);  // redo is timing (the pass goes from a fed writer to its reader at once): only reported
}

namespace {

//! --warm-stream's heavy transaction: it sets slots s..s+n-1 to 1 (n = the call data's first word, s its second): n new
//! keys in one run, each written after it is read.
//! PUSH1 32 CALLDATALOAD DUP1 PUSH0 CALLDATALOAD ADD SWAP1 | 8: JUMPDEST DUP2 DUP2 LT ISZERO PUSH1 26 JUMPI PUSH1 1 DUP2
//! SSTORE PUSH1 1 ADD PUSH1 8 JUMP | 26: JUMPDEST STOP
const Bytes kLoopRuntime{0x60, 0x20, 0x35, 0x80, 0x5f, 0x35, 0x01, 0x90, 0x5b, 0x81, 0x81, 0x10, 0x15, 0x60,
                         0x1a, 0x57, 0x60, 0x01, 0x81, 0x55, 0x60, 0x01, 0x01, 0x60, 0x08, 0x56, 0x5b, 0x00};
silkworm::Transaction create_loop_tx(const evmc::address& from, uint64_t nonce) {
    silkworm::Transaction tx = make_tx(from, nonce, evmc::address{}, 0, 100'000);
    tx.to.reset();
    Bytes c{0x60, 0x1c, 0x60, 0x0a, 0x5f, 0x39, 0x60, 0x1c, 0x5f, 0xf3};
    c += kLoopRuntime;
    tx.set_data(std::move(c));
    return tx;
}
//! Shanghai: 21,000 + 32,000 + 16 or 4 a data byte + 2 an initcode word + 22 (constructor) + 200 a code byte.
uint64_t loop_create_gas() {
    uint64_t data = 0;
    for (const uint8_t b : create_loop_tx(evmc::address{}, 0).data) data += b != 0 ? 16 : 4;
    return 53'000 + data + 2 * 2 + 22 + 200 * kLoopRuntime.size();
}
Bytes loop_data(uint32_t n, uint32_t start) {
    Bytes d(64, 0);
    for (size_t b = 0; b < 4; ++b) {
        d[31 - b] = static_cast<uint8_t>(n >> (8 * b));
        d[63 - b] = static_cast<uint8_t>(start >> (8 * b));
    }
    return d;
}
silkworm::Transaction loop_tx(const evmc::address& from, uint64_t nonce, const evmc::address& contract, uint32_t n,
                              uint32_t start) {
    silkworm::Transaction tx = make_tx(from, nonce, contract, 0, 30'000 + 22'200ull * n);
    tx.set_data(loop_data(n, start));
    return tx;
}
//! 21,000 + data + 20 (prefix) + 22,149 a slot (cold SSTORE 0 -> 1: 22,100, + 49) + 27 (the last test, JUMPDEST, STOP).
uint64_t loop_gas(uint32_t n, uint32_t start) {
    uint64_t data = 0;
    for (const uint8_t b : loop_data(n, start)) data += b != 0 ? 16 : 4;
    return 21'000 + data + 20 + 22'149ull * n + 27;
}
evmc::bytes32 slot_key(uint32_t i) {
    evmc::bytes32 k{};
    for (int b = 0; b < 4; ++b) k.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
    return k;
}

//! Deploys the loop contract from senders[0] (nonce 0) on every rig; returns its address.
evmc::address deploy_loop(Rigs& rigs, const std::vector<evmc::address>& senders) {
    const evmc::address contract = silkworm::create_address(senders[0], 0);
    const auto parent = rigs.rigs[0]->header(rigs.number);
    const auto creation = [&](const evmc::bytes32& root) {
        return make_block_using(parent, {create_loop_tx(senders[0], 0)}, {loop_create_gas()}, root);
    };
    const auto probe = rigs.rigs[0]->run(creation(evmc::bytes32{}));
    REQUIRE(probe.validation_error == "state root mismatch");
    for (auto& r : rigs.rigs) REQUIRE(r->run(creation(probe.state_root)).status == Status::kValid);
    ++rigs.number;
    return contract;
}

//! The heavy call from senders[0] first, a transfer from each other sender after it; run on every rig, which must agree.
std::vector<BlockPipeline::Outcome> run_loop_block(Rigs& rigs, const std::vector<evmc::address>& senders,
                                                   std::vector<uint64_t>& nonces, const evmc::address& contract,
                                                   uint32_t n, uint32_t start,
                                                   const std::function<void()>& before = {}) {
    std::vector<silkworm::Transaction> txs{loop_tx(senders[0], nonces[0]++, contract, n, start)};
    std::vector<uint64_t> used{loop_gas(n, start)};
    for (size_t s = 1; s < senders.size(); ++s) {
        txs.push_back(make_tx(senders[s], nonces[s]++, acct(8800 + 16 * rigs.number + s)));
        used.push_back(21'000);
    }
    const auto parent = rigs.rigs[0]->header(rigs.number);
    const auto probe = rigs.rigs[0]->run(make_block_using(parent, txs, used, evmc::bytes32{}));
    REQUIRE(probe.validation_error == "state root mismatch");
    const auto block = make_block_using(parent, txs, used, probe.state_root);
    if (before) before();  // after the probe run (rig 0 ran the block once already)
    std::vector<BlockPipeline::Outcome> outs;
    for (size_t k = 0; k < rigs.rigs.size(); ++k) {
        outs.push_back(rigs.rigs[k]->run(block));
        INFO("rig " << k << ", block " << rigs.number + 1 << ": " << outs.back().validation_error);
        REQUIRE(outs.back().status == Status::kValid);
        CHECK_FALSE(outs.back().reuse_fallback);
        CHECK(outs[k].state_root == outs[0].state_root);
        CHECK(outs[k].witness_bytes == outs[0].witness_bytes);
        CHECK(rigs.rigs[k]->witness(rigs.number + 1) == rigs.rigs[0]->witness(rigs.number + 1));
        CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
    }
    ++rigs.number;
    return outs;
}

}  // namespace

TEST_CASE("BlockPipeline: --warm-stream publishes a long run's paths while it runs (off: after it), up to the cap; "
          "the blocks are the same",
          "[node][spec][pipeline][warmstream]") {
    Rigs rigs;
    rigs.add("ws_off", {.workers = 4, .reuse = 2, .read_probe = true, .base_gas_limit = 200'000'000});
    rigs.add("ws_on", {.workers = 4, .reuse = 2, .read_probe = true, .base_gas_limit = 200'000'000, .warm_stream = true});
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(870 + i));
    rigs.universe = senders;
    rigs.fund(senders);
    const evmc::address contract = deploy_loop(rigs, senders);
    rigs.universe.push_back(contract);
    std::vector<uint64_t> nonces(senders.size(), 0);
    nonces[0] = 1;
    constexpr uint32_t kSlots = 200;
    // Per rig: when the first path of the contract's storage was warmed, and when the run read its last slot.
    struct Seen {
        std::mutex mu;
        std::optional<std::chrono::steady_clock::time_point> first_warm, last_read;
    };
    std::vector<std::shared_ptr<Seen>> seen;
    const evmc::bytes32 owner = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{contract.bytes, 20}));
    for (auto& r : rigs.rigs) {
        auto s = seen.emplace_back(std::make_shared<Seen>());
        r->hooks.warm_probe_for_test = [s, owner](const auto& j) {
            if (j.first != owner) return;
            std::lock_guard lk{s->mu};
            if (!s->first_warm) s->first_warm = std::chrono::steady_clock::now();
        };
        r->hooks.spec_read_probe_for_test = [s, p = r->probe, contract](unsigned kind, const evmc::address& a,
                                                                         const evmc::bytes32& k) {
            p->read(kind, a, k);
            if (a != contract || (k != slot_key(kSlots - 1) && k != slot_key(1000 + kSlots - 1))) return;
            std::lock_guard lk{s->mu};
            s->last_read = std::chrono::steady_clock::now();
        };
        r->probe->read_delay_us.store(100);
    }
    for (int blk = 0; blk < 2; ++blk) {
        const auto outs = run_loop_block(rigs, senders, nonces, contract, kSlots, 1000u * static_cast<uint32_t>(blk), [&] {
            for (auto& s : seen) {
                std::lock_guard lk{s->mu};
                s->first_warm.reset();
                s->last_read.reset();
            }
        });
        INFO("block " << rigs.number);
        CHECK_FALSE(outs[0].ws.has_value());
        REQUIRE(outs[1].ws.has_value());
        const auto& ws = *outs[1].ws;
        INFO("pub " << ws.pub << " fl " << ws.fl << " cap " << ws.cap << " ring " << ws.ring);
        CHECK(ws.arm);
        CHECK(ws.fl >= 5);  // ~203 keys / 32
        CHECK(ws.pub >= 150);
        CHECK(ws.cap == 0);
        CHECK(ws.drop == 0);
        for (size_t k = 0; k < 2; ++k) {
            std::lock_guard lk{seen[k]->mu};
            REQUIRE(seen[k]->first_warm.has_value());
            REQUIRE(seen[k]->last_read.has_value());
            if (k == 0) CHECK(*seen[k]->first_warm > *seen[k]->last_read);  // published at the run's end
            else CHECK(*seen[k]->first_warm < *seen[k]->last_read);         // published inside it
        }
    }
    // Past 4096 paths a run streams no more (the rest at its end); no read delay, the run is long anyway.
    for (auto& r : rigs.rigs) r->probe->read_delay_us.store(0);
    const auto outs = run_loop_block(rigs, senders, nonces, contract, 4'200, 10'000);
    REQUIRE(outs[1].ws.has_value());
    CHECK(outs[1].ws->cap == 1);
    CHECK(outs[1].ws->pub >= 4'096);
    CHECK(outs[1].ws->pub < 4'096 + 64);
}

TEST_CASE("BlockPipeline: --warm-stream under --spec-race-serial: a raced run cancelled mid-publish, the pass's keys on "
          "the ring; the blocks are the control's and the random arm is the block's draw",
          "[node][spec][pipeline][race][srace][warmstream][arms]") {
    Rigs rigs;
    const RigOptions base{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1, .exec_start_cap_ms = 1,
                          .read_probe = true, .race_serial = true};
    rigs.add("srace", base);
    auto on = base;
    on.warm_stream = true;
    rigs.add("srace_ws", on);
    auto rnd = base;
    rnd.warm_stream_random = true;
    rigs.add("srace_ws_random", rnd);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(890 + i));
    rigs.universe = senders;
    rigs.fund(senders);
    const evmc::address contract = deploy_loop(rigs, senders);
    rigs.universe.push_back(contract);
    std::vector<uint64_t> nonces(senders.size(), 0);
    nonces[0] = 1;
    for (auto& r : rigs.rigs) r->probe->read_delay_us.store(10);
    uint64_t pub = 0, fl = 0, ring = 0, ser = 0;
    size_t arms_seen[2] = {0, 0};
    for (int blk = 0; blk < 10; ++blk) {
        const auto outs = run_loop_block(rigs, senders, nonces, contract, 300, 1000u * static_cast<uint32_t>(blk));
        INFO("block " << rigs.number);
        CHECK_FALSE(outs[0].ws.has_value());
        REQUIRE(outs[1].ws.has_value());
        CHECK(outs[1].ws->arm);
        CHECK(outs[1].ws->drop == 0);
        pub += outs[1].ws->pub;
        fl += outs[1].ws->fl;
        ring += outs[1].ws->ring;
        if (outs[1].srace) ser += outs[1].srace->ser;
        REQUIRE(outs[2].ws.has_value());
        CHECK(outs[2].ws->arm == warm_stream_arm(rigs.number));
        if (!outs[2].ws->arm) CHECK(outs[2].ws->pub + outs[2].ws->fl + outs[2].ws->ring == 0);
        ++arms_seen[outs[2].ws->arm ? 1u : 0u];
    }
    INFO("pub " << pub << ", flushes " << fl << ", ring " << ring << ", races the pass won " << ser);
    CHECK(ser > 0);
    CHECK(fl > 0);
    CHECK(pub > 0);
    CHECK(ring > 0);
    CHECK(arms_seen[0] > 0);
    CHECK(arms_seen[1] > 0);
}

TEST_CASE("BlockPipeline: --warm-stream: a raced run cancelled before its first in-run flush publishes its keys at the "
          "cancel; the late arm streams nothing; root-writes-only cuts the stream at the join; the blocks agree",
          "[node][spec][pipeline][race][srace][warmstream]") {
    Rigs rigs;
    const RigOptions base{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1, .exec_start_cap_ms = 1,
                          .read_probe = true, .race_serial = true};
    rigs.add("srace", base);
    auto on = base;
    on.warm_stream = true;
    rigs.add("srace_ws", on);
    auto late = on;
    late.warm_reads_late = true;
    rigs.add("srace_ws_late", late);
    std::vector<evmc::address> senders;
    for (uint64_t i = 0; i < 4; ++i) senders.push_back(acct(910 + i));
    rigs.universe = senders;
    rigs.fund(senders);
    const evmc::address contract = deploy_loop(rigs, senders);
    rigs.universe.push_back(contract);
    std::vector<uint64_t> nonces(senders.size(), 0);
    nonces[0] = 1;
    // 20 slots + 3 accounts < 32 keys: no in-run flush; a slow worker read makes the pass win the race.
    for (auto& r : rigs.rigs) r->probe->read_delay_us.store(1'000);
    uint64_t cancel_pub = 0, cancels = 0;
    for (int blk = 0; blk < 6; ++blk) {
        const auto outs = run_loop_block(rigs, senders, nonces, contract, 20, 1000u * static_cast<uint32_t>(blk));
        INFO("block " << rigs.number);
        REQUIRE(outs[1].ws.has_value());
        if (outs[1].srace) cancels += outs[1].srace->ser;
        cancel_pub += outs[1].ws->pub;
        CHECK(outs[1].ws->cap == 0);
        // late: drawn on, streams nothing (no worker stream, no ring)
        REQUIRE(outs[2].ws.has_value());
        CHECK(outs[2].ws->arm);
        CHECK(outs[2].ws->pub + outs[2].ws->fl + outs[2].ws->ring == 0);
    }
    INFO("cancels " << cancels << ", cancel-flush paths " << cancel_pub);
    CHECK(cancels > 0);
    CHECK(cancel_pub > 0);  // only the cancel publishes inside a run here
    // --root-writes-only (witness deferred: its own pair of rigs): the stream runs, the join cuts it, the blocks agree.
    Rigs r2;
    auto rwo = base;
    rwo.rwo = true;
    r2.add("srace_rwo", rwo);
    rwo.warm_stream = true;
    r2.add("srace_rwo_ws", rwo);
    r2.universe = senders;
    r2.fund(senders);
    const evmc::address c2 = deploy_loop(r2, senders);
    r2.universe.push_back(c2);
    std::vector<uint64_t> n2(senders.size(), 0);
    n2[0] = 1;
    uint64_t rwo_pub = 0;
    for (int blk = 0; blk < 3; ++blk) {
        const auto outs = run_loop_block(r2, senders, n2, c2, 300, 1000u * static_cast<uint32_t>(blk));
        REQUIRE(outs[1].ws.has_value());
        rwo_pub += outs[1].ws->pub;
    }
    CHECK(rwo_pub > 0);
}

TEST_CASE("StreamRing: a full ring drops and counts, wraps in order, and a parked consumer is woken",
          "[node][spec][warmstream]") {
    bool open = false;
    StreamRing ring{&open};
    const evmc::address a = acct(4242);
    StreamRing::Key k;
    ring.on_key(a, nullptr);
    CHECK_FALSE(ring.pop(k));  // closed: nothing pushed
    open = true;
    for (uint32_t i = 0; i < StreamRing::kCap + 5; ++i) {
        const evmc::bytes32 s = slot_key(i);
        ring.on_key(a, &s);
    }
    CHECK(ring.dropped() == 5);
    for (uint32_t i = 0; i < 100; ++i) {
        REQUIRE(ring.pop(k));
        CHECK(k.slot);
        CHECK(k.s == slot_key(i));
    }
    for (uint32_t i = 0; i < 100; ++i) {  // wraps past the end of the buffer
        const evmc::bytes32 s = slot_key(100'000 + i);
        ring.on_key(a, &s);
    }
    CHECK(ring.dropped() == 5);
    for (uint32_t i = 100; i < StreamRing::kCap; ++i) {
        REQUIRE(ring.pop(k));
        CHECK(k.s == slot_key(i));
    }
    for (uint32_t i = 0; i < 100; ++i) {
        REQUIRE(ring.pop(k));
        CHECK(k.s == slot_key(100'000 + i));
    }
    CHECK_FALSE(ring.pop(k));
    // Two threads: every key arrives once, in order; the consumer parks with a long backstop, so the wake-ups do the work.
    constexpr uint32_t kN = 50'000;
    std::atomic<bool> done{false};
    uint64_t got = 0, out_of_order = 0;
    std::thread consumer{[&] {
        uint32_t next = 0;
        StreamRing::Key c;
        for (;;) {
            const bool last = done.load(std::memory_order_acquire);
            bool any = false;
            while (ring.pop(c)) {
                any = true;
                if (c.s != slot_key(next)) ++out_of_order;
                ++next;
                ++got;
            }
            if (!any && last) return;
            if (!any) ring.park(std::chrono::microseconds{200'000});
        }
    }};
    for (uint32_t i = 0; i < kN; ++i) {
        const evmc::bytes32 s = slot_key(i);
        while (true) {
            const uint64_t d0 = ring.dropped();
            ring.on_key(a, &s);
            if (ring.dropped() == d0) break;
            std::this_thread::yield();  // full: the test retries (the node drops)
        }
    }
    const uint64_t dropped_at_end = ring.dropped();
    done.store(true, std::memory_order_release);
    ring.wake();
    consumer.join();
    CHECK(got == kN);
    CHECK(out_of_order == 0);
    CHECK(dropped_at_end >= 5);
}

namespace {

//! PUSH0 CALLDATALOAD SLOAD POP STOP: reads the slot its calldata names.
const Bytes kLeafRuntime{0x5f, 0x35, 0x54, 0x50, 0x00};

//! `n` rounds of { CALL leaf(i); STATICCALL leaf(i); DELEGATECALL leaf(i); CALL 0x1000 + i with 1 wei }, then INVALID
//! (or out of gas before it): the transaction uses its whole gas limit and changes nothing.
Bytes fan_runtime(const evmc::address& leaf, uint8_t n) {
    Bytes c{0x60, n, 0x5b, 0x80, 0x5f, 0x52};
    c += Bytes{0x5f, 0x5f, 0x60, 0x20, 0x5f, 0x5f, 0x73};
    c.append(leaf.bytes, 20);
    c += Bytes{0x5a, 0xf1, 0x50};
    c += Bytes{0x5f, 0x5f, 0x60, 0x20, 0x5f, 0x73};
    c.append(leaf.bytes, 20);
    c += Bytes{0x5a, 0xfa, 0x50};
    c += Bytes{0x5f, 0x5f, 0x60, 0x20, 0x5f, 0x73};
    c.append(leaf.bytes, 20);
    c += Bytes{0x5a, 0xf4, 0x50};
    c += Bytes{0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0x01, 0x85, 0x61, 0x10, 0x00, 0x01, 0x5a, 0xf1, 0x50};
    c += Bytes{0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x02, 0x57, 0xfe};
    return c;
}

//! No calldata: slot 0 = 7 (43,123 gas the first time). With calldata: slot 1 = slot 0 (45,240 gas when slot 0 is 7
//! and slot 1 was 0; 25,340 when slot 1 is 7 already; other figures when slot 0 reads 0).
//! PUSH0 CALLDATALOAD PUSH1 10 JUMPI | PUSH1 7 PUSH0 SSTORE STOP | JUMPDEST PUSH0 SLOAD PUSH1 1 SSTORE STOP
const Bytes kKvRuntime{0x5f, 0x35, 0x60, 0x0a, 0x57, 0x60, 0x07, 0x5f, 0x55, 0x00, 0x5b, 0x5f, 0x54, 0x60, 0x01, 0x55, 0x00};
constexpr uint64_t kKvSetGas = 43'123, kKvCopyGas = 45'240, kKvCopyAgainGas = 25'340;

//! No calldata: slot 0 = 7 (kKvSetGas). With calldata: slot 0 non-zero -> STOP (23,151 gas); zero -> KECCAK256 of
//! 4 KiB in a loop until the gas is gone, ~0.1 s with an abort point in every turn (only a walk sees that: it reads
//! the pre-block 0 while the pass reads an earlier tx's 7).
//! PUSH0 CALLDATALOAD PUSH1 10 JUMPI | PUSH1 7 PUSH0 SSTORE STOP | JUMPDEST PUSH0 SLOAD PUSH1 26 JUMPI |
//! JUMPDEST PUSH2 0x1000 PUSH0 KECCAK256 POP PUSH1 16 JUMP | JUMPDEST STOP
const Bytes kGateRuntime{0x5f, 0x35, 0x60, 0x0a, 0x57, 0x60, 0x07, 0x5f, 0x55, 0x00, 0x5b, 0x5f, 0x54, 0x60,
                         0x1a, 0x57, 0x5b, 0x61, 0x10, 0x00, 0x5f, 0x20, 0x50, 0x60, 0x10, 0x56, 0x5b, 0x00};
constexpr uint64_t kGateReadGas = 23'151;

//! CALL leaf() with a 32-byte answer; a non-zero answer (only a skipped call's placeholder: the leaf returns nothing)
//! loops with no storage, call, keccak or log instruction until the gas is gone; else INVALID. Either way the whole
//! gas limit is used.
Bytes spin_runtime(const evmc::address& leaf) {
    Bytes c{0x60, 0x20, 0x5f, 0x5f, 0x5f, 0x5f, 0x73};
    c.append(leaf.bytes, 20);
    c += Bytes{0x5a, 0xf1, 0x50, 0x5f, 0x51, 0x60, 0x24, 0x57, 0xfe, 0x5b, 0x60, 0x24, 0x56};
    return c;
}

//! PUSH1 len PUSH1 10 PUSH0 CODECOPY PUSH1 len PUSH0 RETURN, then the runtime; and the gas its CREATE uses.
std::pair<Bytes, uint64_t> deploy_of(const Bytes& runtime) {
    const auto len = static_cast<uint8_t>(runtime.size());
    Bytes init{0x60, len, 0x60, 0x0a, 0x5f, 0x39, 0x60, len, 0x5f, 0xf3};
    init += runtime;
    uint64_t gas = 53'000;
    for (const uint8_t b : init) gas += b == 0 ? 4 : 16;
    const uint64_t words = (runtime.size() + 31) / 32;
    gas += 2 * ((init.size() + 31) / 32);        // EIP-3860
    gas += 3 + 3 + 2 + (3 + 6 * words) + 3 + 2;  // CODECOPY: 3 a word copied + 3 a word of new memory
    gas += 200 * runtime.size();
    return {init, gas};
}

struct FanRig {
    Rigs rigs;
    std::vector<evmc::address> senders;
    std::vector<uint64_t> nonces;
    evmc::address leaf, fan, kv, spin, fan8, gate;
    static constexpr uint8_t kSmallRounds = 8;  //!< fan8: 24 calls, under the default wide-at
    static constexpr uint8_t kRounds = 48;
    static constexpr uint64_t kFanGas = 1'000'000;
    static constexpr uint64_t kSpinGas = 16'000'000;  // under the transaction gas cap (2^24)
    //! The root, and per round the CALL to the leaf, the DELEGATECALL and the value CALL.
    static constexpr uint32_t kJobs = 1 + 3 * kRounds;

    //! A block of `txs` (their gas used and success given) with the root rig 0 computes for it.
    silkworm::Block build(const std::vector<silkworm::Transaction>& txs, const std::vector<uint64_t>& used,
                          const std::vector<bool>& ok) {
        auto make = [&](const silkworm::BlockHeader& parent, const evmc::bytes32& root) {
            silkworm::Block b = make_block_using(parent, txs, used, root);
            std::vector<silkworm::Receipt> receipts;
            uint64_t cumulative = 0;
            for (size_t i = 0; i < txs.size(); ++i) {
                cumulative += used[i];
                silkworm::Receipt r;
                r.type = b.transactions[i].type;
                r.success = ok[i];
                r.cumulative_gas_used = cumulative;
                receipts.push_back(r);
            }
            static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
            b.header.receipts_root = silkworm::trie::root_hash(receipts, kEncoder);
            return b;
        };
        const auto parent = rigs.rigs[0]->header(rigs.number);
        const auto probe = rigs.rigs[0]->run(make(parent, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.validation_error == "state root mismatch");
        return make(parent, probe.state_root);
    }

    //! Every rig after `block` (rigs.number counted already) against rig 0.
    void same_as_control() {
        for (size_t k = 1; k < rigs.rigs.size(); ++k) {
            INFO("rig " << k << ", block " << rigs.number);
            CHECK(rigs.rigs[k]->witness(rigs.number) == rigs.rigs[0]->witness(rigs.number));
            CHECK(rigs.rigs[k]->state(rigs.universe) == rigs.rigs[0]->state(rigs.universe));
            CHECK(rigs.rigs[k]->header(rigs.number) == rigs.rigs[0]->header(rigs.number));
        }
    }

    //! build()'s block run on every rig: VALID everywhere, and the control's.
    std::vector<BlockPipeline::Outcome> run(const std::vector<silkworm::Transaction>& txs, const std::vector<uint64_t>& used,
                                            const std::vector<bool>& ok) {
        const auto block = build(txs, used, ok);
        std::vector<BlockPipeline::Outcome> outs;
        for (auto& r : rigs.rigs) outs.push_back(r->run(block));
        ++rigs.number;
        for (size_t k = 0; k < outs.size(); ++k) {
            INFO("rig " << k << ", block " << rigs.number << ": " << outs[k].validation_error);
            REQUIRE(outs[k].status == Status::kValid);
            CHECK_FALSE(outs[k].reuse_fallback);
            CHECK(outs[k].state_root == outs[0].state_root);
        }
        same_as_control();
        return outs;
    }

    //! Funds the senders and deploys the leaf (sender 0), the fan (1), the kv (3), the spin (4), the fan8 (5), the gate (2).
    void deploy() {
        for (uint64_t i = 0; i < 6; ++i) senders.push_back(acct(1200 + i));
        nonces.assign(senders.size(), 0);
        leaf = silkworm::create_address(senders[0], 0);
        fan = silkworm::create_address(senders[1], 0);
        kv = silkworm::create_address(senders[3], 0);
        spin = silkworm::create_address(senders[4], 0);
        fan8 = silkworm::create_address(senders[5], 0);
        gate = silkworm::create_address(senders[2], 0);
        rigs.universe = senders;
        for (const auto& a : {leaf, fan, kv, spin, fan8, gate}) rigs.universe.push_back(a);
        rigs.fund(senders);
        const auto [leaf_init, leaf_gas] = deploy_of(kLeafRuntime);
        const auto [fan_init, fan_gas] = deploy_of(fan_runtime(leaf, kRounds));
        auto create = [&](size_t s, const Bytes& init) {
            silkworm::Transaction tx = make_tx(senders[s], nonces[s]++, evmc::address{}, 0, 200'000);
            tx.to.reset();
            tx.set_data(init);
            return tx;
        };
        const auto [kv_init, kv_gas] = deploy_of(kKvRuntime);
        const auto [spin_init, spin_gas] = deploy_of(spin_runtime(leaf));
        const auto [fan8_init, fan8_gas] = deploy_of(fan_runtime(leaf, kSmallRounds));
        const auto [gate_init, gate_gas] = deploy_of(kGateRuntime);
        (void)run({create(0, leaf_init), create(1, fan_init), create(3, kv_init), create(4, spin_init),
                   create(5, fan8_init), create(2, gate_init)},
                  {leaf_gas, fan_gas, kv_gas, spin_gas, fan8_gas, gate_gas}, {true, true, true, true, true, true});
    }

    struct Txs {
        std::vector<silkworm::Transaction> txs;
        std::vector<uint64_t> used;
        std::vector<bool> ok;
        void push(silkworm::Transaction tx, uint64_t gas, bool success) {
            txs.push_back(std::move(tx));
            used.push_back(gas);
            ok.push_back(success);
        }
    };

    //! Sender `s` calls `to` with one byte of calldata (or none) and `gas_limit`.
    silkworm::Transaction call(size_t s, const evmc::address& to, uint64_t value, uint64_t gas_limit, bool data = true) {
        silkworm::Transaction tx = make_tx(senders[s], nonces[s]++, to, value, gas_limit);
        if (data) tx.set_data(Bytes{0x01});
        return tx;
    }

    //! A transfer of 1 wei by each of `from`.
    void transfers(Txs& b, std::initializer_list<size_t> from) {
        for (const size_t s : from) b.push(make_tx(senders[s], nonces[s]++, acct(9700 + s)), 21'000, true);
    }

    //! `first` (sender 2's call of a contract that uses its whole gas limit) and three transfers.
    Txs whole_gas_block(const evmc::address& to, uint64_t value, uint64_t gas_limit) {
        Txs b;
        b.push(call(2, to, value, gas_limit), gas_limit, false);
        transfers(b, {3, 4, 5});
        return b;
    }

    //! The fan call first (the worker that takes it is held, so the pass races it), then three transfers.
    std::vector<BlockPipeline::Outcome> fan_block() {
        const Txs b = whole_gas_block(fan, 100, kFanGas);
        return run(b.txs, b.used, b.ok);
    }
};

}  // namespace

TEST_CASE("BlockPipeline: --nocap-ahead: a transaction the pass runs with no capture is walked ahead, one job per call "
          "frame (value calls too), static calls in place; nothing is published and the block is the control's",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    const RigOptions base{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1'000'000,
                          .exec_start_cap_ms = 1, .race_serial = true};
    RigOptions on = base;
    on.nocap_ahead = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("srace", base);
    f.rigs.add("ahead", on);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(60'000);
        r->hooks.nocap_ahead_hold_us = 30'000;
    }
    for (size_t blk = 0; blk < 3; ++blk) {
        const auto outs = f.fan_block();
        REQUIRE(outs[2].srace.has_value());
        CHECK(outs[2].srace->ser == 1);
        CHECK_FALSE(outs[0].nocap_ahead_arm.has_value());
        CHECK_FALSE(outs[1].nocap_ahead_arm.has_value());
        CHECK(outs[1].us.nocap_ahead_jobs == 0);
        REQUIRE(outs[2].nocap_ahead_arm.has_value());
        CHECK(*outs[2].nocap_ahead_arm);
        CHECK(outs[2].us.nocap_ahead_txs == 1);
        CHECK(outs[2].us.nocap_ahead_early == 1);  // a worker held it at the pass's start
        CHECK(outs[2].us.nocap_ahead_jobs == FanRig::kJobs);  // no STATICCALL
        CHECK(outs[2].us.nocap_ahead_wide == 1);  // a loop of calls: every worker
        CHECK(outs[2].us.nocap_ahead_cut == 0);
        CHECK(outs[2].us.nocap_ahead_drop == 0);
        CHECK(outs[2].us.nocap_ahead_reads > 0);
        CHECK(outs[2].reuse_applied == outs[1].reuse_applied);
        CHECK(outs[2].us.spec_exec_missing == outs[1].us.spec_exec_missing);
    }
}

TEST_CASE("BlockPipeline: --nocap-ahead random: the arm is the block number's draw; a block answered INVALID with a walk "
          "in flight leaves no job running, and the next block is the control's",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    RigOptions rnd{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1'000'000, .exec_start_cap_ms = 1,
                   .race_serial = true};
    RigOptions always = rnd;
    always.nocap_ahead = true;
    rnd.nocap_ahead_random = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("random", rnd);
    f.rigs.add("on", always);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(20'000);
    }
    f.rigs.rigs[2]->hooks.nocap_ahead_hold_us = 20'000;  // its walks finish
    unsigned on = 0, off = 0;
    for (size_t blk = 0; blk < 12; ++blk) {
        if (blk == 5) {  // wrong root: answered INVALID after the pass, nothing kept
            silkworm::Transaction call = make_tx(f.senders[2], f.nonces[2], f.fan, 100, FanRig::kFanGas);
            call.set_data(Bytes{0x01});
            std::vector<silkworm::Transaction> bad{call};
            for (size_t s = 3; s < 6; ++s) bad.push_back(make_tx(f.senders[s], f.nonces[s], acct(9800 + s)));
            const uint64_t jobs0 = f.rigs.rigs[2]->pipe->nocap_ahead_jobs_for_test();
            for (const auto& o : f.rigs.run_wrong(bad)) CHECK(o.status == Status::kInvalid);
            CHECK(f.rigs.rigs[2]->pipe->nocap_ahead_jobs_for_test() - jobs0 == FanRig::kJobs);  // the walk ran, once
            CHECK(f.rigs.rigs[0]->pipe->nocap_ahead_jobs_for_test() == 0);
        }
        const auto outs = f.fan_block();
        REQUIRE(outs[1].nocap_ahead_arm.has_value());
        CHECK(*outs[1].nocap_ahead_arm == nocap_ahead_arm(f.rigs.number));
        ++(*outs[1].nocap_ahead_arm ? on : off);
        if (!*outs[1].nocap_ahead_arm) CHECK(outs[1].us.nocap_ahead_txs == 0);
        CHECK(outs[1].us.nocap_ahead_jobs <= FanRig::kJobs);
        CHECK(outs[2].us.nocap_ahead_jobs == FanRig::kJobs);
    }
    CHECK(on > 0);
    CHECK(off > 0);
}

TEST_CASE("BlockPipeline: --nocap-ahead: a walk reads the pre-block state, the pass what an earlier transaction of the "
          "block wrote; a walker's fill is not served after the block either",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1'000'000, .exec_start_cap_ms = 1,
                  .race_serial = true};
    on.nocap_ahead = true;
    RigOptions cached = on;
    cached.flat_cache_bytes = size_t{64} << 20;
    cached.read_memo = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("ahead", on);
    f.rigs.add("ahead_cached", cached);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_us.store(60'000);
        r->hooks.nocap_ahead_hold_us = 30'000;
    }
    // Block 1: tx 0 sets slot 0; tx 1 (held on its worker, walked from the pass's start on slot 0 = 0) copies it.
    // The header's gas is what a copy of 7 costs: a pass that read the walk's 0 makes another block.
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(1);
    FanRig::Txs b1;
    b1.push(f.call(5, f.kv, 0, 60'000, /*data=*/false), kKvSetGas, true);
    b1.push(f.call(2, f.kv, 0, 150'000), kKvCopyGas, true);
    f.transfers(b1, {0, 1});
    const auto o1 = f.run(b1.txs, b1.used, b1.ok);
    // Block 2: the copy again, first and walked: slot 0 is the committed 7 for the walk and the pass alike.
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(0);
    FanRig::Txs b2;
    b2.push(f.call(2, f.kv, 0, 150'000), kKvCopyAgainGas, true);
    f.transfers(b2, {0, 1, 5});
    const auto o2 = f.run(b2.txs, b2.used, b2.ok);
    for (const auto* outs : {&o1, &o2}) {
        for (size_t k = 1; k < 3; ++k) {
            INFO("rig " << k);
            REQUIRE((*outs)[k].srace.has_value());
            CHECK((*outs)[k].srace->ser == 1);
            CHECK((*outs)[k].us.nocap_ahead_txs == 1);
            CHECK((*outs)[k].us.nocap_ahead_early == 1);
            CHECK((*outs)[k].us.nocap_ahead_jobs == 1);  // the copy calls nothing
        }
        CHECK((*outs)[1].us.nocap_ahead_reads > 0);
    }
}

TEST_CASE("BlockPipeline: --nocap-ahead: the pass's end waits out a frame with no abort point; a throw after the walks "
          "are armed stops them in the pass's destructor, and the block runs again",
          "[node][spec][pipeline][race][nocap-ahead][cancel]") {
    FanRig f;
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 30'000'000, .exec_start_cap_ms = 1,
                  .race_serial = true};
    on.nocap_ahead = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("ahead", on);
    f.deploy();
    auto& r = *f.rigs.rigs[1];
    for (auto& rig : f.rigs.rigs) {
        rig->probe->slow_at.store(0);
        rig->probe->slow_us.store(20'000);
    }
    // The walk's root spins on the placeholder answer; the pass's own run ends at once. A walker not yet in the
    // frame when the pass ends is dropped instead (no wait), so a few blocks get the chance.
    r.hooks.nocap_ahead_hold_us = 500;
    unsigned waited = 0;
    for (size_t blk = 0; blk < 8 && waited == 0; ++blk) {
        const FanRig::Txs b = f.whole_gas_block(f.spin, 0, FanRig::kSpinGas);
        const auto outs = f.run(b.txs, b.used, b.ok);
        CHECK(outs[1].us.nocap_ahead_txs == 1);
        CHECK(outs[1].us.nocap_ahead_jobs <= 2);  // the root, and the leaf call it queued
        if (outs[1].us.nocap_ahead_jobs >= 1 && outs[1].us.nocap_ahead_stop_us >= 200) ++waited;
    }
    CHECK(waited == 1);

    // The throw: internal error, the walk had run (the hold), nothing is left running; the same block is then VALID.
    r.hooks.nocap_ahead_hold_us = 20'000;
    const FanRig::Txs b = f.whole_gas_block(f.fan, 100, FanRig::kFanGas);
    const auto block = f.build(b.txs, b.used, b.ok);
    const auto control = f.rigs.rigs[0]->run(block);
    REQUIRE(control.status == Status::kValid);
    const uint64_t jobs0 = r.pipe->nocap_ahead_jobs_for_test();
    r.pipe->nocap_ahead_fault_for_test.store(true);
    const auto thrown = r.run(block);
    CHECK(thrown.status == Status::kInternalError);
    CHECK_FALSE(r.pipe->nocap_ahead_fault_for_test.load());
    CHECK(r.pipe->nocap_ahead_jobs_for_test() - jobs0 == FanRig::kJobs);
    const auto again = r.run(block);
    REQUIRE(again.status == Status::kValid);
    CHECK(again.state_root == control.state_root);
    CHECK(again.us.nocap_ahead_jobs == FanRig::kJobs);
    ++f.rigs.number;
    f.same_as_control();
    const auto next = f.fan_block();
    CHECK(next[1].us.nocap_ahead_jobs == FanRig::kJobs);
}

TEST_CASE("BlockPipeline: --nocap-ahead: a walk with no loop of calls stays on the one narrow worker and is dropped after "
          "its share of frames; --nocap-ahead-wide-at 0 walks it whole",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1'000'000, .exec_start_cap_ms = 1,
                  .race_serial = true};
    on.nocap_ahead = true;
    RigOptions wide0 = on;
    wide0.nocap_ahead_wide_at = 0;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("ahead", on);
    f.rigs.add("ahead_wide0", wide0);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(60'000);
        r->hooks.nocap_ahead_hold_us = 30'000;
    }
    constexpr uint32_t kAll = 1 + 3 * FanRig::kSmallRounds;  // 25 frames: under the default wide-at of 32
    for (size_t blk = 0; blk < 2; ++blk) {
        const FanRig::Txs b = f.whole_gas_block(f.fan8, 100, FanRig::kFanGas);
        const auto outs = f.run(b.txs, b.used, b.ok);
        CHECK(outs[1].us.nocap_ahead_txs == 1);
        CHECK(outs[1].us.nocap_ahead_wide == 0);
        CHECK(outs[1].us.nocap_ahead_cut == 1);
        CHECK(outs[1].us.nocap_ahead_jobs == NocapAhead::kNarrowJobs);
        CHECK(outs[2].us.nocap_ahead_txs == 1);
        CHECK(outs[2].us.nocap_ahead_cut == 0);
        CHECK(outs[2].us.nocap_ahead_jobs == kAll);
    }
}

TEST_CASE("BlockPipeline: --nocap-ahead-adapt: a kind that stalled the pass and whose walk was of use is walked from the "
          "pass's start the next time; one whose walk ended of no use is skipped 2 times, tried, skipped 4",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1'000'000, .exec_start_cap_ms = 1,
                  .race_serial = true};
    on.nocap_ahead = true;
    on.nocap_ahead_adapt = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("adapt", on);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_us.store(60'000);
        r->hooks.nocap_ahead_hold_us = 30'000;  // the pass's run of the tx: a stall by any measure
    }
    // The fan: not seen -> walked when the pass reaches it (gas over the floor); it stalled and its walk read plenty
    // -> from the pass's start in the next blocks.
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(0);
    for (size_t blk = 0; blk < 3; ++blk) {
        const auto outs = f.fan_block();
        CHECK(outs[1].us.nocap_ahead_txs == 1);
        CHECK(outs[1].us.nocap_ahead_early == (blk == 0 ? 0u : 1u));
        CHECK(outs[1].us.nocap_ahead_jobs == FanRig::kJobs);
        CHECK(outs[1].us.nocap_ahead_skip == 0);
        CHECK(outs[1].us.nocap_ahead_lat_us >= 50);
    }
    // The kv copy: walked once (not seen); its walk ends after one frame and three keys: of no use -> backed off.
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(1);
    FanRig::Txs b1;
    b1.push(f.call(5, f.kv, 0, 60'000, /*data=*/false), kKvSetGas, true);
    b1.push(f.call(2, f.kv, 0, 150'000), kKvCopyGas, true);
    f.transfers(b1, {0, 1});
    const auto o1 = f.run(b1.txs, b1.used, b1.ok);
    CHECK(o1[1].us.nocap_ahead_txs == 1);
    CHECK(o1[1].us.nocap_ahead_skip == 0);
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(0);
    FanRig::Txs b2;
    b2.push(f.call(2, f.kv, 0, 150'000), kKvCopyAgainGas, true);
    f.transfers(b2, {0, 1, 5});
    const auto o2 = f.run(b2.txs, b2.used, b2.ok);
    CHECK(o2[1].us.nocap_ahead_txs == 0);
    CHECK(o2[1].us.nocap_ahead_skip == 1);
    CHECK(o2[1].us.nocap_ahead_jobs == 0);
    // The back-off is 2 occurrences, then one more try (of no use again: 4 next).
    for (const uint32_t walked : {0u, 1u, 0u}) {
        FanRig::Txs b;
        b.push(f.call(2, f.kv, 0, 150'000), kKvCopyAgainGas, true);
        f.transfers(b, {0, 1, 5});
        const auto o = f.run(b.txs, b.used, b.ok);
        CHECK(o[1].us.nocap_ahead_txs == walked);
        CHECK(o[1].us.nocap_ahead_skip == 1 - walked);
    }
}

TEST_CASE("BlockPipeline: --nocap-ahead-adapt: a walk the pass cuts short gives no verdict on its kind: it is walked again, "
          "from the pass's start",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 30'000'000, .exec_start_cap_ms = 1,
                  .race_serial = true};
    on.nocap_ahead = true;
    on.nocap_ahead_adapt = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("adapt", on);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_us.store(60'000);
        r->hooks.nocap_ahead_hold_us = 3'000;  // a stall for the pass; far shorter than the walk's loop
    }
    // Block 1: tx 0 sets slot 0. Tx 1 (held on its worker): the pass reads 7 and stops; its walk, one frame, reads the
    // pre-block 0 and loops over KECCAK256 until the pass has run the tx and stops it. Every frame the walk queued was
    // taken, it found no loop of calls and next to no reads -- and it says nothing: it did not end by itself.
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(1);
    FanRig::Txs b1;
    b1.push(f.call(5, f.gate, 0, 60'000, /*data=*/false), kKvSetGas, true);
    b1.push(f.call(2, f.gate, 0, FanRig::kSpinGas), kGateReadGas, true);
    f.transfers(b1, {0, 1});
    const auto o1 = f.run(b1.txs, b1.used, b1.ok);
    CHECK(o1[1].us.nocap_ahead_txs == 1);
    CHECK(o1[1].us.nocap_ahead_early == 0);  // a kind not seen yet
    CHECK(o1[1].us.nocap_ahead_jobs == 1);
    // Block 2: the kind stalled the pass and nothing counts against it.
    for (auto& r : f.rigs.rigs) r->probe->slow_at.store(0);
    FanRig::Txs b2;
    b2.push(f.call(2, f.gate, 0, FanRig::kSpinGas), kGateReadGas, true);
    f.transfers(b2, {0, 1, 5});
    const auto o2 = f.run(b2.txs, b2.used, b2.ok);
    CHECK(o2[1].us.nocap_ahead_skip == 0);
    CHECK(o2[1].us.nocap_ahead_txs == 1);
    CHECK(o2[1].us.nocap_ahead_early == 1);
}

TEST_CASE("BlockPipeline: --nocap-ahead-adapt random: drawn by the block number on its own salt, only where --nocap-ahead is "
          "on; the kinds are learned on both arms, and the off arm walks by the gas rule",
          "[node][spec][pipeline][race][nocap-ahead]") {
    FanRig f;
    RigOptions on{.workers = 4, .reuse = 2, .race = true, .race_reexec_max_gas = 1'000'000, .exec_start_cap_ms = 1,
                  .race_serial = true};
    on.nocap_ahead = true;
    RigOptions rnd = on;
    rnd.nocap_ahead_adapt_random = true;
    RigOptions both = rnd;
    both.nocap_ahead = false;
    both.nocap_ahead_random = true;
    f.rigs.add("control", {.workers = 4, .reuse = 2});
    f.rigs.add("adapt_off", on);
    f.rigs.add("adapt_random", rnd);
    f.rigs.add("both_random", both);
    f.deploy();
    for (auto& r : f.rigs.rigs) {
        r->probe->slow_at.store(0);
        r->probe->slow_us.store(60'000);
        r->hooks.nocap_ahead_hold_us = 30'000;
    }
    unsigned arm_on = 0, arm_off = 0, differ = 0, off_early = 0;
    for (size_t blk = 0; blk < 16; ++blk) {
        const auto outs = f.fan_block();
        const uint64_t n = f.rigs.number;
        CHECK_FALSE(outs[1].nocap_adapt_arm.has_value());
        REQUIRE(outs[2].nocap_adapt_arm.has_value());
        CHECK(*outs[2].nocap_adapt_arm == nocap_adapt_arm(n));
        ++(*outs[2].nocap_adapt_arm ? arm_on : arm_off);
        differ += nocap_adapt_arm(n) != nocap_ahead_arm(n);
        CHECK(outs[2].us.nocap_ahead_txs == 1);
        CHECK(outs[2].us.nocap_ahead_jobs == FanRig::kJobs);
        // off arm: the gas rule, from the pass's start always; on arm: from the start once the kind is known --
        // which it is after one block of either arm.
        CHECK(outs[2].us.nocap_ahead_early == (blk == 0 && *outs[2].nocap_adapt_arm ? 0u : 1u));
        off_early += !*outs[2].nocap_adapt_arm;
        // the adapt arm is drawn only where the block walks at all
        REQUIRE(outs[3].nocap_ahead_arm.has_value());
        CHECK(outs[3].nocap_adapt_arm.has_value() == *outs[3].nocap_ahead_arm);
        if (outs[3].nocap_adapt_arm) CHECK(*outs[3].nocap_adapt_arm == nocap_adapt_arm(n));
    }
    CHECK(arm_on > 0);
    CHECK(arm_off > 0);
    CHECK(off_early > 0);
    CHECK(differ > 0);  // its own coin
}

TEST_CASE("arm draws: the nocap-adapt coin is its own: half the blocks differ from the serial-race, nocap-ahead and "
          "pass-ahead coins",
          "[node][arms][nocap-ahead]") {
    unsigned race = 0, ahead = 0, pass = 0, on = 0;
    constexpr uint64_t kN = 4096;
    for (uint64_t n = 26'000'000; n < 26'000'000 + kN; ++n) {
        on += nocap_adapt_arm(n);
        race += nocap_adapt_arm(n) == serial_race_arm(n);
        ahead += nocap_adapt_arm(n) == nocap_ahead_arm(n);
        pass += nocap_adapt_arm(n) == pass_ahead_arm(n);
    }
    for (const unsigned same : {on, race, ahead, pass}) {
        CHECK(same > kN * 45 / 100);
        CHECK(same < kN * 55 / 100);
    }
}
