// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --exec-start-cap adapt|random|adapt-ab (cap_adapt.hpp): the gas window's quartiles, the 2000 us start, the score
// (the cell's last 40 blocks minus the bucket's mean), the 25%/10% explore of the best's neighbours, the synthetic
// cost-table gate, the persisted table, and the dispatch of exec_cap_choice (fixed, random, adapt and adapt-ab's
// per-block adapt-vs-2000 draw).

#include <array>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/cap_adapt.hpp>

namespace zilkworm::host {
namespace {

constexpr uint64_t Mi = 1ull << 20;

//! A coin that does not explore at the settled 10% rate.
uint64_t settled_coin(uint64_t from = 0) {
    uint64_t n = from;
    while (cap_adapt_coin(n) % 100 < CapAdapt::kExploreSettledPct) ++n;
    return cap_adapt_coin(n);
}

}  // namespace

TEST_CASE("CapAdapt: 500..2000 us levels and quartile gas buckets", "[node][spec][cap]") {
    CHECK(CapAdapt::kLevels == 5);
    CHECK(CapAdapt::level_us(0) == 500);
    CHECK(CapAdapt::level_us(1) == 750);
    CHECK(CapAdapt::level_us(2) == 1000);
    CHECK(CapAdapt::level_us(3) == 1500);
    CHECK(CapAdapt::level_us(4) == 2000);
    // One block's gas is every edge, so nothing is below it.
    CapAdapt a;
    a.feed_gas(10 * Mi);
    CHECK(a.bucket(1 * Mi) == 0);
    CHECK(a.bucket(10 * Mi) == 0);
    CHECK(a.bucket(11 * Mi) == 3);
    // 1..1000 Mi: the quartiles are 251/501/751 Mi, and each quarter of the window lands in its own bucket.
    CapAdapt b;
    for (uint64_t i = 1; i <= 1000; ++i) b.feed_gas(i * Mi);
    CHECK(b.bucket(250 * Mi) == 0);
    CHECK(b.bucket(251 * Mi) == 0);  // equal to the first edge: not below it
    CHECK(b.bucket(252 * Mi) == 1);
    CHECK(b.bucket(501 * Mi) == 1);
    CHECK(b.bucket(502 * Mi) == 2);
    CHECK(b.bucket(751 * Mi) == 2);
    CHECK(b.bucket(752 * Mi) == 3);
    std::array<unsigned, 4> per_bucket{};
    for (uint64_t i = 1; i <= 1000; ++i) ++per_bucket[b.bucket(i * Mi)];
    CHECK(per_bucket[0] == 251);
    CHECK(per_bucket[1] == 250);
    CHECK(per_bucket[2] == 250);
    CHECK(per_bucket[3] == 249);
    // The window keeps the newest 1000 blocks: after 1000 more values the old quartiles are gone.
    for (uint64_t i = 1001; i <= 2000; ++i) b.feed_gas(i * Mi);
    CHECK(b.bucket(1001 * Mi) == 0);
    CHECK(b.bucket(2000 * Mi) == 3);
}

TEST_CASE("CapAdapt: starts a bucket at 2000 us, then picks the lowest score", "[node][spec][cap]") {
    CapAdapt a;
    for (const uint64_t n : {0ull, 1ull, 12345ull}) CHECK(a.pick(cap_adapt_coin(n), 2) == 4);
    // The bucket's first block has no mean to subtract; later blocks score against it.
    a.observe(2, 1, 4000, 100);
    a.observe(2, 1, 4000, 101);
    CHECK(*a.score(2, 1) == 0.0);
    a.observe(2, 3, 6000, 102);
    CHECK(*a.score(2, 3) == 2000.0);
    CHECK_FALSE(a.score(2, 0).has_value());
    for (uint64_t n = 0; n < 100; ++n) {
        const uint64_t coin = cap_adapt_coin(n);
        if (coin % 100 < CapAdapt::kExplorePct) continue;  // both neighbours of level 1 are still short
        CHECK(a.pick(coin, 2) == 1);
        CHECK(a.pick(coin, 3) == 4);  // an empty bucket still starts at 2000
    }
}

TEST_CASE("CapAdapt: a score is the mean of the cell's last 40 residuals", "[node][spec][cap]") {
    CapAdapt a;
    for (uint64_t i = 0; i < 100; ++i) a.observe(0, 2, 8000, i);  // a steady bucket: every residual is 0
    CHECK(*a.score(0, 2) == 0.0);
    a.observe(0, 2, 9000, 200);  // 1000 above the bucket's mean, into a window of 40 zeros
    CHECK(*a.score(0, 2) >= 24.0);
    CHECK(*a.score(0, 2) <= 26.0);
    for (uint64_t i = 0; i < 39; ++i) a.observe(0, 2, 9000, 201 + i);
    CHECK(*a.score(0, 2) > 850.0);
    for (uint64_t i = 0; i < 40; ++i) a.observe(0, 2, 8000, 300 + i);  // the expensive 40 leave the window
    CHECK(*a.score(0, 2) < 0.0);
}

TEST_CASE("CapAdapt: explore a neighbour at 25% until both are sampled, then 10%", "[node][spec][cap]") {
    CapAdapt a;
    for (uint64_t i = 0; i < 3; ++i) a.observe(0, 2, 4000, i);
    CHECK(*a.score(0, 2) == 0.0);
    unsigned explore = 0, exploit = 0;
    for (uint64_t n = 0; n < 1000; ++n) {
        const uint64_t coin = cap_adapt_coin(n);
        const unsigned level = a.pick(coin, 0);
        if (coin % 100 < CapAdapt::kExplorePct) {
            CHECK((level == 1 || level == 3));
            ++explore;
        } else {
            CHECK(level == 2);
            ++exploit;
        }
    }
    CHECK(explore > 200);
    CHECK(explore < 300);
    CHECK(exploit == 1000 - explore);
    // Both neighbours now hold their 15 samples and score worse: the explore rate drops to 10%.
    for (uint64_t i = 0; i < CapAdapt::kNeighbours; ++i) {
        a.observe(0, 1, 6000, 100 + i);
        a.observe(0, 3, 6000, 200 + i);
    }
    CHECK(a.samples(0, 1) == CapAdapt::kNeighbours);
    CHECK(a.samples(0, 3) == CapAdapt::kNeighbours);
    CHECK(*a.score(0, 1) > 0.0);
    CHECK(*a.score(0, 3) > 0.0);
    unsigned explore2 = 0;
    for (uint64_t n = 0; n < 1000; ++n) {
        const uint64_t coin = cap_adapt_coin(n);
        const unsigned level = a.pick(coin, 0);
        if (coin % 100 < CapAdapt::kExploreSettledPct) {
            CHECK((level == 1 || level == 3));
            ++explore2;
        } else {
            CHECK(level == 2);
        }
    }
    CHECK(explore2 > 70);
    CHECK(explore2 < 130);
}

TEST_CASE("CapAdapt: 300 draws find the best level in every bucket", "[node][spec][cap]") {
    for (unsigned b = 0; b < CapAdapt::kBuckets; ++b) {
        for (unsigned hidden = 0; hidden < CapAdapt::kLevels; ++hidden) {
            CapAdapt a;
            const auto cost = [hidden](unsigned level) {
                return uint64_t{6000} + 1000 * (level > hidden ? level - hidden : hidden - level);
            };
            for (uint64_t n = 0; n < 300; ++n) {
                const unsigned level = a.pick(cap_adapt_coin(n), b);
                a.observe(b, level, cost(level), n);
            }
            // The exploit pick is the true best, and the health rule holds: the best and each existing
            // neighbour of it have their 15 samples.
            CHECK(a.pick(settled_coin(), b) == hidden);
            CHECK(a.samples(b, hidden) >= CapAdapt::kNeighbours);
            if (hidden > 0) CHECK(a.samples(b, hidden - 1) >= CapAdapt::kNeighbours);
            if (hidden + 1 < CapAdapt::kLevels) CHECK(a.samples(b, hidden + 1) >= CapAdapt::kNeighbours);
        }
    }
}

TEST_CASE("CapAdapt: the table survives a save and a load, a corrupt file starts fresh", "[node][spec][cap]") {
    static std::atomic<int> seq{0};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("z6m_cap_adapt_" + std::to_string(seq++));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    const auto file = dir / "cap-adapt.bin";
    CapAdapt a;
    for (uint64_t i = 1; i <= 130; ++i) a.feed_gas(i * Mi);
    for (uint64_t i = 0; i < 60; ++i) {
        const unsigned level = a.pick(cap_adapt_coin(i), 1);
        a.observe(1, level, 4000 + 100 * level, i);
    }
    std::string why;
    CHECK(a.save(file, why));
    CHECK(why.empty());
    CapAdapt b;
    CHECK(b.load(file, why));
    CHECK(why.empty());
    const uint64_t gases[] = {0, 50 * Mi, 500 * Mi, 2000 * Mi};
    for (const uint64_t gas : gases) CHECK(b.bucket(gas) == a.bucket(gas));
    for (unsigned bucket = 0; bucket < CapAdapt::kBuckets; ++bucket) {
        for (unsigned level = 0; level < CapAdapt::kLevels; ++level) {
            CHECK(b.samples(bucket, level) == a.samples(bucket, level));
            const auto sa = a.score(bucket, level);
            const auto sb = b.score(bucket, level);
            CHECK(sa.has_value() == sb.has_value());
            if (sa && sb) CHECK(*sb == *sa);
        }
    }
    for (uint64_t n = 0; n < 200; ++n) CHECK(b.pick(cap_adapt_coin(n), 1) == a.pick(cap_adapt_coin(n), 1));
    // One flipped payload byte: the checksum refuses it, the table is fresh.
    {
        std::FILE* f = std::fopen(file.string().c_str(), "r+b");
        REQUIRE(f != nullptr);
        std::fseek(f, -1, SEEK_END);
        const int c = std::fgetc(f);
        std::fseek(f, -1, SEEK_END);
        std::fputc(c ^ 0x01, f);
        std::fclose(f);
    }
    CapAdapt c;
    CHECK_FALSE(c.load(file, why));
    CHECK(why == "checksum");
    for (unsigned bucket = 0; bucket < CapAdapt::kBuckets; ++bucket) {
        for (unsigned level = 0; level < CapAdapt::kLevels; ++level) {
            CHECK_FALSE(c.score(bucket, level).has_value());
            CHECK(c.samples(bucket, level) == 0);
        }
    }
    // A missing file is quiet (the first run of every node).
    why.clear();
    CHECK_FALSE(c.load(dir / "none.bin", why));
    CHECK(why.empty());
    std::filesystem::remove_all(dir);
}

TEST_CASE("CapAdapt: exec_cap_choice dispatches fixed|random|adapt|adapt-ab", "[node][spec][cap]") {
    CapAdapt a;
    const uint64_t gas = 30 * Mi;
    const uint64_t n = 12345;
    // fixed: nothing drawn, the ms/us/choices path decides.
    const auto fixed = exec_cap_choice(CapMode::kFixed, a, n, gas);
    CHECK_FALSE(fixed.drew);
    CHECK_FALSE(fixed.us.has_value());
    // random: arm 1, the cap-choices coin's draw, its us the level's.
    const auto rnd = exec_cap_choice(CapMode::kRandom, a, n, gas);
    CHECK(rnd.drew);
    CHECK(rnd.arm == 1);
    CHECK(rnd.level == exec_start_cap_arm(n, CapAdapt::kLevels));
    CHECK(rnd.us == CapAdapt::level_us(rnd.level));
    CHECK(rnd.bucket == 0);  // the window holds this block's gas alone
    // adapt: arm 2, the table's pick; 2000 us until the bucket has a score.
    const auto ad = exec_cap_choice(CapMode::kAdapt, a, n, gas);
    CHECK(ad.drew);
    CHECK(ad.arm == 2);
    CHECK(ad.bucket == rnd.bucket);
    CHECK(ad.level == 4);
    CHECK(ad.us == 2000u);
    // A bucket that prefers 1000 us (level 2): every non-explore adapt coin gets it.
    a.observe(0, 2, 3000, 100);
    a.observe(0, 2, 3000, 101);
    a.observe(0, 4, 6000, 102);
    CHECK(*a.score(0, 2) == 0.0);
    CHECK(*a.score(0, 4) == 3000.0);
    for (uint64_t m = 0; m < 200; ++m) {
        if (cap_adapt_coin(m) % 100 < CapAdapt::kExplorePct) continue;  // both neighbours are still short
        const auto c = exec_cap_choice(CapMode::kAdapt, a, m, gas);
        CHECK(c.level == 2);
        CHECK(c.us == 1000u);
    }
    // adapt-ab: a per-block draw between the fixed 2000 us control (arm 0) and adapt (arm 2, its level).
    size_t arm0 = 0, arm2 = 0;
    for (uint64_t m = 0; m < 1000; ++m) {
        const auto ab = exec_cap_choice(CapMode::kAdaptAb, a, m, gas);
        CHECK(ab.drew);
        CHECK(ab.bucket == 0);
        if (ab.arm == 0) {
            CHECK(ab.us == 2000u);  // the fixed control
            ++arm0;
        } else {
            CHECK(ab.arm == 2);
            CHECK(ab.level == a.pick(cap_adapt_coin(m), 0));
            CHECK(ab.us == CapAdapt::level_us(ab.level));
            ++arm2;
        }
    }
    CHECK(arm0 + arm2 == 1000);
    CHECK(arm0 > 400);
    CHECK(arm2 > 400);
}

}  // namespace zilkworm::host
