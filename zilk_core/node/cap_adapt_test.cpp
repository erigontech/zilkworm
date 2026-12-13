// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --exec-start-cap adapt|random|adapt-ab (cap_adapt.hpp): the gas grid's cells, the 2000 us start, the level with the
// lowest us.prewarm + us.exec, the half-life-200 EWMA, the one-in-ten explore to a neighbour, and the dispatch of
// exec_cap_choice (fixed, random, adapt and adapt-ab's per-block fixed-vs-adapt draw).

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/cap_adapt.hpp>

namespace zilkworm::host {
namespace {

constexpr uint64_t Mi = 1ull << 20;

}  // namespace

TEST_CASE("CapAdapt: 750/1000/1500/2000 us levels and 8 log-spaced gas buckets", "[node][spec][cap]") {
    CHECK(CapAdapt::kLevels == 4);
    CHECK(CapAdapt::level_us(0) == 750);
    CHECK(CapAdapt::level_us(1) == 1000);
    CHECK(CapAdapt::level_us(2) == 1500);
    CHECK(CapAdapt::level_us(3) == 2000);
    // 8 cells over [8 Mi, 64 Mi): one cell is 3/8 of an octave, so 16 Mi is cell 2 and 32 Mi cell 5.
    CHECK(CapAdapt::bucket(0) == 0);
    CHECK(CapAdapt::bucket(4 * Mi) == 0);
    CHECK(CapAdapt::bucket(8 * Mi) == 0);
    CHECK(CapAdapt::bucket(16 * Mi) == 2);
    CHECK(CapAdapt::bucket(32 * Mi) == 5);
    CHECK(CapAdapt::bucket(23 * Mi) == 4);   // the design's light/middle cut
    CHECK(CapAdapt::bucket(30 * Mi) == 5);
    CHECK(CapAdapt::bucket(40 * Mi) == 6);
    CHECK(CapAdapt::bucket(64 * Mi) == 7);
    CHECK(CapAdapt::bucket(1ull << 40) == 7);
}

TEST_CASE("CapAdapt: starts a bucket at 2000 us, then picks the lowest score", "[node][spec][cap]") {
    CapAdapt a;
    for (const uint64_t n : {0ull, 1ull, 12345ull}) CHECK(a.pick(cap_adapt_coin(n), 4) == 3);
    a.observe(4, 2, 4000, 100);
    a.observe(4, 3, 6000, 101);
    CHECK(a.score(4, 2) == 4000.0);
    CHECK(a.score(4, 3) == 6000.0);
    CHECK_FALSE(a.score(4, 0).has_value());
    // Not an explore coin: the best level every time; an empty bucket (other gas) still starts at 2000.
    for (uint64_t n = 0; n < 100; ++n) {
        if (cap_adapt_coin(n) % 10 == 0) continue;
        CHECK(a.pick(cap_adapt_coin(n), 4) == 2);
        CHECK(a.pick(cap_adapt_coin(n), 5) == 3);
    }
}

TEST_CASE("CapAdapt: the EWMA's old score loses half its weight every 200 blocks", "[node][spec][cap]") {
    CapAdapt a;
    a.observe(1, 2, 1000, 1000);
    a.observe(1, 2, 3000, 1200);
    CHECK(*a.score(1, 2) == 2000.0);
    a.observe(1, 2, 3000, 1400);
    CHECK(*a.score(1, 2) == 2500.0);
    // A level observed again 600 blocks later takes the new score almost whole (weight 1/8).
    a.observe(2, 3, 8000, 0);
    a.observe(2, 3, 16000, 600);
    CHECK(*a.score(2, 3) == 15000.0);
}

TEST_CASE("CapAdapt: one coin in ten explores a neighbour of the best", "[node][spec][cap]") {
    CapAdapt a;
    a.observe(0, 0, 5000, 0);
    a.observe(0, 1, 4000, 0);
    a.observe(0, 2, 1000, 0);
    a.observe(0, 3, 3000, 0);
    bool up = false, down = false, explore = false;
    unsigned picks = 0;
    for (uint64_t n = 0; n < 2000; ++n) {
        const uint64_t coin = cap_adapt_coin(n);
        const unsigned level = a.pick(coin, 0);
        CHECK(level < CapAdapt::kLevels);
        ++picks;
        if (coin % 10 != 0) {
            CHECK(level == 2);  // level 2 has the lowest score
            continue;
        }
        explore = true;
        CHECK((level == 1 || level == 3));
        if (level == 3) {
            CHECK(((coin >> 32) & 1) != 0);
            up = true;
        } else {
            CHECK(((coin >> 32) & 1) == 0);
            down = true;
        }
    }
    CHECK(picks == 2000);
    CHECK(explore);
    CHECK(up);
    CHECK(down);
}

TEST_CASE("CapAdapt: a downward explore at the bottom level stays there", "[node][spec][cap]") {
    CapAdapt a;
    a.observe(1, 0, 1000, 0);
    a.observe(1, 1, 2000, 0);
    bool low = false;
    for (uint64_t n = 0; n < 2000; ++n) {
        const uint64_t coin = cap_adapt_coin(n);
        if (coin % 10 != 0 || ((coin >> 32) & 1) != 0) continue;
        CHECK(a.pick(coin, 1) == 0);
        low = true;
    }
    CHECK(low);
}

TEST_CASE("CapAdapt: the pick is a pure function of the state and the coin", "[node][spec][cap]") {
    CapAdapt a;
    a.observe(3, 1, 2000, 10);
    a.observe(3, 3, 3000, 11);
    CapAdapt b;
    b.observe(3, 1, 2000, 10);
    b.observe(3, 3, 3000, 11);
    for (uint64_t n = 0; n < 1000; ++n) {
        const uint64_t coin = cap_adapt_coin(n);
        CHECK(a.pick(coin, 3) == b.pick(coin, 3));
    }
}

TEST_CASE("CapAdapt: exec_cap_choice dispatches fixed|random|adapt|adapt-ab", "[node][spec][cap]") {
    CapAdapt a;
    const uint64_t gas = 30 * Mi;
    const unsigned bucket = CapAdapt::bucket(gas);
    const uint64_t n = 12345;
    // fixed: nothing drawn, the ms/us/choices path decides.
    const auto fixed = exec_cap_choice(CapMode::kFixed, a, n, gas);
    CHECK_FALSE(fixed.drew);
    CHECK_FALSE(fixed.us.has_value());
    // random: arm 1, the level is the cap-choices coin's draw, its us the level's.
    const auto rnd = exec_cap_choice(CapMode::kRandom, a, n, gas);
    CHECK(rnd.drew);
    CHECK(rnd.arm == 1);
    CHECK(rnd.bucket == bucket);
    CHECK(rnd.level == exec_start_cap_arm(n, CapAdapt::kLevels));
    CHECK(rnd.us == CapAdapt::level_us(rnd.level));
    // adapt: arm 2, the table's pick; 2000 us until the bucket has a score.
    const auto ad = exec_cap_choice(CapMode::kAdapt, a, n, gas);
    CHECK(ad.drew);
    CHECK(ad.arm == 2);
    CHECK(ad.bucket == bucket);
    CHECK(ad.level == 3);
    CHECK(ad.us == 2000u);
    // A bucket that prefers 1500 gets 1500 from adapt on every non-explore coin.
    a.observe(bucket, 2, 5000, n);
    a.observe(bucket, 3, 9000, n + 1);
    for (uint64_t m = 0; m < 100; ++m) {
        if (cap_adapt_coin(m) % 10 == 0) continue;
        const auto ad2 = exec_cap_choice(CapMode::kAdapt, a, m, gas);
        CHECK(ad2.level == 2);
        CHECK(ad2.us == 1500u);
    }
    // adapt-ab: a per-block draw between the fixed cap (arm 0, no level) and adapt (arm 2, its level).
    size_t arm0 = 0, arm2 = 0;
    for (uint64_t m = 0; m < 1000; ++m) {
        const auto ab = exec_cap_choice(CapMode::kAdaptAb, a, m, gas);
        CHECK(ab.drew);
        CHECK(ab.bucket == bucket);
        if (ab.arm == 0) {
            CHECK_FALSE(ab.us.has_value());  // the fixed arm leaves cap_us to the ms/us/choices path
            ++arm0;
        } else {
            CHECK(ab.arm == 2);
            CHECK(ab.level == a.pick(cap_adapt_coin(m), bucket));
            CHECK(ab.us == CapAdapt::level_us(ab.level));
            ++arm2;
        }
    }
    CHECK(arm0 + arm2 == 1000);
    CHECK(arm0 > 400);
    CHECK(arm2 > 400);
}

}  // namespace zilkworm::host
