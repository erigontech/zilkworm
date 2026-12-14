// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --exec-start-cap adapt|random|adapt-ab (cap_adapt.hpp): the gas grid's cells, the 2000 us start, the level with the
// lowest us.prewarm + us.exec, the half-life-200 EWMA, the one-in-ten explore to a neighbour, the persisted table
// (a v2-format file or a truncated one is a fresh start) and the dispatch of exec_cap_choice (fixed, random, adapt
// and adapt-ab's per-block adapt-vs-2000 draw).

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

std::filesystem::path scratch_dir() {
    static std::atomic<int> seq{0};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("z6m_cap_adapt_" + std::to_string(seq++));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    return dir;
}

void put_u16(std::string& b, uint16_t v) {
    for (unsigned i = 0; i < 2; ++i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

void put_u32(std::string& b, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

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

TEST_CASE("CapAdapt: the table survives a save and a load, a corrupt file starts fresh", "[node][spec][cap]") {
    const auto dir = scratch_dir();
    const auto file = dir / "cap-adapt.bin";
    CapAdapt a;
    for (uint64_t i = 0; i < 80; ++i) {
        const unsigned level = a.pick(cap_adapt_coin(i), 5);
        a.observe(5, level, 3000 + 200 * level, i);
    }
    a.observe(2, 0, 900, 100);
    a.observe(7, 3, 4100, 200);
    std::string why;
    CHECK(a.save(file, why));
    CHECK(why.empty());
    CapAdapt b;
    CHECK(b.load(file, why));
    CHECK(why.empty());
    for (unsigned bucket = 0; bucket < CapAdapt::kBuckets; ++bucket) {
        for (unsigned level = 0; level < CapAdapt::kLevels; ++level) {
            const auto sa = a.score(bucket, level);
            const auto sb = b.score(bucket, level);
            CHECK(sa.has_value() == sb.has_value());
            if (sa && sb) CHECK(*sb == *sa);
        }
    }
    for (uint64_t n = 0; n < 1000; ++n) CHECK(b.pick(cap_adapt_coin(n), 5) == a.pick(cap_adapt_coin(n), 5));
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
        }
    }
    // A missing file is quiet (the first run of every node).
    why.clear();
    CHECK_FALSE(c.load(dir / "none.bin", why));
    CHECK(why.empty());
    std::filesystem::remove_all(dir);
}

TEST_CASE("CapAdapt: a truncated or short table is a fresh start", "[node][spec][cap]") {
    const auto dir = scratch_dir();
    const auto file = dir / "cap-adapt.bin";
    CapAdapt a;
    a.observe(6, 2, 1200, 40);
    std::string why;
    CHECK(a.save(file, why));
    // The last 4 payload bytes gone: the header is readable, the length is not the table's.
    std::string all(CapAdapt::kHeaderSize + CapAdapt::kPayloadSize, '\0');
    {
        std::FILE* f = std::fopen(file.string().c_str(), "rb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fread(all.data(), 1, all.size(), f) == all.size());
        std::fclose(f);
        std::FILE* s = std::fopen((dir / "short.bin").string().c_str(), "wb");
        REQUIRE(s != nullptr);
        REQUIRE(std::fwrite(all.data(), 1, all.size() - 4, s) == all.size() - 4);
        std::fclose(s);
    }
    CapAdapt b;
    CHECK_FALSE(b.load(dir / "short.bin", why));
    CHECK(why == "length");
    CHECK_FALSE(b.score(6, 2).has_value());
    // Under one header: refused before anything is read.
    {
        std::FILE* f = std::fopen((dir / "tiny.bin").string().c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fwrite("Z6MCAPTB", 1, 8, f) == 8);
        std::fclose(f);
    }
    why.clear();
    CHECK_FALSE(b.load(dir / "tiny.bin", why));
    CHECK(why == "size");
    std::filesystem::remove_all(dir);
}

TEST_CASE("CapAdapt: a v2-format table is a fresh start", "[node][spec][cap]") {
    const auto dir = scratch_dir();
    const auto file = dir / "cap-adapt.bin";
    // v2's header and payload length: version 2, 14808 payload bytes (the gas ring, 4 means, 20 cells x 40).
    std::string buf = std::string("Z6MCAPTB", 8);
    put_u16(buf, 2);
    put_u16(buf, 0);
    put_u32(buf, 14808);
    put_u32(buf, 0);
    buf.append(14808, '\0');
    {
        std::FILE* f = std::fopen(file.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fwrite(buf.data(), 1, buf.size(), f) == buf.size());
        REQUIRE(std::fclose(f) == 0);
    }
    CapAdapt c;
    std::string why;
    CHECK_FALSE(c.load(file, why));
    CHECK(why == "version");
    for (unsigned bucket = 0; bucket < CapAdapt::kBuckets; ++bucket) {
        for (unsigned level = 0; level < CapAdapt::kLevels; ++level) {
            CHECK_FALSE(c.score(bucket, level).has_value());
        }
    }
    CHECK(c.pick(cap_adapt_coin(0), 0) == 3);  // 2000 us: the fresh start
    std::filesystem::remove_all(dir);
}

TEST_CASE("CapAdapt: exec_cap_choice dispatches fixed|random|adapt|adapt-ab", "[node][spec][cap]") {
    CapAdapt a;
    const uint64_t gas = 30 * Mi;
    const unsigned bucket = CapAdapt::bucket(gas);
    const uint64_t n = 12345;
    // fixed: nothing drawn, the ms/us path decides.
    const auto fixed = exec_cap_choice(CapMode::kFixed, a, n, gas);
    CHECK_FALSE(fixed.drew);
    CHECK_FALSE(fixed.us.has_value());
    // random: arm 1, the cap-choices coin's draw, its us the level's.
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
    // adapt-ab: a per-block draw between the fixed 2000 us control (arm 0, level 3) and adapt (arm 2, its level).
    size_t arm0 = 0, arm2 = 0;
    for (uint64_t m = 0; m < 1000; ++m) {
        const auto ab = exec_cap_choice(CapMode::kAdaptAb, a, m, gas);
        CHECK(ab.drew);
        CHECK(ab.bucket == bucket);
        if (ab.arm == 0) {
            CHECK(ab.us == 2000u);  // the fixed control
            CHECK(ab.level == 3);   // the control's own level, not 0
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
