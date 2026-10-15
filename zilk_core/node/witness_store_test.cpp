// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <filesystem>
#include <string>

#include <zilk_core/node/witness_store.hpp>

using namespace zilkworm::host;

namespace {
struct Tmp {
    std::filesystem::path dir;
    explicit Tmp() {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() / ("z6m_ws_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    ~Tmp() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
};
Bytes wit(uint64_t b, size_t n) { return Bytes(n, static_cast<uint8_t>(b & 0xFF)); }
}  // namespace

TEST_CASE("WitnessStore keeps the last N in memory and evicts the oldest",
          "[node][witness]") {
    Tmp t;
    WitnessStore s{4, t.dir};
    for (uint64_t b = 1; b <= 10; ++b) s.put(b, wit(b, 100 + b));
    CHECK(s.resident() == 4);
    // Recent ones resident with their exact bytes; older ones evicted.
    for (uint64_t b = 7; b <= 10; ++b) {
        auto w = s.get(b);
        REQUIRE(w.has_value());
        CHECK(w->size() == 100 + b);
        CHECK((*w)[0] == static_cast<uint8_t>(b & 0xFF));
    }
    // Block 6: not resident (window is 7..10). It may survive in the last dump
    // (dumps fire every 4 puts: after 4, 8 -> last dump holds 5..8), so 6 is
    // still servable from disk; block 1 is gone from both.
    CHECK(s.get(6).has_value());
    CHECK_FALSE(s.get(1).has_value());
    CHECK_FALSE(s.get(999).has_value());
}

TEST_CASE("WitnessStore dumps every N puts and reloads them on restart",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir};
        for (uint64_t b = 1; b <= 8; ++b) s.put(b, wit(b, 500));  // 8th put triggers a dump
        CHECK(s.dumps() >= 1);
    }
    // A fresh store over the same dir recovers the dumped witnesses.
    WitnessStore s2{8, t.dir};
    CHECK(s2.resident() == 8);
    for (uint64_t b = 1; b <= 8; ++b) {
        auto w = s2.get(b);
        REQUIRE(w.has_value());
        CHECK(w->size() == 500);
        CHECK((*w)[0] == static_cast<uint8_t>(b & 0xFF));
    }
}

TEST_CASE("WitnessStore flush is atomic: a stale .tmp never replaces the dump",
          "[node][witness]") {
    Tmp t;
    WitnessStore s{3, t.dir};
    for (uint64_t b = 1; b <= 3; ++b) s.put(b, wit(b, 64));
    s.flush();
    const auto live = t.dir / "witnesses.dat";
    REQUIRE(std::filesystem::exists(live));
    // Simulate a crashed half-written dump: a .tmp alongside the good file must
    // be ignored by a reload (we only ever read witnesses.dat).
    std::filesystem::copy_file(live, live.string() + ".tmp",
                               std::filesystem::copy_options::overwrite_existing);
    { std::FILE* f = std::fopen((live.string() + ".tmp").c_str(), "ab"); std::fputc('X', f); std::fclose(f); }
    WitnessStore s2{3, t.dir};
    CHECK(s2.resident() == 3);  // read the good file, not the corrupt .tmp
    CHECK(s2.get(2).has_value());
}

TEST_CASE("WitnessStore erase drops a block whose commit failed, and stage() dumps nothing",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir};
        for (uint64_t b = 1; b <= 3; ++b) CHECK_FALSE(s.stage(b, wit(b, 64)));
        // Staged witnesses are servable at once, before any dump exists.
        REQUIRE(s.get(2).has_value());
        // The fourth stage makes the dump due, but stage() leaves the flush to the caller.
        CHECK(s.stage(4, wit(4, 64)));
        CHECK(s.dumps() == 0);
        s.erase(2);  // block 2's commit failed
        CHECK_FALSE(s.get(2).has_value());
        CHECK(s.resident() == 3);
        s.flush();
    }
    // The dump written after the erase carries neither the block nor its witness.
    WitnessStore s2{4, t.dir};
    CHECK_FALSE(s2.get(2).has_value());
    CHECK(s2.get(1).has_value());
    CHECK(s2.get(3).has_value());
    CHECK(s2.get(4).has_value());
}

TEST_CASE("WitnessStore incremental mode appends per block, rotates two segments, survives restart",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir, /*incremental=*/true};
        for (uint64_t b = 1; b <= 11; ++b) {
            CHECK_FALSE(s.stage(b, wit(b, 50 + b)));  // never a dump due
            s.persist(b);
        }
        CHECK(s.resident() == 4);
        // An older block is gone from memory but still in the older segment.
        auto old = s.get(6);
        REQUIRE(old.has_value());
        CHECK(old->size() == 56);
    }
    // Nothing written at shutdown: the segments already hold every landed block.
    CHECK_FALSE(std::filesystem::exists(t.dir / "witnesses.dat"));
    WitnessStore s2{4, t.dir, true};
    CHECK(s2.resident() == 4);
    for (uint64_t b = 8; b <= 11; ++b) {
        auto w = s2.get(b);
        REQUIRE(w.has_value());
        CHECK(w->size() == 50 + b);
        CHECK((*w)[0] == static_cast<uint8_t>(b));
    }
    // Appending continues where it left off.
    s2.stage(12, wit(12, 62));
    s2.persist(12);
    WitnessStore s3{4, t.dir, true};
    REQUIRE(s3.get(12).has_value());
    CHECK(s3.get(12)->size() == 62);
}

TEST_CASE("WitnessStore incremental mode ignores a torn final record", "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 3; ++b) {
            s.stage(b, wit(b, 40));
            s.persist(b);
        }
    }
    // A crash mid-append: a header and part of the body, no trailing length.
    {
        std::FILE* f = std::fopen((t.dir / "witnesses.0.log").c_str(), "ab");
        REQUIRE(f != nullptr);
        const uint8_t junk[16] = {4, 0, 0, 0, 0, 0, 0, 0, 40, 0, 0, 0, 1, 2, 3, 4};
        std::fwrite(junk, 1, sizeof junk, f);
        std::fclose(f);
    }
    WitnessStore s2{8, t.dir, true};
    CHECK(s2.resident() == 3);
    CHECK_FALSE(s2.get(4).has_value());
    CHECK(s2.get(3).has_value());
}

TEST_CASE("WitnessStore incremental mode appends after a cut torn tail", "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        s.stage(1, wit(1, 40));
        s.persist(1);
    }
    {
        std::FILE* f = std::fopen((t.dir / "witnesses.0.log").c_str(), "ab");
        REQUIRE(f != nullptr);
        const uint8_t junk[5] = {9, 9, 9, 9, 9};
        std::fwrite(junk, 1, sizeof junk, f);
        std::fclose(f);
    }
    {
        WitnessStore s{8, t.dir, true};  // cuts the tail on load
        s.stage(2, wit(2, 41));
        s.persist(2);
    }
    WitnessStore s2{8, t.dir, true};
    REQUIRE(s2.get(1).has_value());
    REQUIRE(s2.get(2).has_value());
    CHECK(s2.get(2)->size() == 41);
}
