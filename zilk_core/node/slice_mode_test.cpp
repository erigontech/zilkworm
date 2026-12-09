// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --slice-mode (slice_mode.hpp): the detector's hysteresis on a synthetic latency series and on a
// device stat file, the width it derives, and the pipeline's identity -- a block run in a slice is
// the block run out of one, read order only. The warm policy the slice switches is the VALID line's.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/slice_mode.hpp>

using namespace zilkworm::host;

namespace {

//! A device stat file as /sys/dev/block/<maj:min>/stat lays it out: 17 counters, reads then, at index 3,
//! the ms spent reading. Rewritten in place, as the kernel does.
struct FakeDevStat {
    std::filesystem::path path;
    void write(uint64_t reads, uint64_t read_ms) const {
        std::ofstream f{path, std::ios::trunc};
        f << reads << " 0 0 " << read_ms << " 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
    }
};

//! `"<key>":N` in a VALID line; 0 when absent.
uint64_t line_field(const std::string& line, const char* key) {
    const std::string k{key};
    const auto at = line.find(k);
    if (at == std::string::npos) return 0;
    return std::strtoull(line.c_str() + at + k.size(), nullptr, 10);
}

}  // namespace

TEST_CASE("slice-mode: the detector's EWMA of the device's read await, with hysteresis and a clip",
          "[warm][slice]") {
    // The node B lesson's own numbers: calm 1.0-1.5 ms, slices 10-17 ms; the defaults bracket the gap.
    constexpr uint32_t kOn = 4000, kOff = 2500;
    SliceState s{};
    // Calm: 100 reads over the interval, 100 ms of await = 1000 us per read. The first sample seeds.
    slice_step(s, 100, 100, 200, kOn, kOff);
    CHECK(s.seeded);
    CHECK(s.ewma_us == 1000);
    CHECK(s.reads_s == 500);
    CHECK_FALSE(s.in_slice);
    // A handful of reads says nothing: a 4-read interval of 40 ms is dropped.
    slice_step(s, 4, 40, 200, kOn, kOff);
    CHECK(s.ewma_us == 1000);
    // One stalled interval (15000 us a read) is clipped at 2 on_us: 1000 + (8000 - 1000) / 8, still out.
    slice_step(s, 100, 1500, 200, kOn, kOff);
    CHECK(s.ewma_us == 1875);
    CHECK_FALSE(s.in_slice);
    // Sustained slowness is in a slice from the fifth interval.
    slice_step(s, 100, 1500, 200, kOn, kOff);
    slice_step(s, 100, 1500, 200, kOn, kOff);
    slice_step(s, 100, 1500, 200, kOn, kOff);
    CHECK(s.ewma_us == 3896);
    CHECK_FALSE(s.in_slice);
    slice_step(s, 100, 1500, 200, kOn, kOff);
    CHECK(s.ewma_us == 4409);
    CHECK(s.in_slice);
    // A calm drive at the lesson's band (1.0-1.5 ms forever) leaves the slice: the old 1500/1000 thresholds
    // sat inside this band, so the arm stuck in-slice (review item 1).
    int held = 0;
    while (s.in_slice) {
        slice_step(s, 100, held % 2 == 0 ? 150 : 100, 200, kOn, kOff);
        ++held;
        REQUIRE(held < 64);
    }
    CHECK(s.ewma_us < kOff);
    // And a calm rise to 1500 never enters from out.
    SliceState calm{};
    for (int i = 0; i < 32; ++i) slice_step(calm, 100, 150, 200, kOn, kOff);
    CHECK(calm.ewma_us == 1500);
    CHECK_FALSE(calm.in_slice);
}

TEST_CASE("slice-mode: quiet gaps hold the arm; only a stretch past a P3 slice ends it", "[warm][slice]") {
    constexpr uint32_t kOn = 4000, kOff = 2500;
    SliceState s{};
    slice_step(s, 100, 1500, 200, kOn, kOff);  // one slow interval seeds the EWMA at the clip: in
    CHECK(s.in_slice);
    // A 12 s inter-block gap (node B live): 60 quiet samples hold the arm, so every block in the gap is sliced.
    for (int i = 0; i < 60; ++i) slice_step(s, 0, 0, 200, kOn, kOff);
    CHECK(s.in_slice);
    CHECK(s.idle_ms == 12000);
    // The next block's own reads are slow again: still in, the quiet time resets.
    slice_step(s, 100, 1500, 200, kOn, kOff);
    CHECK(s.in_slice);
    CHECK(s.idle_ms == 0);
    // 90 s of quiet (longer than any P3 slice) ends the arm, and the EWMA drops below off: the next calm
    // interval cannot carry the old slice back in.
    for (int i = 0; i < 450; ++i) slice_step(s, 0, 0, 200, kOn, kOff);
    CHECK_FALSE(s.in_slice);
    CHECK(s.ewma_us < kOff);
    slice_step(s, 100, 120, 200, kOn, kOff);  // 1.2 ms a read: calm
    CHECK_FALSE(s.in_slice);
    CHECK(s.ewma_us < kOff);
}

TEST_CASE("slice-mode: the background width is the measured reads/s times the budget, clamped",
          "[warm][slice]") {
    CHECK(slice_width(500, 10, 2, 24) == 5);
    CHECK(slice_width(60, 10, 2, 24) == 2);   // the floor: reads_s is device-wide, the engine's reads inflate it
    CHECK(slice_width(0, 10, 1, 24) == 1);
    CHECK(slice_width(0, 10, 4, 24) == 4);
    CHECK(slice_width(2000, 10, 2, 24) == 20);
    CHECK(slice_width(5000, 10, 2, 24) == 24);  // never over the warming's own width
    CHECK(slice_width(5000, 10, 2, 0) == 50);   // no warming width: the 64 place cap is not reached
    CHECK(slice_width(9000, 10, 2, 0) == 64);
}

TEST_CASE("slice-mode: the detector folds a stat file's deltas; a closed detector never slices", "[warm][slice]") {
    fork_test::TempDir dir;
    FakeDevStat stat{dir.path / "stat"};
    stat.write(0, 0);
    SliceDetector d;
    d.set_thresholds(1500, 1000);
    d.open(stat.path.string());
    REQUIRE(d.open_());
    CHECK_FALSE(d.state().seeded);
    // Calm: 100 reads, 100 ms of await. A sample needs a non-zero interval: the test's clock is ms.
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    stat.write(100, 100);
    d.sample();
    CHECK(d.state().ewma_us == 1000);
    CHECK_FALSE(d.state().in_slice);
    // Three slow intervals (100 reads, 1500 ms each).
    for (int i = 0; i < 3; ++i) {
        stat.write(100 * static_cast<uint64_t>(i + 2), 100 + 1500 * static_cast<uint64_t>(i + 1));
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        d.sample();
    }
    CHECK(d.state().in_slice);
    // A device that cannot be resolved opens nothing and starts no thread.
    SliceDetector closed;
    closed.open("");
    CHECK_FALSE(closed.open_());
    closed.sample();
    CHECK_FALSE(closed.state().seeded);
    closed.start();
    closed.stop();
}

TEST_CASE("slice-mode: a block that starts in a slice runs the slice's read policy and lands the same state",
          "[warm][slice][pipeline]") {
    const fork_test::Signer a{11}, b{12};
    std::vector<fork_test::BlockSpec> specs;
    specs.push_back(fork_test::BlockSpec{{{0, 1000, a.address, 1'000'000'000}, {1, 1001, b.address, 1'000'000'000}}, {}});
    specs.push_back(fork_test::BlockSpec{{}, {fork_test::transfer(a, 0, b.address, 1'000),
                                            fork_test::transfer(a, 1, b.address, 2'000),
                                            fork_test::transfer(b, 0, a.address, 3'000),
                                            fork_test::transfer(b, 1, a.address, 4'000)}});
    specs.push_back(fork_test::BlockSpec{{}, {fork_test::transfer(a, 2, b.address, 5'000),
                                            fork_test::transfer(a, 3, b.address, 6'000),
                                            fork_test::transfer(b, 2, a.address, 7'000),
                                            fork_test::transfer(b, 3, a.address, 8'000)}});
    const auto blocks = fork_test::build_branch({}, specs);

    fork_test::TempDir dir;
    FakeDevStat stat{dir.path / "stat"};
    stat.write(0, 0);  // what the detector seeds from
    BlockPipeline::TestHooks hooks{};
    hooks.slice_dev_stat = stat.path.string();
    const auto tune_off = [](BlockPipeline::Config& pc) { pc.flat_cache_bytes = 0; };
    const auto tune_on = [&hooks](BlockPipeline::Config& pc) {
        pc.slice_mode = SliceMode::kOn;
        pc.test_hooks = &hooks;
        pc.flat_cache_bytes = 0;  // every read reaches mdbx: the warming and the serial pass share the drive
    };
    fork_test::Rig today{"slice_off", 8, false, 0, false, 1, 0, false, false, false, false, false,
                         BlockPipeline::Config::Bal::kOn, 0, tune_off};
    fork_test::Rig sliced{"slice_on", 8, false, 0, false, 1, 0, false, false, false, false, false,
                          BlockPipeline::Config::Bal::kOn, 0, tune_on};
    // Every interval since the detector's first reading is slow: 100 reads, 1000 ms of await = 10 ms a read.
    stat.write(100, 1000);

    auto run = [&](fork_test::Rig& node, std::vector<std::string>* lines) {
        for (const auto& blk : blocks) {
            std::ostringstream buf;
            std::streambuf* const old = std::cout.rdbuf(buf.rdbuf());
            const auto s = node.np(blk);
            std::cout.rdbuf(old);
            REQUIRE(s["status"] == "VALID");
            if (lines != nullptr) lines->push_back(buf.str());
        }
    };
    std::vector<std::string> off_lines, on_lines;
    run(today, &off_lines);
    run(sliced, &on_lines);
    today.settle();
    sliced.settle();

    CHECK(today.head().number == sliced.head().number);
    CHECK(today.head().hash == sliced.head().hash);
    CHECK(today.head().state_root == sliced.head().state_root);
    for (const auto& blk : blocks) CHECK(today.witness(blk.header.number) == sliced.witness(blk.header.number));

    // The detector ran and said in-slice on the blocks that follow the slow reading; the slice's policy is the
    // late read-only warming (on the speculated blocks) at a width from the measured reads/s, and the
    // --warm-reads arm stays the flag's own: a slice must not print it as one of the flag's draws.
    bool policy = false;
    for (const auto& line : on_lines) {
        if (line_field(line, "\"slice_in\":") != 1) continue;
        policy = true;
        CHECK(line_field(line, "\"slice_width\":") > 0);
        CHECK(line.find("\"warm_reads\":") == std::string::npos);
    }
    CHECK(policy);
    for (const auto& line : off_lines) {
        CHECK(line.find("\"slice_in\":") == std::string::npos);
        CHECK(line.find("\"warm_reads\":") == std::string::npos);
        CHECK(line.find("\"slice_width\":") == std::string::npos);
    }
}
