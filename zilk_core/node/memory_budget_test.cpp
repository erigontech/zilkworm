// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The auto memory budget (--catchup-commit-batch auto / --catchup-commit-mem-gb
// auto): the rule (memory_budget.hpp), the readers against synthetic /proc and
// /sys trees, and the rate-limited cache the catch-up reads through.

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/node/memory_budget.hpp>

using namespace zilkworm::host;
using zilkworm::host::kAutoMemMax;
using zilkworm::host::kAutoMemMin;

namespace {

//! A synthetic /proc + /sys tree: every read_mem_sample("root") field has a
//! file the test can shape. Rooted in a unique temp dir so parallel runs do
//! not share.
struct FakeSys {
    std::filesystem::path root;

    explicit FakeSys(const char* name) {
        std::string tpl = (std::filesystem::temp_directory_path() / ("z6m-membudget-" + std::string{name} + "-XXXXXX"))
                              .string();
        std::vector<char> buf(tpl.begin(), tpl.end());
        buf.push_back('\0');
        const char* made = mkdtemp(buf.data());
        REQUIRE(made != nullptr);
        root = made;
    }
    ~FakeSys() {
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }

    //! Writes `content` at `rel`, creating parents.
    void put(const char* rel, const std::string& content) {
        const auto p = root / rel;
        std::filesystem::create_directories(p.parent_path());
        std::ofstream f{p, std::ios::binary | std::ios::trunc};
        REQUIRE(static_cast<bool>(f));
        f << content;
        REQUIRE(static_cast<bool>(f));
    }

    MemSample read() const { return read_mem_sample(root.string()); }
};

}  // namespace

TEST_CASE("auto memory budget: a quarter of the machine less the process and a reserve, clamped",
          "[node][catchup][automem]") {
    // Plenty of memory (the owner's case: ~120 GB spare, a 1024-block batch is
    // ~4 GiB of overlay): the budget is deep, the block cap binds first.
    MemSample s{};
    s.total = 188ull << 30;  // bench host
    s.rss = 30ull << 30;
    s.psi_some10 = 0;
    CHECK(auto_mem_budget(s) == (188ull << 30) / 4 - (30ull << 30) - kAutoMemReserve);
    // The overlay's own growth is inside RSS: as it grows, the budget
    // tightens -- peak process memory stays near the quarter mark.
    s.rss += 4ull << 30;
    CHECK(auto_mem_budget(s) < auto_mem_budget(MemSample{s.total, 30ull << 30, 0}));
    // A small machine with the node already big: below the floor.
    s.total = 16ull << 30;
    s.rss = 12ull << 30;
    CHECK(auto_mem_budget(s) == kAutoMemMin);
    // A huge machine with a tiny process: the ceiling holds.
    s.total = 4096ull << 30;
    s.rss = 1ull << 30;
    CHECK(auto_mem_budget(s) == kAutoMemMax);
    // Nothing could be read (total 0): the floor, a bound that still bites.
    CHECK(auto_mem_budget(MemSample{}) == kAutoMemMin);
    // The kernel reports stalls on memory: the floor until it passes, whatever
    // the static rule had.
    s.total = 188ull << 30;
    s.rss = 30ull << 30;
    s.psi_some10 = kAutoMemPressure;
    CHECK(auto_mem_budget(s) == kAutoMemMin);
    s.psi_some10 = kAutoMemPressure - 1;
    CHECK(auto_mem_budget(s) == (188ull << 30) / 4 - (30ull << 30) - kAutoMemReserve);
    // Exactly at the threshold counts as pressed (>= semantics).
    CHECK(auto_mem_budget(MemSample{188ull << 30, 0, 100}) == kAutoMemMin);
}

TEST_CASE("auto memory budget: the readers (meminfo, status, the cgroup limit, PSI)",
          "[node][catchup][automem]") {
    // Everything present, no cgroup limit: MemTotal and RssAnon, PSI read to
    // hundredths of a percent. VmRSS and VmHWM do not answer: the mapped store
    // pages are the page cache, not footprint.
    {
        FakeSys fs{"plain"};
        fs.put("proc/meminfo", "MemTotal:       197301880 kB\nMemFree:         6899692 kB\n"
                               "SwapTotal:       1048576 kB\nCached:         157675400 kB\n");
        fs.put("proc/self/status", "Name:\tz6m_node\nVmRSS:\t  2760396 kB\nVmHWM:\t  2798676 kB\nRssAnon:\t  1640396 kB\n");
        fs.put("proc/self/cgroup", "0::/user.slice/user-1000.slice/session-14.scope\n");
        fs.put("proc/pressure/memory",
               "some avg10=0.52 avg60=0.11 avg300=0.02 total=191281661\nfull avg10=0.00 avg60=0.00 avg300=0.00 "
               "total=191075718\n");
        const MemSample s = fs.read();
        CHECK(s.total == 197301880ull * 1024);
        CHECK(s.rss == 1640396ull * 1024);
        CHECK(s.psi_some10 == 52);
        // SwapTotal/Cached do not answer for MemTotal; VmRSS/VmHWM do not
        // answer for RssAnon.
        CHECK(s.total != 6899692ull * 1024);
        CHECK(s.rss != 2760396ull * 1024);
    }
    // A cgroup v2 limit tighter than the machine: it is the live memory.
    {
        FakeSys fs{"cg2"};
        fs.put("proc/meminfo", "MemTotal:       197301880 kB\n");
        fs.put("proc/self/status", "VmRSS:\t  2760396 kB\nRssAnon:\t  1640396 kB\n");
        fs.put("proc/self/cgroup", "0::/system.slice/docker-eb4574.scope\n");
        fs.put("sys/fs/cgroup/system.slice/docker-eb4574.scope/memory.max", "8589934592\n");
        const MemSample s = fs.read();
        CHECK(s.total == 8589934592ull);
        // "max" is no limit: MemTotal stands.
        fs.put("sys/fs/cgroup/system.slice/docker-eb4574.scope/memory.max", "max\n");
        CHECK(fs.read().total == 197301880ull * 1024);
    }
    // A cgroup v1 limit: the line whose controller list has "memory".
    {
        FakeSys fs{"cg1"};
        fs.put("proc/meminfo", "MemTotal:       197301880 kB\n");
        fs.put("proc/self/status", "VmRSS:\t  2760396 kB\nRssAnon:\t  1640396 kB\n");
        fs.put("proc/self/cgroup", "12:blkio:/system.slice/docker-x.scope\n9:memory:/system.slice/docker-x.scope\n"
                                   "3:cpu,memory:/system.slice/docker-x.scope\n0::/system.slice/docker-x.scope\n");
        fs.put("sys/fs/cgroup/memory/system.slice/docker-x.scope/memory.limit_in_bytes", "8589934592\n");
        CHECK(fs.read().total == 8589934592ull);
        // The kernel's "unlimited" (near 2^63) is no limit.
        fs.put("sys/fs/cgroup/memory/system.slice/docker-x.scope/memory.limit_in_bytes",
               "9223372036854771712\n");
        CHECK(fs.read().total == 197301880ull * 1024);
    }
    // PSI missing (old kernel, psi=0): 0, no pressure reaction. The static
    // rule on this machine is 46.7 GB, above the 32 GiB ceiling: the clamp
    // holds (the ceiling binds before the quarter mark does on a 188 GB box
    // with a small process).
    {
        FakeSys fs{"nopsi"};
        fs.put("proc/meminfo", "MemTotal:       197301880 kB\n");
        fs.put("proc/self/status", "VmRSS:\t  2760396 kB\nRssAnon:\t  1640396 kB\n");
        CHECK(fs.read().psi_some10 == 0);
        CHECK(auto_mem_budget(fs.read()) == kAutoMemMax);
    }
    // No RssAnon (very old kernel): VmRSS stands in.
    {
        FakeSys fs{"vmrss"};
        fs.put("proc/meminfo", "MemTotal:       197301880 kB\n");
        fs.put("proc/self/status", "VmRSS:\t  2760396 kB\n");
        CHECK(fs.read().rss == 2760396ull * 1024);
    }
    // Nothing at all: zeros, and the budget still answers the floor.
    {
        FakeSys fs{"empty"};
        const MemSample s = fs.read();
        CHECK(s.total == 0);
        CHECK(s.rss == 0);
        CHECK(s.psi_some10 == 0);
        CHECK(auto_mem_budget(s) == kAutoMemMin);
    }
}

TEST_CASE("auto memory budget: the catch-up's reads are rate-limited", "[node][catchup][automem]") {
    FakeSys fs{"rate"};
    fs.put("proc/meminfo", "MemTotal:       40000000 kB\n");
    fs.put("proc/self/status", "VmRSS:\t   4000000 kB\nRssAnon:\t   2000000 kB\n");
    MemoryBudget mb{fs.root.string()};
    mb.set_period_for_test(std::chrono::milliseconds{50});
    const size_t first = mb.bytes();
    CHECK(first == (40000000ull * 1024) / 4 - (2000000ull * 1024) - kAutoMemReserve);
    // The machine changes; inside the period the catch-up reads the cached
    // budget (a /proc pass is cheap, but the block-start call is on the engine
    // thread and the numbers move slowly).
    fs.put("proc/self/status", "VmRSS:\t   8000000 kB\nRssAnon:\t   6000000 kB\n");
    CHECK(mb.bytes() == first);
    // Past the period, the re-read sees it.
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == (40000000ull * 1024) / 4 - (6000000ull * 1024) - kAutoMemReserve);
    // The pinned form (tests): the sample stands, whatever the files say.
    // 8 GiB / 4 - 1 GiB - 2 GiB is below the floor: the floor holds (the raw
    // arithmetic is negative; a size_t expectation would wrap).
    MemSample pinned{};
    pinned.total = 8ull << 30;
    pinned.rss = 1ull << 30;
    mb.set_sample_for_test(pinned);
    CHECK(mb.bytes() == kAutoMemMin);
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == kAutoMemMin);
}
TEST_CASE("auto memory budget: one hot PSI sample moves nothing -- two walk the bound down",
          "[node][catchup][automem]") {
    // The hysteresis: a transient PSI spike must not floor the bound -- the
    // catch-up would answer it with a full-drain wait while the machine is
    // merely noisy (the smoke run that found the wrapper bug: the startup
    // banner printed the 0.2 GiB floor on a first hot sample and the bound
    // drained the batch twice in the first 300 blocks). The wrapper derives
    // the static rule with the sample's PSI zeroed and only reacts after
    // kAutoMemPressureSamples hot samples IN A ROW, then by halves; a cool
    // sample resets and the budget jumps back at once.
    FakeSys fs{"hysteresis"};
    fs.put("proc/meminfo", "MemTotal:       197301880 kB\n");
    fs.put("proc/self/status", "VmRSS:\t   4000000 kB\nRssAnon:\t   3000000 kB\n");
    fs.put("proc/pressure/memory",
           "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n");
    MemoryBudget mb{fs.root.string()};
    mb.set_period_for_test(std::chrono::milliseconds{50});
    // The static rule on this machine is ~40.6 GiB, above the 32 GiB
    // ceiling: the budget is the ceiling, and the walk below halves FROM it.
    const size_t quiet_budget = mb.bytes();
    CHECK(quiet_budget == kAutoMemMax);
    // One hot sample: nothing moves (the raw rule would have floored here).
    fs.put("proc/pressure/memory",
           "some avg10=1.50 avg60=0.10 avg300=0.00 total=2\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n");
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == quiet_budget);
    // Two in a row: the walk begins -- one halving per re-read.
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == quiet_budget / 2);
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == quiet_budget / 4);
    // A cool sample resets: the static rule takes over and the budget jumps
    // back at once (up moves are immediate).
    fs.put("proc/pressure/memory",
           "some avg10=0.00 avg60=0.05 avg300=0.00 total=3\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n");
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == quiet_budget);
    // A single hot sample after the reset again moves nothing.
    fs.put("proc/pressure/memory",
           "some avg10=2.00 avg60=0.10 avg300=0.00 total=4\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n");
    std::this_thread::sleep_for(std::chrono::milliseconds{70});
    CHECK(mb.bytes() == quiet_budget);
}
