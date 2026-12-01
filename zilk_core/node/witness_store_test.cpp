// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/witness_store.hpp>

#include <nlohmann/json.hpp>

using namespace zilkworm::host;

namespace {
struct Tmp {
    std::filesystem::path dir;
    explicit Tmp() {
        // The pid too: ctest runs each case in its own process, in parallel.
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_ws_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    ~Tmp() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
};
Bytes wit(uint64_t b, size_t n) { return Bytes(n, static_cast<uint8_t>(b & 0xFF)); }

std::filesystem::path seg(const Tmp& t, int i) { return t.dir / ("witnesses." + std::to_string(i) + ".log"); }

uintmax_t size_of(const std::filesystem::path& p) {
    std::error_code ec;
    const auto n = std::filesystem::file_size(p, ec);
    return ec ? 0 : n;
}

void append_bytes(const std::filesystem::path& p, const void* d, size_t n) {
    std::FILE* f = std::fopen(p.c_str(), "ab");
    REQUIRE(f != nullptr);
    std::fwrite(d, 1, n, f);
    std::fclose(f);
}

void write_at(const std::filesystem::path& p, uint64_t off, const Bytes& d) {
    const int fd = ::open(p.c_str(), O_WRONLY);
    REQUIRE(fd >= 0);
    REQUIRE(::pwrite(fd, d.data(), d.size(), static_cast<off_t>(off)) == static_cast<ssize_t>(d.size()));
    ::close(fd);
}

// Stage then persist, the way the pipeline does it: the first when the block is
// valid, the second once it has landed.
void land(WitnessStore& s, uint64_t b, size_t n = 100, uint8_t tag = 0) {
    s.stage(b, Bytes(n, tag != 0 ? tag : static_cast<uint8_t>(b & 0xFF)));
    REQUIRE(s.persist(b));
}

int tag_of(const std::optional<Bytes>& w) { return w ? int{(*w)[0]} : -1; }

// ---------------------------------------------------------------------------
// A log record, written independently of the store so that a change to the
// format fails here first (witness_store.cpp has the layout). 44-byte header:
// magic "ZWR2", kind, seq, lo, hi, len, body crc, header crc; then the body.
// ---------------------------------------------------------------------------
uint32_t crc32_ref(const uint8_t* p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c & 1u) ? (c >> 1) ^ 0xEDB88320u : c >> 1;
    }
    return ~c;
}

Bytes record(uint32_t kind, uint64_t seq, uint64_t lo, uint64_t hi, const Bytes& body, bool good_hcrc = true,
             std::optional<uint32_t> len_override = std::nullopt) {
    Bytes h(44, 0);
    auto le = [&](size_t off, uint64_t v, int n) {
        for (int i = 0; i < n; ++i) h[off + static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    };
    h[0] = 'Z'; h[1] = 'W'; h[2] = 'R'; h[3] = '2';
    le(4, kind, 4);
    le(8, seq, 8);
    le(16, lo, 8);
    le(24, hi, 8);
    le(32, len_override.value_or(static_cast<uint32_t>(body.size())), 4);
    le(36, crc32_ref(body.data(), body.size()), 4);
    le(40, crc32_ref(h.data(), 40) ^ (good_hcrc ? 0u : 1u), 4);
    h.append(body);
    return h;
}
constexpr uint32_t kWitness = 1, kErase = 2;

// A record's size on disk for a body of n bytes.
constexpr size_t rec_size(size_t n) { return 44 + n; }

#ifdef __linux__
// Bytes this process has read through read(2)/pread(2): what a lookup costs in I/O.
std::optional<uint64_t> rchar() {
    std::ifstream f("/proc/self/io");
    std::string k;
    uint64_t v = 0;
    while (f >> k >> v) {
        if (k == "rchar:") return v;
    }
    return std::nullopt;
}

// Caps the address space for a scope, so an allocation sized by a damaged length
// fails the test instead of quietly succeeding on a machine with memory to spare.
struct AddressSpaceCap {
    rlimit saved{};
    bool applied{false};  //!< false where the sandbox refuses setrlimit
    explicit AddressSpaceCap(size_t headroom) {
        ::getrlimit(RLIMIT_AS, &saved);
        unsigned long pages = 0;
        std::ifstream f("/proc/self/statm");
        f >> pages;
        rlimit r = saved;
        r.rlim_cur = pages * static_cast<unsigned long>(::sysconf(_SC_PAGESIZE)) + headroom;
        if (saved.rlim_max != RLIM_INFINITY && r.rlim_cur > saved.rlim_max) r.rlim_cur = saved.rlim_max;
        applied = ::setrlimit(RLIMIT_AS, &r) == 0;
        if (!applied) WARN("setrlimit(RLIMIT_AS) is refused here: the allocation bound is not enforced");
    }
    ~AddressSpaceCap() { ::setrlimit(RLIMIT_AS, &saved); }
};

// Caps the size of a file this process may write, so a write fails the way a full
// disk or a file-size limit makes it fail. SIGXFSZ is ignored for the scope: its
// default action ends the process.
struct FileSizeCap {
    rlimit saved{};
    void (*old_handler)(int){nullptr};
    bool applied{false};  //!< false where the sandbox refuses setrlimit
    explicit FileSizeCap(rlim_t bytes) {
        ::getrlimit(RLIMIT_FSIZE, &saved);
        old_handler = std::signal(SIGXFSZ, SIG_IGN);
        rlimit r = saved;
        r.rlim_cur = bytes;
        applied = ::setrlimit(RLIMIT_FSIZE, &r) == 0;
    }
    void lift() { ::setrlimit(RLIMIT_FSIZE, &saved); }
    ~FileSizeCap() {
        lift();
        std::signal(SIGXFSZ, old_handler);
    }
};
#endif
}  // namespace

// ============================================================================
// The dump mode (the two-argument constructor)
// ============================================================================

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

TEST_CASE("WitnessStore dump mode: an unwind takes the blocks out of the dump too",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir};
        for (uint64_t b = 1; b <= 8; ++b) s.put(b, wit(b, 64));  // the 8th put dumps 1..8
        REQUIRE(std::filesystem::exists(t.dir / "witnesses.dat"));
        s.erase_from(6);
        CHECK_FALSE(s.get(6).has_value());
        CHECK_FALSE(s.get(8).has_value());
        CHECK(s.get(5).has_value());
    }
    WitnessStore s2{8, t.dir};
    CHECK_FALSE(s2.get(6).has_value());
    CHECK_FALSE(s2.get(8).has_value());
    CHECK(s2.get(5).has_value());
}

TEST_CASE("WitnessStore dump mode: a damaged length in the dump allocates nothing",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir};
        for (uint64_t b = 1; b <= 4; ++b) s.put(b, wit(b, 64));
    }
    // witnesses.dat: "ZWW1", count, then (block, len, bytes)*. Make the first length enormous.
    const uint8_t huge[4] = {0xFF, 0xFF, 0xFF, 0xF0};
    write_at(t.dir / "witnesses.dat", 4 + 4 + 8, Bytes{huge, 4});
#ifdef __linux__
    AddressSpaceCap cap{256u << 20};
#endif
    WitnessStore s2{4, t.dir};  // must not throw
    CHECK(s2.resident() == 0);
    CHECK_FALSE(s2.get(1).has_value());
}

// ============================================================================
// The incremental log
// ============================================================================

TEST_CASE("WitnessStore incremental mode appends per block, rotates two segments, survives restart",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir, /*incremental=*/true};
        for (uint64_t b = 1; b <= 11; ++b) {
            CHECK_FALSE(s.stage(b, wit(b, 50 + b)));  // never a dump due
            CHECK(s.persist(b));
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
    // Nothing is read into memory at startup, only indexed: everything the log
    // holds is served from it.
    CHECK(s2.resident() == 0);
    for (uint64_t b = 5; b <= 11; ++b) {
        auto w = s2.get(b);
        REQUIRE(w.has_value());
        CHECK(w->size() == 50 + b);
        CHECK((*w)[0] == static_cast<uint8_t>(b));
    }
    CHECK_FALSE(s2.get(4).has_value());  // its segment was truncated by the rotation
    // Appending continues where it left off.
    s2.stage(12, wit(12, 62));
    s2.persist(12);
    WitnessStore s3{4, t.dir, true};
    REQUIRE(s3.get(12).has_value());
    CHECK(s3.get(12)->size() == 62);
    CHECK(s3.get(11)->size() == 61);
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
    const auto good = size_of(seg(t, 0));
    // A crash mid-append: a header and part of the body, no trailing length.
    {
        const Bytes whole = record(kWitness, 4, 4, 0, wit(4, 40));
        append_bytes(seg(t, 0), whole.data(), whole.size() - 20);
    }
    WitnessStore s2{8, t.dir, true};
    CHECK_FALSE(s2.get(4).has_value());
    CHECK(s2.get(3).has_value());
    CHECK(size_of(seg(t, 0)) == good);  // the torn tail is cut
}

TEST_CASE("WitnessStore incremental mode appends after a cut torn tail", "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        s.stage(1, wit(1, 40));
        s.persist(1);
    }
    {
        const uint8_t junk[5] = {9, 9, 9, 9, 9};
        append_bytes(seg(t, 0), junk, sizeof junk);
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

// ---- a reorg must not leave the old branch's witnesses behind ----

TEST_CASE("WitnessStore an unwind drops the witnesses above it, and a restart agrees with the process",
          "[node][witness][reorg]") {
    Tmp t;
    const int kA = 0xA0, kB = 0xB0, kC = 0xC0;
    auto tag = [](int base, uint64_t b) { return static_cast<uint8_t>(base + static_cast<int>(b)); };
    auto check = [&](WitnessStore& s) {
        // Block 9 is common to both branches; 10 and 11 are the new branch's.
        REQUIRE(s.get(9).has_value());
        CHECK(tag_of(s.get(9)) == tag(kA, 9));
        REQUIRE(s.get(10).has_value());
        CHECK(tag_of(s.get(10)) == tag(kB, 10));
        REQUIRE(s.get(11).has_value());
        CHECK(tag_of(s.get(11)) == tag(kB, 11));
        for (uint64_t b = 12; b <= 17; ++b) {
            REQUIRE(s.get(b).has_value());
            CHECK(tag_of(s.get(b)) == tag(kC, b));
        }
    };
    {
        WitnessStore s{6, t.dir, true};
        for (uint64_t b = 8; b <= 11; ++b) land(s, b, 64, tag(kA, b));
        // The CL reorgs to a branch that forks after block 9.
        s.erase_from(10);
        CHECK_FALSE(s.get(10).has_value());  // not the old branch's, not served at all
        CHECK_FALSE(s.get(11).has_value());
        CHECK(tag_of(s.get(9)) == tag(kA, 9));
        for (uint64_t b = 10; b <= 11; ++b) land(s, b, 64, tag(kB, b));
        for (uint64_t b = 12; b <= 17; ++b) land(s, b, 64, tag(kC, b));
        // 10 and 11 have rolled out of memory (6 residents: 12..17): the log must
        // answer with the new branch's, not the first record it holds for the height.
        CHECK(s.resident() == 6);
        check(s);
    }
    WitnessStore s2{6, t.dir, true};
    check(s2);  // and a restart serves exactly what the process did
}

TEST_CASE("WitnessStore an unwind with nothing yet stored in its place still holds after a restart",
          "[node][witness][reorg]") {
    Tmp t;
    {
        WitnessStore s{6, t.dir, true};
        for (uint64_t b = 8; b <= 11; ++b) land(s, b);
        s.erase_from(10);
    }
    WitnessStore s{6, t.dir, true};
    CHECK(s.get(8).has_value());
    CHECK(s.get(9).has_value());
    CHECK_FALSE(s.get(10).has_value());  // the tombstone, not the absence of a replacement
    CHECK_FALSE(s.get(11).has_value());
    // The next block at that height goes in beside the dead records, and wins.
    land(s, 10, 100, 0xBB);
    WitnessStore s2{6, t.dir, true};
    CHECK(tag_of(s2.get(10)) == 0xBB);
    CHECK_FALSE(s2.get(11).has_value());
}

TEST_CASE("WitnessStore a block re-executed after a lost commit supersedes the record it left",
          "[node][witness][reorg]") {
    // SAFE_NOSYNC can lose a commit that the log kept; the block is then executed
    // again, and nothing told the store. Two records for one height, the later wins.
    Tmp t;
    {
        WitnessStore s{6, t.dir, true};
        for (uint64_t b = 8; b <= 10; ++b) land(s, b, 64, static_cast<uint8_t>(0xA0 + b));
        land(s, 10, 64, 0xBA);
        for (uint64_t b = 11; b <= 17; ++b) land(s, b);
        CHECK(tag_of(s.get(10)) == 0xBA);  // from the log, memory holds 12..17
    }
    WitnessStore s2{6, t.dir, true};
    CHECK(tag_of(s2.get(10)) == 0xBA);
}

TEST_CASE("WitnessStore erase after a failed commit drops the older record for the height, across a restart",
          "[node][witness][reorg]") {
    Tmp t;
    {
        WitnessStore s{6, t.dir, true};
        land(s, 9);
        land(s, 10, 64, 0xA0);
        s.stage(10, wit(10, 64));  // re-executed...
        s.erase(10);               // ...and its commit failed
        CHECK_FALSE(s.get(10).has_value());
        CHECK(s.get(9).has_value());
    }
    WitnessStore s2{6, t.dir, true};
    CHECK_FALSE(s2.get(10).has_value());
    CHECK(s2.get(9).has_value());
}

TEST_CASE("WitnessStore erase of a block that never reached the log writes nothing", "[node][witness]") {
    Tmp t;
    WitnessStore s{6, t.dir, true};
    land(s, 1);
    const auto before = size_of(seg(t, 0));
    s.stage(2, wit(2, 64));
    s.erase(2);
    s.erase_from(5);  // nothing at or above 5
    CHECK(size_of(seg(t, 0)) == before);
}

TEST_CASE("WitnessStore::unwound_to reaches every live store, and only what is above", "[node][witness][reorg]") {
    Tmp a, b;
    WitnessStore sa{6, a.dir, true};
    for (uint64_t n = 5; n <= 9; ++n) land(sa, n);
    {
        WitnessStore sb{6, b.dir, true};
        for (uint64_t n = 5; n <= 9; ++n) land(sb, n);
        WitnessStore::unwound_to(7);
        for (uint64_t n = 5; n <= 7; ++n) CHECK(sb.get(n).has_value());
        for (uint64_t n = 8; n <= 9; ++n) CHECK_FALSE(sb.get(n).has_value());
    }
    // sb is gone: unwinding must not reach for it.
    WitnessStore::unwound_to(6);
    CHECK(sa.get(6).has_value());
    CHECK_FALSE(sa.get(7).has_value());
    WitnessStore::unwound_to(UINT64_MAX);  // nothing above the top
    CHECK(sa.get(6).has_value());
}

// ---- the active segment is the newest, not the one with the highest block ----

TEST_CASE("WitnessStore a reorg at a rotation boundary survives restarts", "[node][witness][reorg]") {
    Tmp t;
    const size_t body = 100;
    {
        WitnessStore s{4, t.dir, true};
        for (uint64_t b = 1; b <= 4; ++b) land(s, b, body, static_cast<uint8_t>(0xA0 + b));  // segment 0: full
        s.erase_from(3);
        land(s, 3, body, 0xB3);  // rotates: segment 1 gets the new branch
        land(s, 4, body, 0xB4);
        CHECK(tag_of(s.get(3)) == 0xB3);
    }
    const auto s0 = size_of(seg(t, 0));
    const auto s1 = size_of(seg(t, 1));
    CHECK(s1 > 0);
    for (int restart = 0; restart < 3; ++restart) {
        WitnessStore s{4, t.dir, true};
        // The old code flipped to segment 1 here and truncated it: the only copy of
        // the canonical replacements.
        CHECK(size_of(seg(t, 0)) == s0);
        CHECK(size_of(seg(t, 1)) == s1);
        CHECK(tag_of(s.get(3)) == 0xB3);
        CHECK(tag_of(s.get(4)) == 0xB4);
        CHECK(tag_of(s.get(2)) == 0xA2);
        CHECK(tag_of(s.get(1)) == 0xA1);
    }
}

TEST_CASE("WitnessStore opening never truncates a full active segment, nor with a smaller keep",
          "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 12; ++b) land(s, b);  // segment 0: 1..8, segment 1: 9..12
    }
    const auto s0 = size_of(seg(t, 0));
    const auto s1 = size_of(seg(t, 1));
    {
        WitnessStore s{4, t.dir, true};  // --keep-witness lowered: both segments are over it
        CHECK(size_of(seg(t, 0)) == s0);
        CHECK(size_of(seg(t, 1)) == s1);
        for (uint64_t b = 1; b <= 12; ++b) CHECK(s.get(b).has_value());
        land(s, 13);  // the room is made when something needs it, not before
        CHECK(s.get(13).has_value());
        CHECK(s.get(9).has_value());
    }
    WitnessStore s{4, t.dir, true};
    CHECK(s.get(13).has_value());
    CHECK(s.get(12).has_value());
}

TEST_CASE("WitnessStore the active segment is picked by append order when the lower blocks are newest",
          "[node][witness][reorg]") {
    // After a deep unwind the newest records carry the lowest block numbers, and
    // the segment holding the highest block is the older one.
    Tmp t;
    {
        WitnessStore s{3, t.dir, true};
        for (uint64_t b = 20; b <= 22; ++b) land(s, b);  // segment 0, full
        s.erase_from(11);                                // unwound to 10
        for (uint64_t b = 10; b <= 11; ++b) land(s, b);  // rotation: segment 1 has two of its three
    }
    const auto s0 = size_of(seg(t, 0));
    const auto s1 = size_of(seg(t, 1));
    {
        WitnessStore s{3, t.dir, true};
        land(s, 12);  // segment 1 is the newest: it takes the third
        CHECK(size_of(seg(t, 0)) == s0);
        CHECK(size_of(seg(t, 1)) > s1);
        CHECK(s.get(10).has_value());
        CHECK(s.get(12).has_value());
        CHECK_FALSE(s.get(21).has_value());  // unwound
    }
}

// ---- zeros, tears and legacy files are never data ----

TEST_CASE("WitnessStore a zero-filled tail is cut, and does not rotate or truncate anything",
          "[node][witness][crash]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 12; ++b) land(s, b);  // segment 0: 1..8; segment 1: 9..12
    }
    const auto s0 = size_of(seg(t, 0));
    const auto s1 = size_of(seg(t, 1));
    const Bytes zeros(4096, 0);
    append_bytes(seg(t, 1), zeros.data(), zeros.size());
    {
        WitnessStore s{8, t.dir, true};
        // 4096 zero bytes used to parse as 256 empty records, which "filled" the
        // newer segment and made the constructor truncate the older one.
        CHECK(size_of(seg(t, 0)) == s0);
        CHECK(size_of(seg(t, 1)) == s1);
        for (uint64_t b = 1; b <= 12; ++b) CHECK(s.get(b).has_value());
        CHECK_FALSE(s.get(0).has_value());  // no phantom block 0
        land(s, 13);                        // lands right after the last good record
    }
    WitnessStore s{8, t.dir, true};
    for (uint64_t b = 1; b <= 13; ++b) CHECK(s.get(b).has_value());
}

TEST_CASE("WitnessStore a well-formed header that claims an empty witness is not a witness", "[node][witness][crash]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        land(s, 1);
        land(s, 2);
    }
    const auto good = size_of(seg(t, 0));
    const Bytes empty = record(kWitness, 3, 3, 0, Bytes{});
    append_bytes(seg(t, 0), empty.data(), empty.size());
    WitnessStore s{8, t.dir, true};
    CHECK_FALSE(s.get(3).has_value());
    CHECK(size_of(seg(t, 0)) == good);
    // Nor is a record of a kind nobody writes.
    const Bytes odd = record(9, 3, 3, 0, wit(3, 10));
    append_bytes(seg(t, 0), odd.data(), odd.size());
    WitnessStore s2{8, t.dir, true};
    CHECK_FALSE(s2.get(3).has_value());
    CHECK(size_of(seg(t, 0)) == good);
}

TEST_CASE("WitnessStore a segment of zeros, or of the previous format, is discarded", "[node][witness][crash]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir, true};
        for (uint64_t b = 1; b <= 3; ++b) land(s, b);
    }
    // Segment 1: the layout before the log had a magic: block, length, bytes, length.
    {
        Bytes old(8 + 4 + 40 + 4, 0);
        old[0] = 7;
        old[8] = 40;
        old[8 + 4 + 40] = 40;
        append_bytes(seg(t, 1), old.data(), old.size());
    }
    {
        WitnessStore s{4, t.dir, true};
        CHECK(size_of(seg(t, 1)) == 0);
        for (uint64_t b = 1; b <= 3; ++b) CHECK(s.get(b).has_value());
        CHECK_FALSE(s.get(7).has_value());
        land(s, 4);
        land(s, 5);  // the first segment is full at 4: rotation goes over the junk
    }
    WitnessStore s{4, t.dir, true};
    for (uint64_t b = 1; b <= 5; ++b) CHECK(s.get(b).has_value());
}

TEST_CASE("WitnessStore a record whose body never reached the disk is not served", "[node][witness][crash]") {
    Tmp t;
    const size_t body = 200;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 3; ++b) land(s, b, body);
    }
    // Header page persisted, body pages not: the file is the right size, the body is zeros.
    write_at(seg(t, 0), 2 * rec_size(body) + 44, Bytes(body, 0));
    {
        WitnessStore s{8, t.dir, true};
        CHECK_FALSE(s.get(3).has_value());
        CHECK(s.get(2).has_value());
        CHECK(size_of(seg(t, 0)) == 2 * rec_size(body));  // cut back to the last whole record
        land(s, 3, body, 0xEE);
    }
    WitnessStore s{8, t.dir, true};
    CHECK(tag_of(s.get(3)) == 0xEE);

    // A damaged body that is not the last record is not found out at startup; the
    // read is what refuses it.
    write_at(seg(t, 0), 44 + 10, Bytes{0, 0, 0, 0});
    WitnessStore s2{8, t.dir, true};
    CHECK_FALSE(s2.get(1).has_value());
    CHECK(s2.get(2).has_value());
    CHECK(s2.get(3).has_value());
}

TEST_CASE("WitnessStore a damaged header ends the segment there", "[node][witness][crash]") {
    Tmp t;
    const size_t body = 64;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 4; ++b) land(s, b, body);
    }
    write_at(seg(t, 0), 2 * rec_size(body) + 17, Bytes{0x55});  // inside record 3's header
    WitnessStore s{8, t.dir, true};
    CHECK(s.get(1).has_value());
    CHECK(s.get(2).has_value());
    CHECK_FALSE(s.get(3).has_value());
    CHECK_FALSE(s.get(4).has_value());
    CHECK(size_of(seg(t, 0)) == 2 * rec_size(body));
}

TEST_CASE("WitnessStore a read refuses a record that is not the one it was pointed at", "[node][witness][crash]") {
    // The log can be rotated under a reader that holds a location: the bytes
    // there are then someone else's, and may be a perfectly valid record.
    Tmp t;
    const size_t body = 80;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 5; ++b) land(s, b, body);
    }
    WitnessStore s{8, t.dir, true};
    REQUIRE(s.get(3).has_value());
    write_at(seg(t, 0), 2 * rec_size(body), record(kWitness, 777, 3, 0, Bytes(body, 0x99)));  // right block, wrong record
    CHECK_FALSE(s.get(3).has_value());
    write_at(seg(t, 0), 2 * rec_size(body), record(kWitness, 3, 4, 0, wit(3, body)));  // another block's record
    CHECK_FALSE(s.get(3).has_value());
    write_at(seg(t, 0), 2 * rec_size(body), record(kWitness, 3, 3, 0, wit(3, body)));  // the real one again
    CHECK(s.get(3).has_value());
}

TEST_CASE("WitnessStore applies a log in append order: tombstones, supersession, and which file is newer",
          "[node][witness][reorg]") {
    // A log forged record by record, so the format itself is what is checked.
    Tmp t;
    std::filesystem::create_directories(t.dir);
    auto put = [&](int segment, const Bytes& r) { append_bytes(seg(t, segment), r.data(), r.size()); };
    // Segment 1 holds the older records, segment 0 the newer: the file's number says nothing.
    put(1, record(kWitness, 1, 5, 0, Bytes(30, 0x51)));  // block 5, old
    put(1, record(kWitness, 2, 6, 0, Bytes(30, 0x61)));
    put(1, record(kWitness, 3, 7, 0, Bytes(30, 0x71)));
    put(0, record(kErase, 4, 6, 6, Bytes{}));             // block 6 erased
    put(0, record(kWitness, 5, 5, 0, Bytes(30, 0x52)));  // block 5 again, new
    put(0, record(kErase, 6, 7, UINT64_MAX, Bytes{}));   // 7 and up erased...
    put(0, record(kWitness, 7, 8, 0, Bytes(30, 0x81)));  // ...and then 8 stored
    {
        WitnessStore s{8, t.dir, true};
        CHECK(tag_of(s.get(5)) == 0x52);  // the later record, from the other file
        CHECK_FALSE(s.get(6).has_value());
        CHECK_FALSE(s.get(7).has_value());
        CHECK(tag_of(s.get(8)) == 0x81);
        land(s, 9, 30, 0x91);  // goes to segment 0, the newest, after seq 7
    }
    WitnessStore s{8, t.dir, true};
    CHECK(tag_of(s.get(9)) == 0x91);
    CHECK(tag_of(s.get(5)) == 0x52);
    // The new record is last in segment 0's own file.
    const auto size0 = size_of(seg(t, 0));
    CHECK(size0 > 0);
    CHECK(size_of(seg(t, 1)) == 3 * rec_size(30));
}

// ---- a length from the disk sizes nothing until it has been checked ----

TEST_CASE("WitnessStore a damaged length allocates nothing, at load or on a read", "[node][witness][crash]") {
    Tmp t;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 2; ++b) land(s, b);
    }
    const auto good = size_of(seg(t, 0));
    // Records that are well-formed except for a length the file cannot hold: one
    // with a correct header checksum (a forged or lucky header), one without.
    const Bytes small(10, 1);
    const Bytes huge = record(kWitness, 3, 3, 0, small, true, 0xF0000000u);
    const Bytes bad_crc = record(kWitness, 4, 4, 0, small, false, 0xF0000000u);
    append_bytes(seg(t, 0), huge.data(), 44 + 10);
    append_bytes(seg(t, 0), bad_crc.data(), 44 + 10);
#ifdef __linux__
    AddressSpaceCap cap{256u << 20};  // the old reader zero-filled 3.75 GB here
#endif
    {
        WitnessStore s{8, t.dir, true};  // must not throw
        CHECK(s.get(1).has_value());
        CHECK(s.get(2).has_value());
        CHECK_FALSE(s.get(3).has_value());
        CHECK_FALSE(s.get(4).has_value());
        CHECK(size_of(seg(t, 0)) == good);
    }
    // A length one byte past the end of the file.
    const Bytes body(30, 2);
    const Bytes whole = record(kWitness, 3, 3, 0, body);
    append_bytes(seg(t, 0), whole.data(), whole.size() - 1);
    WitnessStore s{8, t.dir, true};
    CHECK_FALSE(s.get(3).has_value());
    CHECK(size_of(seg(t, 0)) == good);
}

// ---- a miss costs nothing, a hit one record ----

#ifdef __linux__
TEST_CASE("WitnessStore a miss reads no file and a hit reads one record", "[node][witness]") {
    Tmp t;
    const size_t body = 64 * 1024;
    {
        WitnessStore s{8, t.dir, true};
        for (uint64_t b = 1; b <= 12; ++b) land(s, b, body);  // segment 0: 1..8; segment 1: 9..12
    }
    WitnessStore s{8, t.dir, true};
    const auto r0 = rchar();
    if (!r0) {
        WARN("/proc/self/io is not readable here: read volume not checked");
        return;
    }
    for (int i = 0; i < 1000; ++i) {
        (void)s.get(1000 + static_cast<uint64_t>(i));  // never existed
        (void)s.get(0);
    }
    const auto r1 = rchar();
    REQUIRE(r1);
    CHECK(*r1 - *r0 < 4096);  // only the sampling itself: the old reader read both segments per miss

    auto w = s.get(3);  // in the older segment
    REQUIRE(w.has_value());
    const auto r2 = rchar();
    REQUIRE(r2);
    CHECK(*r2 - *r1 >= body);
    CHECK(*r2 - *r1 < 2 * body);  // the record, and not its neighbours
}

TEST_CASE("WitnessStore a block that has rolled out of the log costs no read either", "[node][witness]") {
    Tmp t;
    WitnessStore s{8, t.dir, true};
    for (uint64_t b = 1; b <= 17; ++b) land(s, b, 4096);  // the 17th truncates the segment that held 1..8
    CHECK(s.get(12).has_value());
    const auto r0 = rchar();
    if (!r0) {
        WARN("/proc/self/io is not readable here: read volume not checked");
        return;
    }
    for (int i = 0; i < 200; ++i) {
        for (uint64_t b = 1; b <= 8; ++b) CHECK_FALSE(s.get(b).has_value());
    }
    const auto r1 = rchar();
    REQUIRE(r1);
    CHECK(*r1 - *r0 < 4096);
}
#endif

// ---- a block below the resident range is not the one that goes ----

TEST_CASE("WitnessStore evicts in the order blocks were staged, not by block number", "[node][witness]") {
    Tmp t;
    WitnessStore s{4, t.dir};  // memory only: nothing persists, so what is evicted is gone
    for (uint64_t b = 100; b <= 103; ++b) s.stage(b, wit(b, 64));
    // The database was restored to an earlier head: blocks are re-executed from there.
    s.stage(50, wit(50, 64));
    CHECK(s.get(50).has_value());  // the old store erased the block it had just staged
    CHECK_FALSE(s.get(100).has_value());
    for (uint64_t b = 101; b <= 103; ++b) CHECK(s.get(b).has_value());
    s.stage(51, wit(51, 64));
    CHECK_FALSE(s.get(101).has_value());
    CHECK(s.get(50).has_value());
    CHECK(s.get(51).has_value());
    CHECK(s.resident() == 4);
}

TEST_CASE("WitnessStore a block staged below the resident ones is kept, and persisted", "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir, true};
        for (uint64_t b = 100; b <= 103; ++b) land(s, b);
        s.stage(50, wit(50, 100));
        REQUIRE(s.get(50).has_value());
        CHECK(s.resident() == 4);
        CHECK(s.persist(50));  // the old store found nothing to write and said nothing
        s.stage(51, wit(51, 100));
        CHECK(s.persist(51));
        CHECK(s.resident() == 4);
        CHECK(s.get(50).has_value());
        CHECK(s.get(51).has_value());
        CHECK(s.get(100).has_value());  // rolled out of memory, still in the log
    }
    WitnessStore s{4, t.dir, true};
    CHECK(s.get(50).has_value());
    CHECK(s.get(51).has_value());
}

TEST_CASE("WitnessStore persist says so when the block is not resident or was never staged", "[node][witness]") {
    Tmp t;
    WitnessStore s{2, t.dir, true};
    CHECK_FALSE(s.persist(5));  // never staged
    s.stage(1, wit(1, 10));
    s.stage(2, wit(2, 10));
    s.stage(3, wit(3, 10));  // evicts 1
    CHECK_FALSE(s.persist(1));
    CHECK(s.persist(2));
    CHECK_FALSE(s.stage(7, Bytes{}));  // an empty witness is not a witness
    CHECK_FALSE(s.get(7).has_value());
}

// ---- one buffer, shared ----

TEST_CASE("WitnessStore residents are shared, not copied, and get() copies outside the locks", "[node][witness]") {
    Tmp t;
    WitnessStore s{4, t.dir, true};
    s.stage(1, wit(1, 1000));
    const auto a = s.get_shared(1);
    const auto b = s.get_shared(1);
    REQUIRE(a);
    CHECK(a.get() == b.get());
    CHECK(a->size() == 1000);
    auto copy = s.get(1);
    REQUIRE(copy.has_value());
    CHECK(*copy == *a);
    // A holder keeps its witness across the store dropping it.
    s.erase(1);
    CHECK_FALSE(s.get(1).has_value());
    CHECK(a->size() == 1000);
}

// ---- put(), the counter, the legacy dump ----

TEST_CASE("WitnessStore put() persists in incremental mode", "[node][witness]") {
    Tmp t;
    {
        WitnessStore s{4, t.dir, true};
        s.put(1, wit(1, 64));
        s.put(2, wit(2, 64));
        CHECK(s.dumps() == 2);
    }
    WitnessStore s{4, t.dir, true};
    CHECK(s.get(1).has_value());
    CHECK(s.get(2).has_value());
}

TEST_CASE("WitnessStore removes the legacy dump when it goes incremental", "[node][witness]") {
    Tmp t;
    {
        WitnessStore d{4, t.dir};  // the dump mode, as the loop's early iterations ran
        for (uint64_t b = 1; b <= 4; ++b) d.put(b, wit(b, 64));
    }
    REQUIRE(std::filesystem::exists(t.dir / "witnesses.dat"));
    append_bytes(t.dir / "witnesses.dat.tmp", "x", 1);
    WitnessStore s{4, t.dir, true};
    CHECK_FALSE(std::filesystem::exists(t.dir / "witnesses.dat"));
    CHECK_FALSE(std::filesystem::exists(t.dir / "witnesses.dat.tmp"));
    CHECK_FALSE(s.get(2).has_value());
}

// ---- a failed write must not strand the records after it ----

#ifdef __linux__
TEST_CASE("WitnessStore a short write is cut back and later records stay readable", "[node][witness][crash]") {
    Tmp t;
    const size_t body = 64 * 1024;
    {
        WitnessStore s{8, t.dir, true};
        land(s, 1, body);
        land(s, 2, body);
        const auto before = size_of(seg(t, 0));
        {
            FileSizeCap cap{static_cast<rlim_t>(before + 100 * 1024)};  // room for one more, not two
            if (!cap.applied) {
                WARN("setrlimit(RLIMIT_FSIZE) is refused here: the failed write is not exercised");
                return;
            }
            s.stage(3, Bytes(2 * body, 3));
            CHECK_FALSE(s.persist(3));            // a short write, then EFBIG
            CHECK(size_of(seg(t, 0)) == before);  // no torn record left behind
            cap.lift();
        }
        land(s, 4, body);  // space again
        land(s, 5, body);
        CHECK(s.get(3).has_value());  // still served from memory: it landed in the database
    }
    WitnessStore s{8, t.dir, true};
    const uint64_t kept[] = {1, 2, 4, 5};
    for (uint64_t b : kept) CHECK(s.get(b).has_value());  // the old store lost 4 and 5 here
    CHECK_FALSE(s.get(3).has_value());
}
#endif

TEST_CASE("WitnessStore persist reports a directory it cannot write, and never throws", "[node][witness][crash]") {
    Tmp t;
    WitnessStore s{4, t.dir, true};
    land(s, 1);
    std::filesystem::remove_all(t.dir);
    s.stage(2, wit(2, 64));
    CHECK_FALSE(s.persist(2));
    CHECK(s.get(2).has_value());  // still served from memory
    CHECK(s.get(1).has_value());
    s.erase_from(1);              // and the rest of the surface keeps working
    CHECK_FALSE(s.get(2).has_value());
}

// ---- readers racing the writer ----

TEST_CASE("WitnessStore readers never see a torn or foreign record while the log rotates", "[node][witness][concurrency]") {
    Tmp t;
    constexpr uint64_t kBlocks = 600;
    WitnessStore s{6, t.dir, true};
    std::atomic<bool> done{false};
    std::atomic<int> bad{0};
    std::atomic<uint64_t> hits{0};
    auto expect = [](uint64_t b) { return Bytes(300 + b % 13, static_cast<uint8_t>(b & 0xFF)); };
    std::vector<std::thread> readers;
    for (int r = 0; r < 3; ++r) {
        readers.emplace_back([&, r] {
            uint64_t x = static_cast<uint64_t>(r) * 7919 + 1;
            while (!done.load()) {
                x = x * 6364136223846793005ull + 1442695040888963407ull;
                const uint64_t b = 1 + (x >> 33) % kBlocks;
                const auto w = s.get(b);
                if (w) {
                    ++hits;
                    if (*w != expect(b)) ++bad;
                }
                (void)s.dumps();
                (void)s.resident();
            }
        });
    }
    for (uint64_t b = 1; b <= kBlocks; ++b) {
        s.stage(b, expect(b));
        REQUIRE(s.persist(b));
        if (b % 97 == 0) s.erase_from(b - 3);  // unwinds in the middle of it
    }
    done = true;
    for (auto& th : readers) th.join();
    CHECK(bad.load() == 0);
    CHECK(hits.load() > 0);
}

// ============================================================================
// Which block a witness is for, and how the diff port serves it
// ============================================================================

namespace {
using nlohmann::json;

// An MFBD envelope as the node writes one, around a block with the given number
// and parent. `tag` varies the header, so two witnesses at one height are two
// different blocks, as they are on two branches. `padding` makes the witness
// larger without touching what it says: bytes after the bundle are not read.
struct Witness {
    uint64_t number{0};
    evmc::bytes32 hash{};
    evmc::bytes32 parent{};
    Bytes mfbd;
};

Witness make_witness(uint64_t number, const evmc::bytes32& parent, uint8_t tag = 0, size_t padding = 0) {
    silkworm::Block block;
    block.header.number = number;
    block.header.parent_hash = parent;
    block.header.extra_data = Bytes(1, tag);
    block.header.timestamp = 1'700'000'000 + number;
    block.header.gas_limit = 30'000'000;
    block.header.base_fee_per_gas = 7;
    Bytes block_rlp, genesis_rlp;
    silkworm::rlp::encode(block_rlp, block);
    silkworm::rlp::encode(genesis_rlp, silkworm::Block{});
    const std::array<silkworm::ByteView, 1> blocks{silkworm::ByteView{block_rlp}};
    const std::vector<uint8_t> bundle = zilkworm::build_flat_bundle(
        silkworm::ByteView{genesis_rlp}, std::span<const silkworm::ByteView>{blocks}, silkworm::ByteView{}, {}, {},
        "Mainnet");
    Witness w;
    w.number = number;
    w.hash = block.header.hash();
    w.parent = parent;
    w.mfbd.resize(zilkworm::kInputHeaderSizeMFBD);
    const uint32_t magic = zilkworm::kInputMagicMFBD, version = zilkworm::kInputVersionMFBD;
    const uint64_t n_bundles = 1;
    std::memcpy(w.mfbd.data(), &magic, 4);
    std::memcpy(w.mfbd.data() + 4, &version, 4);
    std::memcpy(w.mfbd.data() + 8, &n_bundles, 8);
    w.mfbd.append(bundle.data(), bundle.size());
    w.mfbd.append(padding, uint8_t{0});
    return w;
}

evmc::bytes32 hash_of(uint8_t n) {
    evmc::bytes32 h{};
    for (int i = 0; i < 32; ++i) h.bytes[i] = static_cast<uint8_t>(n + i);
    return h;
}

std::string hex(const evmc::bytes32& h) { return silkworm::to_hex(silkworm::ByteView{h.bytes, 32}, true); }

struct TempDb {
    std::filesystem::path path;
    std::unique_ptr<HostDb> db;
    explicit TempDb() {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_ws_db_" + std::to_string(::getpid()) + "_" + std::to_string(seq++) + ".mdbx");
        cleanup();
        HostDb::Options o{};
        o.map_size = 256ull << 20;  // tests do not need 2 TB of address space
        o.retention = 8;
        auto opened = HostDb::open(path, o);
        REQUIRE(opened.has_value());
        db = std::move(*opened);
    }
    ~TempDb() {
        db.reset();
        cleanup();
    }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    //! The database holds these canonical blocks, the highest being the head.
    void set_chain(const std::map<uint64_t, evmc::bytes32>& canonical) {
        auto txn = db->begin_write();
        REQUIRE(txn.has_value());
        Meta m = db->get_meta(*txn);
        m.head = canonical.rbegin()->first;
        m.head_hash = canonical.rbegin()->second;
        REQUIRE(db->put_meta(*txn, m).has_value());
        for (const auto& [n, h] : canonical) REQUIRE(db->put_canonical(*txn, n, h).has_value());
        REQUIRE(txn->commit().has_value());
    }
};

//! The database holds blocks 1..n, each with the undo record an unwind needs.
void commit_chain(HostDb& db, uint64_t n_blocks) {
    evmc::address a{};
    a.bytes[19] = 1;
    for (uint64_t n = 1; n <= n_blocks; ++n) {
        auto w = db.begin_write();
        REQUIRE(w.has_value());
        BlockWriteSet s{};
        s.number = n;
        s.block_hash = hash_of(static_cast<uint8_t>(n));
        s.state_root = hash_of(static_cast<uint8_t>(n + 100));
        s.header.number = n;
        s.header.state_root = s.state_root;
        AccountRow row{};
        row.nonce = n;
        row.balance = n * 10;
        s.accounts.emplace_back(a, row);
        AccountRow before{};
        before.nonce = n - 1;
        before.balance = (n - 1) * 10;
        s.undo.accounts.emplace_back(a, n == 1 ? std::nullopt : std::optional<AccountRow>{before});
        REQUIRE(db.commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
}

json call(DiffApi& api, const json& req) { return json::parse(api.handle(req.dump())); }
json get_witness(uint64_t n, int id = 1) {
    return {{"jsonrpc", "2.0"}, {"id", id}, {"method", "z6m_getWitness"}, {"params", json::array({n})}};
}

//! A diff API over a database whose canonical chain is 8..10, serving what `held` holds.
struct Served {
    TempDb db;
    Tmp dir;
    std::map<uint64_t, Bytes> held;
    std::atomic<int> fetches{0};
    std::unique_ptr<DiffApi> api;
    Witness w8, w9, w10, w10b, w11, w11b, w12;

    explicit Served(uint64_t batch_budget = 32ull << 20) {
        w8 = make_witness(8, hash_of(7));
        w9 = make_witness(9, w8.hash);
        w10 = make_witness(10, w9.hash);
        w10b = make_witness(10, w9.hash, 1);  // the same height on another branch
        w11 = make_witness(11, w10.hash);
        w11b = make_witness(11, w10b.hash);
        w12 = make_witness(12, w11.hash);
        db.set_chain({{8, w8.hash}, {9, w9.hash}, {10, w10.hash}});
        DiffApiConfig cfg;
        cfg.cache_dir = dir.dir / "cache";
        cfg.max_batch_witness_bytes = batch_budget;
        api = std::make_unique<DiffApi>(*db.db, cfg);
        api->set_witness_source([this](uint64_t n) -> std::optional<Bytes> {
            ++fetches;
            const auto it = held.find(n);
            if (it == held.end()) return std::nullopt;
            return it->second;
        });
    }
};
}  // namespace

TEST_CASE("witness_block reads the block an MFBD is for", "[node][witness][diff]") {
    const auto w = make_witness(42, hash_of(1), 5);
    const auto wb = witness_block(silkworm::ByteView{w.mfbd});
    REQUIRE(wb.has_value());
    CHECK(wb->number == 42);
    CHECK(wb->hash == w.hash);
    CHECK(wb->parent_hash == hash_of(1));
    // A different block at the same height is a different witness.
    CHECK(witness_block(silkworm::ByteView{make_witness(42, hash_of(1), 6).mfbd})->hash != w.hash);
    // Anything that is not an envelope around a block is nothing, and a cut one never crashes.
    CHECK_FALSE(witness_block(silkworm::ByteView{}).has_value());
    CHECK_FALSE(witness_block(silkworm::ByteView{wit(1, 300)}).has_value());
    for (size_t n = 0; n < w.mfbd.size(); n += 7) (void)witness_block(silkworm::ByteView{w.mfbd.data(), n});
    CHECK_FALSE(witness_block(silkworm::ByteView{w.mfbd.data(), 16 + 56}).has_value());
    Bytes bad = w.mfbd;
    bad[0] ^= 1;  // envelope magic
    CHECK_FALSE(witness_block(silkworm::ByteView{bad}).has_value());
    bad = w.mfbd;
    bad[8] = 0;  // no bundles
    CHECK_FALSE(witness_block(silkworm::ByteView{bad}).has_value());
}

TEST_CASE("witness_block agrees with the witness the node's own assembler writes", "[node][witness][diff]") {
    silkworm::BlockHeader parent;
    parent.number = 76;
    silkworm::Block block;
    block.header.number = 77;
    block.header.parent_hash = parent.hash();
    block.header.base_fee_per_gas = 9;
    BundleInputs in;
    zilkworm::DirectState::AccountInfo account{};
    account.addr.bytes[19] = 1;
    in.accounts.push_back(account);
    in.ancestors.push_back(parent);
    silkworm::rlp::encode(in.genesis_rlp, silkworm::Block{});
    Bytes block_rlp;
    silkworm::rlp::encode(block_rlp, block);
    in.block_rlps.push_back(block_rlp);
    auto built = assemble_mfbd(std::move(in));
    REQUIRE(built.has_value());
    const auto wb = witness_block(silkworm::ByteView{*built});
    REQUIRE(wb.has_value());
    CHECK(wb->number == 77);
    CHECK(wb->hash == block.header.hash());
    CHECK(wb->parent_hash == parent.hash());
}

TEST_CASE("z6m_getWitness names the block the witness is for", "[node][witness][diff]") {
    Served s;
    s.held[10] = s.w10.mfbd;
    const auto r = call(*s.api, get_witness(10));
    REQUIRE(r.contains("result"));
    REQUIRE(r["result"].is_object());
    CHECK(r["result"]["block"] == 10);
    CHECK(r["result"]["hash"] == hex(s.w10.hash));
    CHECK(r["result"]["bytes"] == s.w10.mfbd.size());
    CHECK(r["result"]["witness"] == silkworm::to_hex(silkworm::ByteView{s.w10.mfbd}, true));
    // Not retained is null, as before.
    CHECK(call(*s.api, get_witness(9))["result"].is_null());
}

//! An overlay that knows only a hash index, as the no-commit overlay does for the blocks it executed.
struct HashIndexOverlay final : HostDb::Overlay {
    std::map<evmc::bytes32, uint64_t> index;
    Hit account(const evmc::address&, AccountRow&) const noexcept override { return Hit::kNone; }
    Hit storage(const evmc::address&, const evmc::bytes32&, evmc::bytes32&) const noexcept override { return Hit::kNone; }
    std::shared_ptr<const Bytes> code(const evmc::bytes32&) const noexcept override { return nullptr; }
    std::shared_ptr<const Bytes> node(const evmc::bytes32&) const noexcept override { return nullptr; }
    NodeAt node_at(const evmc::bytes32&, std::span<const uint8_t>) const noexcept override { return {}; }
    std::shared_ptr<const Bytes> body(const evmc::bytes32&) const noexcept override { return nullptr; }
    std::optional<uint64_t> number_by_hash(const evmc::bytes32& h) const noexcept override {
        const auto it = index.find(h);
        if (it == index.end()) return std::nullopt;
        return it->second;
    }
};

TEST_CASE("no-commit mode serves the witnesses of blocks the overlay holds above the frozen database head",
          "[node][witness][diff][nocommit]") {
    Served s;  // head 10, never moves
    HashIndexOverlay ov;
    ov.index[s.w11.hash] = 11;
    ov.index[s.w12.hash] = 12;
    s.held[12] = s.w12.mfbd;
    CHECK_FALSE(s.api->get("/witness/12").has_value());  // committing node: only head+1
    s.db.db->set_never_commit(true);
    s.db.db->set_overlay(&ov);
    CHECK(call(*s.api, get_witness(12))["result"].is_object());
    CHECK(s.api->get("/witness/12").has_value());
    s.held.clear();
    s.held[12] = s.w11.mfbd;  // not the block that was asked for
    CHECK_FALSE(s.api->get("/witness/12").has_value());
    s.held[12] = s.w12.mfbd;
    ov.index.erase(s.w12.hash);  // a block the overlay does not hold
    CHECK_FALSE(s.api->get("/witness/12").has_value());
    s.db.db->set_overlay(nullptr);
}

TEST_CASE("the diff port refuses a witness for a block the database does not hold canonical",
          "[node][witness][diff][reorg]") {
    Served s;  // canonical 8..10, head 10
    auto served = [&](uint64_t n, const Witness& w) {
        s.held.clear();
        s.held[n] = w.mfbd;
        const bool rpc = call(*s.api, get_witness(n))["result"].is_object();
        const bool get = s.api->get("/witness/" + std::to_string(n)).has_value();
        CHECK(rpc == get);
        return rpc && get;
    };
    // At the head, and below it: the canonical hash at that height is the witness's own.
    CHECK(served(10, s.w10));
    CHECK(served(9, s.w9));
    CHECK_FALSE(served(10, s.w10b));  // the old branch's block at the same height
    CHECK_FALSE(served(9, s.w10));    // not the block that was asked for
    // The one block above the head, staged at VALID while its commit lands: only the head's child.
    CHECK(served(11, s.w11));
    CHECK_FALSE(served(11, s.w11b));  // a child of the branch that was unwound
    // Not a block this node has.
    CHECK_FALSE(served(12, s.w12));
    // Older than the retention window there is no canonical row to contradict it.
    CHECK(served(3, make_witness(3, hash_of(2))));
    CHECK_FALSE(served(3, s.w10));  // ...but it must still be the block that was asked for
    // Bytes that are not an MFBD cannot be checked, and are passed along without a hash.
    s.held.clear();
    s.held[10] = wit(1, 64);
    const auto r = call(*s.api, get_witness(10));
    REQUIRE(r["result"].is_object());
    CHECK_FALSE(r["result"].contains("hash"));
}

TEST_CASE("an unwind through the engine drops the witnesses of the blocks it rolls back",
          "[node][witness][diff][reorg]") {
    TempDb t;
    commit_chain(*t.db, 3);
    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    pc.emit_witness = false;
    BlockPipeline pipe{*t.db, pc};
    pipe.refresh_head();
    EngineApi engine{pipe, *t.db, silkworm::kMainnetConfig};

    Tmp dir;
    {
        WitnessStore store{8, dir.dir, true};
        for (uint64_t n = 1; n <= 3; ++n) land(store, n);

        // One that fails (above the head) is not an unwind, and keeps what it has.
        CHECK_FALSE(engine.unwind_locked(7).has_value());
        CHECK(store.get(3).has_value());

        // The CL reorgs to a branch from block 1: the engine rolls the database back to it.
        REQUIRE(engine.unwind_locked(1).has_value());
        CHECK(store.get(1).has_value());
        CHECK_FALSE(store.get(2).has_value());  // not served, though nothing else told the store
        CHECK_FALSE(store.get(3).has_value());
    }
    WitnessStore after{8, dir.dir, true};  // and it is not back after a restart
    CHECK(after.get(1).has_value());
    CHECK_FALSE(after.get(2).has_value());
    CHECK_FALSE(after.get(3).has_value());
}

TEST_CASE("the diff port follows the database when the head moves", "[node][witness][diff][reorg]") {
    Served s;
    s.held[11] = s.w11.mfbd;
    CHECK(call(*s.api, get_witness(11))["result"].is_object());  // staged, its commit landing
    // The commit lands: block 11 is canonical, the head.
    s.db.set_chain({{9, s.w9.hash}, {10, s.w10.hash}, {11, s.w11.hash}});
    CHECK(call(*s.api, get_witness(11))["result"].is_object());
    // The CL reorgs: 10b and 11b replace 10 and 11. The store still holds the old 10 and 11
    // until something erases them; the database is not what they describe.
    s.db.set_chain({{9, s.w9.hash}, {10, s.w10b.hash}, {11, s.w11b.hash}});
    s.held[10] = s.w10.mfbd;
    CHECK(call(*s.api, get_witness(10))["result"].is_null());
    CHECK(call(*s.api, get_witness(11))["result"].is_null());
    CHECK_FALSE(s.api->get("/witness/10").has_value());
    CHECK_FALSE(s.api->get("/witness/11").has_value());
    s.held[10] = s.w10b.mfbd;
    s.held[11] = s.w11b.mfbd;
    CHECK(call(*s.api, get_witness(10))["result"].is_object());
    CHECK(call(*s.api, get_witness(11))["result"].is_object());
}

TEST_CASE("GET /witness/<n> serves the raw MFBD, and a failing source is a 404, not an exception",
          "[node][witness][diff]") {
    Served s;
    s.held[10] = s.w10.mfbd;
    const auto reply = s.api->get("/witness/10");
    REQUIRE(reply.has_value());
    CHECK(reply->content_type == "application/octet-stream");
    CHECK(reply->body == std::string(reinterpret_cast<const char*>(s.w10.mfbd.data()), s.w10.mfbd.size()));
    CHECK(s.api->get("/witness/0xa").has_value());  // hex, as the RPC param
    CHECK_FALSE(s.api->get("/witness/9").has_value());
    CHECK_FALSE(s.api->get("/witness/zz").has_value());
    CHECK_FALSE(s.api->get("/witness/").has_value());
    CHECK_FALSE(s.api->get("/other/10").has_value());

    s.api->set_witness_source([](uint64_t) -> std::optional<Bytes> { throw std::bad_alloc{}; });
    CHECK_NOTHROW(s.api->get("/witness/10"));
    CHECK_FALSE(s.api->get("/witness/10").has_value());
    const auto r = call(*s.api, get_witness(10));
    CHECK(r.contains("error"));
    CHECK(r["error"]["code"] == -32603);
}

TEST_CASE("a JSON-RPC batch is answered with a bounded amount of witness", "[node][witness][diff]") {
    const size_t size = make_witness(10, hash_of(0), 0, 900).mfbd.size();
    Served s{size + size / 2};  // two witnesses are answered, a third is not started
    s.held[10] = make_witness(10, s.w9.hash, 0, 900).mfbd;
    REQUIRE(s.held[10].size() == size);
    json batch = json::array();
    for (int i = 0; i < 50; ++i) batch.push_back(get_witness(10, i));
    const auto r = call(*s.api, batch);
    REQUIRE(r.is_array());
    REQUIRE(r.size() == 50);
    int served = 0, refused = 0;
    for (const auto& one : r) {
        if (one.contains("result") && one["result"].is_object()) {
            ++served;
        } else {
            REQUIRE(one.contains("error"));
            CHECK(one["error"]["code"] == -32005);
            ++refused;
        }
    }
    CHECK(served == 2);
    CHECK(refused == 48);
    CHECK(s.fetches.load() == 2);  // the refused calls fetched nothing

    // Calls that are answered null spend nothing, and a lone call is not a batch.
    s.fetches = 0;
    json mixed = json::array();
    for (int i = 0; i < 20; ++i) mixed.push_back(get_witness(999, i));
    mixed.push_back(get_witness(10, 100));
    const auto m = call(*s.api, mixed);
    CHECK(m.back()["result"].is_object());
    CHECK(s.fetches.load() == 21);
    for (int i = 0; i < 5; ++i) CHECK(call(*s.api, get_witness(10))["result"].is_object());
    // The first call of a batch always answers, whatever the budget.
    Served tiny{1};
    tiny.held[10] = tiny.w10.mfbd;
    const auto t = call(*tiny.api, json::array({get_witness(10, 1), get_witness(10, 2)}));
    CHECK(t[0]["result"].is_object());
    CHECK(t[1]["error"]["code"] == -32005);
}

// ============================================================================
// The ancestors section of an MFBD: a list of header RLPs, bare or string-wrapped
// ============================================================================

namespace {
Bytes header_rlp(const silkworm::BlockHeader& h) {
    Bytes b;
    silkworm::rlp::encode(b, h);
    return b;
}
Bytes rlp_list(const std::vector<Bytes>& items) {
    Bytes payload;
    for (const auto& i : items) payload.append(i);
    Bytes out;
    silkworm::rlp::encode_header(out, {.list = true, .payload_length = payload.size()});
    out.append(payload);
    return out;
}
Bytes rlp_string(const Bytes& b) {
    Bytes out;
    silkworm::rlp::encode_header(out, {.list = false, .payload_length = b.size()});
    out.append(b);
    return out;
}
std::vector<silkworm::BlockHeader> headers(uint64_t first, size_t n) {
    std::vector<silkworm::BlockHeader> v;
    evmc::bytes32 parent = hash_of(1);
    for (size_t i = 0; i < n; ++i) {
        silkworm::BlockHeader h;
        h.number = first + i;
        h.parent_hash = parent;
        h.gas_limit = 30'000'000;
        h.timestamp = 1'700'000'000 + first + i;
        h.extra_data = Bytes(40, static_cast<uint8_t>(i));  // headers are over 500 bytes, so a string wrap is the long form
        h.base_fee_per_gas = 7;
        parent = h.hash();
        v.push_back(h);
    }
    return v;
}

// A bundle whose ancestors section is exactly `section`, and a pre-state that loads.
std::vector<uint8_t> bundle_blob(const Bytes& section) {
    std::vector<zilkworm::DirectState::AccountInfo> accounts(1);
    accounts[0].addr.bytes[19] = 1;
    const auto direct = zilkworm::DirectState::build_blob_from_accounts(std::move(accounts), {}, {});
    REQUIRE_FALSE(direct.empty());
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, silkworm::Block{});
    auto blob = zilkworm::build_flat_bundle(silkworm::ByteView{genesis_rlp}, std::span<const silkworm::ByteView>{},
                                            silkworm::ByteView{section}, direct, {}, "Mainnet");
    REQUIRE_FALSE(blob.empty());
    return blob;
}
struct Loaded {
    std::vector<uint8_t> blob;
    std::optional<zilkworm::FlatBundle> bundle;
    explicit Loaded(const Bytes& section)
        : blob{bundle_blob(section)}, bundle{zilkworm::load_flat_bundle(std::span<uint8_t>{blob})} {}
};

void check_ancestors(const Loaded& l, const std::vector<silkworm::BlockHeader>& want) {
    REQUIRE(l.bundle.has_value());
    REQUIRE(l.bundle->ancestors.size() == want.size());
    for (size_t i = 0; i < want.size(); ++i) {
        // Real headers, not default ones: the hash is what the guest finds a parent by.
        CHECK(l.bundle->ancestors[i].number == want[i].number);
        CHECK(l.bundle->ancestors[i].hash() == want[i].hash());
    }
}
}  // namespace

TEST_CASE("load_flat_bundle takes ancestors written as bare header lists", "[node][witness][loader]") {
    const auto hs = headers(100, 3);
    check_ancestors(Loaded{rlp_list({header_rlp(hs[0]), header_rlp(hs[1]), header_rlp(hs[2])})}, hs);
}

TEST_CASE("load_flat_bundle takes ancestors written as string-wrapped headers", "[node][witness][loader]") {
    // What legacy_to_flat_bundle copies out of the legacy section: a list of RLP
    // strings, each holding a header RLP. Its own decoder only accepts this shape.
    const auto hs = headers(100, 3);
    check_ancestors(
        Loaded{rlp_list({rlp_string(header_rlp(hs[0])), rlp_string(header_rlp(hs[1])), rlp_string(header_rlp(hs[2]))})},
        hs);
}

TEST_CASE("load_flat_bundle takes either shape entry by entry", "[node][witness][loader]") {
    const auto hs = headers(100, 4);
    check_ancestors(Loaded{rlp_list({header_rlp(hs[0]), rlp_string(header_rlp(hs[1])), header_rlp(hs[2]),
                                     rlp_string(header_rlp(hs[3]))})},
                    hs);
}

TEST_CASE("load_flat_bundle takes no ancestors, as a missing section or an empty list", "[node][witness][loader]") {
    check_ancestors(Loaded{Bytes{}}, {});
    check_ancestors(Loaded{rlp_list({})}, {});
}

TEST_CASE("load_flat_bundle takes ancestors from the node's own assembler", "[node][witness][loader]") {
    const auto hs = headers(500, 3);
    silkworm::Block block;
    block.header.number = 503;
    block.header.parent_hash = hs.back().hash();
    BundleInputs in;
    zilkworm::DirectState::AccountInfo account{};
    account.addr.bytes[19] = 1;
    in.accounts.push_back(account);
    in.ancestors = hs;
    silkworm::rlp::encode(in.genesis_rlp, silkworm::Block{});
    Bytes block_rlp;
    silkworm::rlp::encode(block_rlp, block);
    in.block_rlps.push_back(block_rlp);
    auto built = assemble_mfbd(std::move(in));
    REQUIRE(built.has_value());
    Bytes bundle(built->begin() + static_cast<std::ptrdiff_t>(zilkworm::kInputHeaderSizeMFBD), built->end());
    auto fb = zilkworm::load_flat_bundle(std::span<uint8_t>{bundle.data(), bundle.size()});
    REQUIRE(fb.has_value());
    REQUIRE(fb->ancestors.size() == 3);
    for (size_t i = 0; i < 3; ++i) CHECK(fb->ancestors[i].hash() == hs[i].hash());
}

TEST_CASE("load_flat_bundle refuses an ancestors section that is damaged, whichever way", "[node][witness][loader]") {
    // zilkworm's loader (flat_bundle.cpp): an entry whose RLP header is bad or overruns the list fails the load; a
    // section that is not one list, or an entry that is not exactly one header, loads with ancestors_well_formed
    // false, which the guest rejects (state_transition.cpp, witness_headers_valid). Either way nothing is used.
    const auto refused = [](const Loaded& l) { return !l.bundle.has_value() || !l.bundle->ancestors_well_formed; };
    const auto hs = headers(100, 2);
    const Bytes a = header_rlp(hs[0]), b = header_rlp(hs[1]);
    const Bytes good = rlp_list({a, b});

    // The outer item is not a list.
    CHECK(refused(Loaded{rlp_string(good)}));
    CHECK(refused(Loaded{Bytes{0x80}}));
    // The list's length overruns the section (truncated by five bytes), or the
    // section is cut inside the length itself.
    CHECK(refused(Loaded{Bytes{good.begin(), good.end() - 5}}));
    CHECK(refused(Loaded{Bytes{good.begin(), good.begin() + 2}}));
    // Something after the list (junk, or a whole header the list does not account for) is not read: the loader
    // takes the list's own entries and stops there (the code this test was written against refused these).
    Bytes trailing = good;
    trailing.push_back(0);
    check_ancestors(Loaded{trailing}, hs);
    Bytes unaccounted = rlp_list({a});
    unaccounted.append(b);
    check_ancestors(Loaded{unaccounted}, {hs[0]});
    // An entry that is not a header, bare or wrapped, or that overruns the list.
    CHECK(refused(Loaded{rlp_list({a, Bytes{0x01}})}));
    CHECK(refused(Loaded{rlp_list({a, rlp_string(Bytes(10, 0xAA))})}));
    CHECK(refused(Loaded{rlp_list({rlp_list({Bytes{0x01, 0x02}})})}));
    CHECK(refused(Loaded{rlp_list({a, Bytes{b.begin(), b.end() - 5}})}));
    // A wrapped header with something after it inside the wrapper.
    Bytes padded = b;
    padded.push_back(0);
    CHECK(refused(Loaded{rlp_list({a, rlp_string(padded)})}));
}
