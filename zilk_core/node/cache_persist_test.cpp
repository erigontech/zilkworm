// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// cache_persist.hpp: the shared node cache (prefetch.hpp SharedNodeCache)
// across restarts.
//
// What has to hold is the head-tag invariant made durable: a dump loads only
// into a cache whose head is exactly the one the dump was taken at -- number,
// hash and state root -- and anything else (another head, a torn file, a bad
// checksum, no file) leaves the cache as a cold start left it. A cache that
// served one entry of another head would serve a row the database no longer
// holds, which is the one thing the cache must never do; so the mismatched
// cases here check emptiness, not just a false return.
//
// The tests drive the file functions alone, against a cache filled the way the
// warming threads fill it. No HostDb: the head tag is a value here, as bind()
// makes it.

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/prefetch.hpp>

using namespace zilkworm::host;
using zilkworm::host::cache_persist::dump;
using zilkworm::host::cache_persist::load;
using zilkworm::host::cache_persist::detail::crc32_update;
using zilkworm::host::prefetch::SharedNodeCache;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

using Path = std::vector<uint8_t>;  // nibbles, relative to the trie's root

//! Ample for the universes these tests fill: nothing is evicted.
constexpr size_t kAmple = SharedNodeCache::kShards * (64 << 10);

evmc::bytes32 h32(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    h.bytes[0] = 0x5A;
    return h;
}

std::span<const uint8_t> nibbles(const Path& p) { return {p.data(), p.size()}; }

//! The row identity: what HostDb keys a node row by.
std::string row_key(const evmc::bytes32& owner, const Path& path) {
    uint8_t kb[kMemKeyMax];
    const size_t n = encode_mem_key(owner, nibbles(path), kb);
    return std::string{reinterpret_cast<const char*>(kb), n};
}

struct Row {
    evmc::bytes32 hash{};
    Bytes rlp;
    bool operator==(const Row&) const = default;
};

Row make_row(uint64_t tag, size_t len) {
    Row r;
    r.hash = h32(tag);
    r.rlp.assign(len, static_cast<uint8_t>(tag));
    return r;
}

struct Pos {
    evmc::bytes32 owner{};
    Path path;
    std::string key() const { return row_key(owner, path); }
};

//! Every position of the small trie the model tests use: three owners (the
//! account trie and two storage tries), paths of 0 to 3 nibbles over {0..3}.
std::vector<Pos> small_universe() {
    std::vector<Pos> u;
    for (uint64_t o = 0; o < 3; ++o) {
        const evmc::bytes32 owner = o == 0 ? evmc::bytes32{} : h32(o);
        u.push_back({owner, {}});
        for (uint8_t a = 0; a < 4; ++a) {
            u.push_back({owner, {a}});
            for (uint8_t b = 0; b < 4; ++b) {
                u.push_back({owner, {a, b}});
                for (uint8_t c = 0; c < 4; ++c) u.push_back({owner, {a, b, c}});
            }
        }
    }
    return u;
}

using Held = std::optional<std::pair<evmc::bytes32, Bytes>>;
Held get(const SharedNodeCache& c, const Pos& p) { return c.lookup(p.owner, nibbles(p.path)); }
void offer(SharedNodeCache& c, const Pos& p, const Row& r) {
    c.fill(p.owner, nibbles(p.path), r.hash, ByteView{r.rlp.data(), r.rlp.size()});
}
bool holds(const SharedNodeCache& c, const Pos& p, const Row& r) {
    const auto g = get(c, p);
    return g && g->first == r.hash && g->second == r.rlp;
}

//! A directory of its own, gone when the test is.
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        static int seq = 0;
        path = std::filesystem::temp_directory_path() /
               ("z6m_cache_persist_" + std::to_string(seq++));
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::filesystem::path file(uint64_t head) const {
        return path / ("shared-nodes-" + std::to_string(head) + ".dat");
    }
};

//! Fills `c` at (number, hash) with a row per position of `universe`, and
//! returns the rows, keyed as the cache keys them.
std::map<std::string, Row> fill_rows(SharedNodeCache& c, const std::vector<Pos>& universe,
                                     uint64_t number, const evmc::bytes32& hash) {
    c.bind(number, hash);
    std::map<std::string, Row> rows;
    uint64_t tag = 0;
    for (const auto& p : universe) {
        ++tag;
        const Row r = make_row(tag, 8 + (tag % 24));
        offer(c, p, r);
        rows.emplace(p.key(), r);
    }
    return rows;
}

//! Whether every position of `universe` is answered with exactly its own row.
bool holds_all(const SharedNodeCache& c, const std::vector<Pos>& universe,
               const std::map<std::string, Row>& rows) {
    for (const auto& p : universe) {
        const auto it = rows.find(p.key());
        if (it == rows.end()) return false;
        if (!holds(c, p, it->second)) return false;
    }
    return true;
}

//! Flips one byte of `file`, `at` from its start. Calling it twice undoes it.
void corrupt(const std::filesystem::path& file, uint64_t at) {
    FILE* f = std::fopen(file.string().c_str(), "r+b");
    REQUIRE(f != nullptr);
    REQUIRE(std::fseek(f, static_cast<long>(at), SEEK_SET) == 0);
    uint8_t b = 0;
    REQUIRE(std::fread(&b, 1, 1, f) == 1);
    b = static_cast<uint8_t>(b ^ 0xFF);
    REQUIRE(std::fseek(f, static_cast<long>(at), SEEK_SET) == 0);
    REQUIRE(std::fwrite(&b, 1, 1, f) == 1);
    std::fclose(f);
}

}  // namespace

// ------------------------------------------------------------- dump and load

TEST_CASE("a dump of a head loads back into a cache at that head",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    const std::vector<Pos> universe = small_universe();
    constexpr uint64_t kHead = 42;
    const evmc::bytes32 hash = h32(0x100), root = h32(0x200);

    SharedNodeCache a{kAmple};
    const auto rows = fill_rows(a, universe, kHead, hash);
    REQUIRE(a.entries() == universe.size());

    const auto d = dump(a, dir.path, kHead, hash, root);
    REQUIRE(d.attempted);
    REQUIRE(d.ok);
    CHECK(d.entries == universe.size());
    CHECK(d.why.empty());
    REQUIRE(std::filesystem::exists(dir.file(kHead)));

    // The reload: an empty cache bound to the head a cold start's refresh_head
    // would have tagged it with.
    SharedNodeCache b{kAmple};
    b.bind(kHead, hash);
    const uint64_t fills_before = b.stats().fills;
    const auto l = load(b, dir.path, kHead, hash, root);
    INFO("why: " << l.why);
    REQUIRE(l.attempted);
    REQUIRE(l.ok);
    CHECK(l.entries == universe.size());
    CHECK(l.entries_seen == universe.size());
    CHECK(l.why.empty());
    // Entries went in as fills: accounted, the clock's, one per position.
    CHECK(b.stats().fills == fills_before + universe.size());
    CHECK(b.entries() == universe.size());
    CHECK(b.bytes() == a.bytes());
    CHECK(holds_all(b, universe, rows));
}

TEST_CASE("a dump of another head is discarded, and the cache stays empty",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    const std::vector<Pos> universe = small_universe();
    constexpr uint64_t kHead = 42;
    const evmc::bytes32 hash = h32(0x100), root = h32(0x200);

    SharedNodeCache a{kAmple};
    const auto rows = fill_rows(a, universe, kHead, hash);
    (void)rows;
    REQUIRE(dump(a, dir.path, kHead, hash, root).ok);

    // Each mismatch a restart can meet, and what each must leave behind: not
    // one entry of the dump, whatever its head.
    const auto mismatch = [&](uint64_t number, const evmc::bytes32& h, const evmc::bytes32& r) {
        SharedNodeCache b{kAmple};
        b.bind(number, h);
        const auto l = load(b, dir.path, number, h, r);
        CHECK(l.attempted);
        CHECK_FALSE(l.ok);
        CHECK_FALSE(l.why.empty());
        for (const auto& p : universe) CHECK_FALSE(get(b, p).has_value());
        CHECK(b.entries() == 0);
    };
    SECTION("another hash at the same number (a sibling block)") {
        mismatch(kHead, h32(0x999), root);
    }
    SECTION("the same head with a state root that is not its own") {
        mismatch(kHead, hash, h32(0x999));
    }

    // The two mismatches at the head itself left the file: it loads still.
    SharedNodeCache ok{kAmple};
    ok.bind(kHead, hash);
    CHECK(load(ok, dir.path, kHead, hash, root).ok);

    // A load for a head the directory has no file for deletes the dumps it can
    // never load: this node will not be at head 42 again.
    mismatch(kHead + 1, hash, root);
    CHECK_FALSE(std::filesystem::exists(dir.file(kHead)));
}

TEST_CASE("a dump written with no state root never loads", "[node][prefetch][cachepersist]") {
    // dump_shared_nodes() writes a zero root when its head and the cache's tag
    // do not name the same block (block_pipeline.cpp), so that no load can pair
    // the file's entries with a state they were not built at. No real head has
    // a zero state root, so the tag cannot match one.
    TempDir dir;
    constexpr uint64_t kHead = 42;
    const evmc::bytes32 hash = h32(0x100), root = h32(0x200);

    SharedNodeCache a{kAmple};
    a.bind(kHead, hash);
    offer(a, {evmc::bytes32{}, {1}}, make_row(1, 8));
    REQUIRE(dump(a, dir.path, kHead, hash, evmc::bytes32{}).ok);

    SharedNodeCache b{kAmple};
    b.bind(kHead, hash);
    const auto l = load(b, dir.path, kHead, hash, root);
    INFO("why: " << l.why);
    CHECK(l.attempted);
    CHECK_FALSE(l.ok);
    CHECK_FALSE(l.why.empty());
    CHECK(b.entries() == 0);
}

TEST_CASE("a damaged dump is discarded, never partly loaded",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    const std::vector<Pos> universe = small_universe();
    constexpr uint64_t kHead = 42;
    const evmc::bytes32 hash = h32(0x100), root = h32(0x200);

    SharedNodeCache a{kAmple};
    const auto rows = fill_rows(a, universe, kHead, hash);
    (void)rows;
    REQUIRE(dump(a, dir.path, kHead, hash, root).ok);

    // One byte of a record, and one of the header's own fields: the payload's
    // CRC and the header's must each catch their own.
    for (const uint64_t at : {uint64_t{128 + 8}, uint64_t{20}}) {
        corrupt(dir.file(kHead), at);
        SharedNodeCache b{kAmple};
        b.bind(kHead, hash);
        const auto l = load(b, dir.path, kHead, hash, root);
        INFO("at " << at << " why: " << l.why << " ok=" << l.ok << " entries=" << l.entries);
        CHECK(l.attempted);
        CHECK_FALSE(l.ok);
        CHECK_FALSE(l.why.empty());
        for (const auto& p : universe) CHECK_FALSE(get(b, p).has_value());
        CHECK(b.entries() == 0);
        corrupt(dir.file(kHead), at);  // flip it back
    }
    // Trailing bytes are damage too: the payload must be exactly the size the
    // header names.
    {
        FILE* f = std::fopen(dir.file(kHead).string().c_str(), "ab");
        REQUIRE(f != nullptr);
        std::fputc('x', f);
        std::fclose(f);
        SharedNodeCache b{kAmple};
        b.bind(kHead, hash);
        const auto l = load(b, dir.path, kHead, hash, root);
        CHECK_FALSE(l.ok);
        CHECK(b.entries() == 0);
    }
}

TEST_CASE("the load never holds more than the budget pays for",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    // Enough entries that a small budget has to evict: a key of 33-65 bytes and
    // an rlp of 8-32 cost ~170 each, so 2000 of them are ~350 KB.
    std::vector<Pos> universe;
    for (uint64_t o = 0; o < 2; ++o) {
        for (uint64_t i = 0; i < 1000; ++i) {
            Path p;
            for (uint64_t v = i + 1; v != 0; v /= 4) p.push_back(static_cast<uint8_t>(v % 4));
            universe.push_back({o == 0 ? evmc::bytes32{} : h32(o + 7), p});
        }
    }
    constexpr uint64_t kHead = 7;
    const evmc::bytes32 hash = h32(0x300), root = h32(0x400);
    constexpr size_t kTight = SharedNodeCache::kShards * 2u << 10;  // 128 KiB over 64 shards

    SharedNodeCache a{kAmple};
    const auto rows = fill_rows(a, universe, kHead, hash);
    REQUIRE(dump(a, dir.path, kHead, hash, root).ok);

    SharedNodeCache b{kTight};
    b.bind(kHead, hash);
    const auto l = load(b, dir.path, kHead, hash, root);
    INFO("why: " << l.why);
    REQUIRE(l.ok);
    CHECK(l.entries_seen == universe.size());
    // What it holds is what survived the budget, not what was offered: the
    // clock evicted the rest as they went in.
    CHECK(b.entries() < universe.size());
    CHECK(l.entries == b.entries());
    CHECK(b.bytes() <= kTight);
    // What it kept, it keeps whole: every held position answers its own row.
    size_t held = 0;
    for (const auto& p : universe) {
        const auto it = rows.find(p.key());
        REQUIRE(it != rows.end());
        if (get(b, p)) {
            ++held;
            CHECK(holds(b, p, it->second));
        }
    }
    CHECK(held == b.entries());
}

TEST_CASE("one file per head: the dumps of other heads go",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    SharedNodeCache c{kAmple};

    c.bind(42, h32(0x100));
    offer(c, {evmc::bytes32{}, {1}}, make_row(1, 8));
    REQUIRE(dump(c, dir.path, 42, h32(0x100), h32(0x200)).ok);
    REQUIRE(std::filesystem::exists(dir.file(42)));

    // The next shutdown, blocks later: the new head's file replaces the old.
    SharedNodeCache c2{kAmple};
    c2.bind(43, h32(0x101));
    offer(c2, {evmc::bytes32{}, {2}}, make_row(2, 8));
    const auto d = dump(c2, dir.path, 43, h32(0x101), h32(0x201));
    REQUIRE(d.ok);
    CHECK_FALSE(std::filesystem::exists(dir.file(42)));
    CHECK(std::filesystem::exists(dir.file(43)));

    // A startup at head 43 tidies what it finds of ours: a dump of a head it is
    // not at, and the temp file of a dump that crashed mid-write.
    {
        std::error_code ec;
        std::filesystem::copy_file(dir.file(43), dir.path / "shared-nodes-42.dat", ec);
        REQUIRE_FALSE(ec);
    }
    {
        FILE* f = std::fopen((dir.path / "shared-nodes-43.dat.tmp").string().c_str(), "wb");
        REQUIRE(f != nullptr);
        std::fputc('x', f);
        std::fclose(f);
    }
    SharedNodeCache b{kAmple};
    b.bind(43, h32(0x101));
    const auto l = load(b, dir.path, 43, h32(0x101), h32(0x201));
    REQUIRE(l.ok);
    CHECK_FALSE(std::filesystem::exists(dir.file(42)));
    CHECK_FALSE(std::filesystem::exists(dir.path / "shared-nodes-43.dat.tmp"));
    CHECK(std::filesystem::exists(dir.file(43)));

    // Another writer's files in the same directory are not ours to touch: the
    // names must match ours, not merely the directory.
    {
        FILE* f = std::fopen((dir.path / "shared-nodes-notes.txt").string().c_str(), "wb");
        REQUIRE(f != nullptr);
        std::fputc('x', f);
        std::fclose(f);
    }
    {
        FILE* f = std::fopen((dir.path / "other.tmp").string().c_str(), "wb");
        REQUIRE(f != nullptr);
        std::fputc('x', f);
        std::fclose(f);
    }
    SharedNodeCache b2{kAmple};
    b2.bind(43, h32(0x101));
    CHECK(load(b2, dir.path, 43, h32(0x101), h32(0x201)).ok);
    CHECK(std::filesystem::exists(dir.path / "shared-nodes-notes.txt"));
    CHECK(std::filesystem::exists(dir.path / "other.tmp"));
}

TEST_CASE("a tagged but empty cache dumps an empty file, and that loads",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    constexpr uint64_t kHead = 42;
    const evmc::bytes32 hash = h32(0x100), root = h32(0x200);

    // Empty because the head moved under it, or nothing ran since the bind.
    SharedNodeCache a{kAmple};
    a.bind(kHead, hash);
    const auto d = dump(a, dir.path, kHead, hash, root);
    REQUIRE(d.ok);
    CHECK(d.entries == 0);

    SharedNodeCache b{kAmple};
    b.bind(kHead, hash);
    const auto l = load(b, dir.path, kHead, hash, root);
    REQUIRE(l.ok);
    CHECK(l.entries == 0);
    CHECK(l.entries_seen == 0);
}

TEST_CASE("a file that is not a dump of this code is refused by its shape",
          "[node][prefetch][cachepersist]") {
    TempDir dir;
    constexpr uint64_t kHead = 42;
    const evmc::bytes32 hash = h32(0x100), root = h32(0x200);
    SharedNodeCache a{kAmple};
    a.bind(kHead, hash);
    offer(a, {evmc::bytes32{}, {1}}, make_row(1, 8));
    REQUIRE(dump(a, dir.path, kHead, hash, root).ok);

    {
        FILE* f = std::fopen(dir.file(kHead).string().c_str(), "wb");
        REQUIRE(f != nullptr);
        std::fwrite("not a dump at all, not one byte of it", 1, 37, f);
        std::fclose(f);
        SharedNodeCache b{kAmple};
        b.bind(kHead, hash);
        const auto l = load(b, dir.path, kHead, hash, root);
        CHECK_FALSE(l.ok);
        CHECK_FALSE(l.why.empty());
        CHECK(b.entries() == 0);
    }
}

TEST_CASE("the file functions cost what streaming a full cache costs",
          "[node][prefetch][cachepersist]") {
    // Not an assertion about correctness; a measurement for the load-time bound
    // the flag promises (a few seconds for ~500 MB). A few tens of MB stand in
    // for the real cache: the rate is the point, the size is this machine's.
    TempDir dir;
    constexpr uint64_t kHead = 99;
    const evmc::bytes32 hash = h32(0x500), root = h32(0x600);
    SharedNodeCache a{kAmple};
    a.bind(kHead, hash);
    std::vector<Pos> universe;
    const size_t kTargets = 40000;  // ~40 MB of file
    for (size_t i = 0; i < kTargets; ++i) {
        Path p;
        for (uint64_t v = i + 1; v != 0; v /= 4) p.push_back(static_cast<uint8_t>(v % 4));
        universe.push_back({i % 2 == 0 ? evmc::bytes32{} : h32(i % 97), p});
    }
    for (const auto& p : universe) offer(a, p, make_row(p.path.size() + 1, 900));
    const auto d = dump(a, dir.path, kHead, hash, root);
    REQUIRE(d.ok);
    const double mb = static_cast<double>(d.bytes) / (1024.0 * 1024.0);
    WARN("dump: " << d.entries << " entries, " << mb << " MB in " << d.ms << " ms");
    // Room for everything the dump holds, so the load is not the eviction test
    // the one above is.
    SharedNodeCache b{SharedNodeCache::kShards * (256 << 10)};
    b.bind(kHead, hash);
    const auto l = load(b, dir.path, kHead, hash, root);
    REQUIRE(l.ok);
    CHECK(l.entries == d.entries);
    CHECK(l.bytes == d.bytes);
    WARN("load: " << l.entries << " entries, " << mb << " MB in " << l.ms << " ms");
    WARN("at that rate, 500 MB loads in about "
         << static_cast<uint64_t>(500.0 * static_cast<double>(l.ms) / mb) << " ms");
}
