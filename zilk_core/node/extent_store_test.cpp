// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The extent store against a std::map model: bulk build, random batches of
// puts and deletes with values that change size (so records move, extents
// compact and grow), a crash before checkpoint, and a torn in-place write.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/extent_store.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

struct TempDir {
    std::filesystem::path dir;
    explicit TempDir(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_extent_" + std::string{tag} + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

using Path = std::vector<uint8_t>;
using Model = std::map<Path, Bytes>;

Path random_path(std::mt19937_64& rng, unsigned k) {
    // Depths k..k+4, nibbles concentrated in two prefixes so extents fill.
    const unsigned depth = k + static_cast<unsigned>(rng() % 5);
    Path p(depth);
    for (unsigned i = 0; i < depth; ++i) p[i] = static_cast<uint8_t>(rng() & 0xF);
    if (rng() % 2) {
        for (unsigned i = 0; i < k; ++i) p[i] = static_cast<uint8_t>(i);
    }
    return p;
}

Bytes random_row(std::mt19937_64& rng) {
    const size_t n = 32 + 20 + static_cast<size_t>(rng() % 200);
    Bytes b(n, 0);
    for (auto& c : b) c = static_cast<uint8_t>(rng());
    return b;
}

ExtentRegion::Options small_opts() {
    ExtentRegion::Options o{};
    o.prefix_nibbles = 2;
    o.base_class_log2 = 12;  // 4 KB extents: one sector, so growth happens fast
    o.max_class = 6;
    o.build_fill = 0.5;
    return o;
}

void check_model(const ExtentRegion& r, const Model& m) {
    size_t seen = 0;
    auto hexp = [](const Path& p) {
        std::string h;
        for (uint8_t n : p) h.push_back("0123456789abcdef"[n & 0xF]);
        return h;
    };
    auto res = r.for_each([&](std::span<const uint8_t> path, ByteView row) {
        const Path p{path.begin(), path.end()};
        auto it = m.find(p);
        CAPTURE(hexp(p), seen, m.size());
        REQUIRE(it != m.end());
        CHECK(row == ByteView{it->second});
        ++seen;
        return true;
    });
    REQUIRE(res.has_value());
    CHECK(seen == m.size());
    for (const auto& [p, row] : m) {
        auto got = r.get(p);
        CAPTURE(hexp(p), r.dir_entry(p.size() >= 2 ? (uint64_t{p[0]} << 4 | p[1]) : p[0]).unit);
        REQUIRE(got.has_value());
        CHECK(*got == ByteView{row});
    }
}

}  // namespace

TEST_CASE("extent store: build, patch, grow, crash, recover", "[node][extent]") {
    TempDir tmp{"model"};
    std::mt19937_64 rng{42};
    const auto o = small_opts();
    Model model;

    // ---- bulk build in key order ------------------------------------------
    {
        auto r = ExtentRegion::open(tmp.dir, "t", o);
        REQUIRE(r.has_value());
        for (int i = 0; i < 2000; ++i) model[random_path(rng, o.prefix_nibbles)] = random_row(rng);
        // nodes_p key order is prefix-major for the paths a region covers, and
        // std::map's lexicographic nibble order agrees on the prefix.
        ExtentRegion::Builder b{**r};
        for (const auto& [p, row] : model) REQUIRE(b.add(p, ByteView{row}).has_value());
        REQUIRE(b.finish().has_value());
        check_model(**r, model);
        const auto st = (*r)->stats();
        CHECK(st.records == model.size());
        CHECK(st.extents > 0);
        CHECK(st.wal_bytes == 0);
    }

    // ---- random batches, no checkpoint, then "crash" ----------------------
    Model before_batches = model;
    {
        auto r = ExtentRegion::open(tmp.dir, "t", o);
        REQUIRE(r.has_value());
        check_model(**r, model);
        for (int batch = 0; batch < 12; ++batch) {
            std::vector<ExtentRegion::Put> puts;
            for (int i = 0; i < 150; ++i) {
                ExtentRegion::Put p{};
                Path path;
                if (!model.empty() && rng() % 3 == 0) {
                    auto it = model.begin();
                    std::advance(it, static_cast<long>(rng() % model.size()));
                    path = it->first;
                } else {
                    path = random_path(rng, o.prefix_nibbles);
                }
                p.path_len = static_cast<uint8_t>(path.size());
                std::memcpy(p.path.data(), path.data(), path.size());
                if (rng() % 5 == 0) {
                    model.erase(path);  // delete
                } else {
                    p.row = random_row(rng);
                    model[path] = p.row;
                }
                puts.push_back(std::move(p));
            }
            REQUIRE((*r)->apply(puts).has_value());
            check_model(**r, model);
        }
        const auto st = (*r)->stats();
        CHECK(st.applies == 12);
        CHECK(st.wal_bytes > 0);
        // Destroyed without checkpoint(): the log holds every batch.
    }
    SECTION("recovery replays the log and reaches the same state") {
        auto r = ExtentRegion::open(tmp.dir, "t", o);
        REQUIRE(r.has_value());
        check_model(**r, model);
        CHECK((*r)->stats().wal_bytes == 0);
    }
}

TEST_CASE("extent store: a touched extent survives a torn header write", "[node][extent]") {
    TempDir tmp{"torn"};
    std::mt19937_64 rng{7};
    auto o = small_opts();
    o.prefix_nibbles = 1;
    Model model;
    Path hot{0x3, 0x1, 0x4};
    {
        auto r = ExtentRegion::open(tmp.dir, "t", o);
        REQUIRE(r.has_value());
        for (int i = 0; i < 40; ++i) {
            Path p{0x3, static_cast<uint8_t>(i & 0xF), static_cast<uint8_t>(i >> 4)};
            model[p] = random_row(rng);
        }
        model[hot] = random_row(rng);
        ExtentRegion::Builder b{**r};
        for (const auto& [p, row] : model) REQUIRE(b.add(p, ByteView{row}).has_value());
        REQUIRE(b.finish().has_value());
        // One apply to the single extent, not checkpointed.
        std::vector<ExtentRegion::Put> puts(1);
        puts[0].path_len = 3;
        std::memcpy(puts[0].path.data(), hot.data(), 3);
        puts[0].row = random_row(rng);
        model[hot] = puts[0].row;
        REQUIRE((*r)->apply(puts).has_value());
        check_model(**r, model);
    }
    // Tear it: zero the extent's header sector (unit 1, the first allocated).
    {
        std::fstream f{(tmp.dir / "t.ext").string(), std::ios::in | std::ios::out | std::ios::binary};
        REQUIRE(f.good());
        std::vector<char> junk(4096, 0);
        auto r = ExtentRegion::open(tmp.dir, "t", [&] { auto ro = o; ro.read_only = true; return ro; }());
        // A read-only open beside a pending log is allowed (a reader next to
        // a running writer); it reports the log and recovers nothing.
        REQUIRE(r.has_value());
        CHECK((*r)->stats().wal_bytes > 0);
        r->reset();
        f.seekp(4096);
        f.write(junk.data(), 4096);
    }
    auto r = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(r.has_value());
    check_model(**r, model);
    CHECK((*r)->stats().wal_bytes == 0);
}

TEST_CASE("extent store: smoke", "[node][extent][smoke]") {
    TempDir tmp{"smoke"};
    auto o = small_opts();
    auto r = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(r.has_value());
    std::vector<std::pair<Path, Bytes>> rows = {
        {Path{0, 1}, Bytes(40, 0xa1)},
        {Path{0, 1, 0}, Bytes(41, 0xa2)},
        {Path{0, 1, 0, 0}, Bytes(42, 0xa3)},
        {Path{0, 1, 5, 5, 5}, Bytes(43, 0xa4)},
        {Path{0, 2, 7}, Bytes(44, 0xa5)},
    };
    ExtentRegion::Builder b{**r};
    for (const auto& [p, row] : rows) REQUIRE(b.add(p, ByteView{row}).has_value());
    REQUIRE(b.finish().has_value());
    std::vector<std::string> seen;
    auto res = (*r)->for_each([&](std::span<const uint8_t> path, ByteView row) {
        std::string h;
        for (uint8_t n : path) h.push_back("0123456789abcdef"[n & 0xF]);
        h += ":" + std::to_string(row.size()) + ":" + std::to_string(row.empty() ? 0 : row[0]);
        seen.push_back(h);
        return true;
    });
    REQUIRE(res.has_value());
    CAPTURE(seen);
    REQUIRE(seen.size() == 5);
    // In-extent order: packed suffix bytes, then length -- so the depth-2
    // row, whose key is just its length byte 0x02, sorts after suffix 0x00
    // and before suffix 0x55.
    CHECK(seen[0] == "010:41:162");
    CHECK(seen[1] == "0100:42:163");
    CHECK(seen[2] == "01:40:161");
    CHECK(seen[3] == "01555:43:164");
    CHECK(seen[4] == "027:44:165");
    for (const auto& [p, row] : rows) {
        auto got = (*r)->get(p);
        REQUIRE(got.has_value());
        CHECK(*got == ByteView{row});
    }
}

TEST_CASE("extent store: an extent that outgrows its class moves to a larger one", "[node][extent]") {
    TempDir tmp{"grow"};
    std::mt19937_64 rng{9};
    auto o = small_opts();
    o.max_class = 8;  // 4 KB .. 1 MB
    Model model;
    auto r = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(r.has_value());
    {
        ExtentRegion::Builder b{**r};
        Path p{0x7, 0x7, 0x0};
        model[p] = random_row(rng);
        REQUIRE(b.add(p, ByteView{model[p]}).has_value());
        REQUIRE(b.finish().has_value());
    }
    REQUIRE((*r)->dir_entry(0x77).cls == 0);
    // 1,500 rows of ~150 bytes into the one prefix, in batches: the extent has
    // to compact and climb from 4 KB to 256 KB or more while every row stays
    // readable.
    for (int batch = 0; batch < 15; ++batch) {
        std::vector<ExtentRegion::Put> puts;
        for (int i = 0; i < 100; ++i) {
            Path p{0x7, 0x7};
            const unsigned depth = 2 + 1 + static_cast<unsigned>(rng() % 4);
            for (unsigned d = 2; d < depth; ++d) p.push_back(static_cast<uint8_t>(rng() & 0xF));
            ExtentRegion::Put put{};
            put.path_len = static_cast<uint8_t>(p.size());
            std::memcpy(put.path.data(), p.data(), p.size());
            put.row = random_row(rng);
            model[p] = put.row;
            puts.push_back(std::move(put));
        }
        REQUIRE((*r)->apply(puts).has_value());
        check_model(**r, model);
    }
    const auto st = (*r)->stats();
    CHECK(st.moves > 0);
    CHECK(st.compactions > 0);
    CHECK((*r)->dir_entry(0x77).cls >= 5);
    REQUIRE((*r)->checkpoint().has_value());
    // And it all comes back from disk.
    r->reset();
    auto again = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(again.has_value());
    check_model(**again, model);
}

TEST_CASE("extent store: recovery redoes the batches the owner committed and undoes the rest",
          "[node][extent]") {
    TempDir tmp{"tag"};
    std::mt19937_64 rng{11};
    auto o = small_opts();
    o.prefix_nibbles = 1;
    Model model;
    auto put_of = [](const Path& p, const Bytes& row) {
        ExtentRegion::Put put{};
        put.path_len = static_cast<uint8_t>(p.size());
        std::memcpy(put.path.data(), p.data(), p.size());
        put.row = row;
        return put;
    };
    {
        auto r = ExtentRegion::open(tmp.dir, "t", o);
        REQUIRE(r.has_value());
        for (int i = 0; i < 24; ++i) model[Path{0x2, static_cast<uint8_t>(i & 0xF), static_cast<uint8_t>(i >> 4)}] = random_row(rng);
        ExtentRegion::Builder b{**r};
        for (const auto& [p, row] : model) REQUIRE(b.add(p, ByteView{row}).has_value());
        REQUIRE(b.finish().has_value());
    }
    const Model after_build = model;
    Model after_a;
    {
        auto r = ExtentRegion::open(tmp.dir, "t", o);
        REQUIRE(r.has_value());
        // Batch A, tag 1: two rows change, one is new.
        std::vector<ExtentRegion::Put> a;
        const Path p1{0x2, 0x1, 0x0}, p2{0x2, 0x3, 0x0}, p3{0x2, 0xA, 0xB, 0xC};
        model[p1] = random_row(rng);
        model[p2] = random_row(rng);
        model[p3] = random_row(rng);
        a.push_back(put_of(p1, model[p1]));
        a.push_back(put_of(p2, model[p2]));
        a.push_back(put_of(p3, model[p3]));
        REQUIRE((*r)->apply(a, 1).has_value());
        after_a = model;
        // Batch B, tag 2: a deletion and a change, never committed by the owner.
        std::vector<ExtentRegion::Put> bb;
        const Path p4{0x2, 0x4, 0x0};
        model.erase(p4);
        model[p1] = random_row(rng);
        bb.push_back(put_of(p4, Bytes{}));
        bb.push_back(put_of(p1, model[p1]));
        REQUIRE((*r)->apply(bb, 2).has_value());
        check_model(**r, model);
        CHECK((*r)->stats().last_tag == 2);
    }
    // The owner reached tag 1 only.
    {
        auto o1 = o;
        o1.committed_tag = 1;
        auto r = ExtentRegion::open(tmp.dir, "t", o1);
        REQUIRE(r.has_value());
        check_model(**r, after_a);
        CHECK((*r)->stats().wal_bytes == 0);
        // A further batch the owner then fails to commit is taken back by undo_last.
        std::vector<ExtentRegion::Put> c;
        const Path p5{0x2, 0x5, 0x0};
        Model after_c = after_a;
        after_c[p5] = random_row(rng);
        c.push_back(put_of(p5, after_c[p5]));
        REQUIRE((*r)->apply(c, 3).has_value());
        check_model(**r, after_c);
        REQUIRE((*r)->undo_last().has_value());
        check_model(**r, after_a);
        CHECK((*r)->stats().wal_bytes == 0);
    }
    // The owner reached nothing: back to the build.
    {
        // Re-create the un-checkpointed situation: apply once more, then open with tag 0.
        {
            auto r = ExtentRegion::open(tmp.dir, "t", o);
            REQUIRE(r.has_value());
            std::vector<ExtentRegion::Put> d;
            const Path p6{0x2, 0x6, 0x0};
            d.push_back(put_of(p6, random_row(rng)));
            REQUIRE((*r)->apply(d, 7).has_value());
        }
        auto o0 = o;
        o0.committed_tag = 0;
        auto r = ExtentRegion::open(tmp.dir, "t", o0);
        REQUIRE(r.has_value());
        check_model(**r, after_a);  // the checkpoint after the previous recovery holds batch A
    }
    (void)after_build;
}

TEST_CASE("extent store: get_copy never sees a torn patch", "[node][extent]") {
    TempDir tmp{"seq"};
    auto o = small_opts();
    o.prefix_nibbles = 1;
    o.base_class_log2 = 13;  // 8 KB extents: two sectors, so patches straddle them
    auto r = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(r.has_value());
    const Path hot{0x7, 0x1, 0x2};
    auto row_of = [](unsigned v) {
        // Length and content both encode v, so a torn read shows as a
        // mismatch between them.
        Bytes b(16 + (v % 40), static_cast<uint8_t>(v % 40));
        return b;
    };
    {
        ExtentRegion::Builder b{**r};
        for (unsigned i = 0; i < 30; ++i) {
            Path p{0x7, static_cast<uint8_t>(i & 0xF), static_cast<uint8_t>(i >> 4)};
            Bytes row(20, static_cast<uint8_t>(0xE0 + (i & 0xF)));
            REQUIRE(b.add(p, ByteView{row}).has_value());
        }
        REQUIRE(b.finish().has_value());
    }
    std::vector<ExtentRegion::Put> init(1);
    init[0].path_len = 3;
    std::memcpy(init[0].path.data(), hot.data(), 3);
    init[0].row = row_of(0);
    REQUIRE((*r)->apply(init, 0).has_value());

    unsigned tag = 0;
    for (const auto mode : {ExtentPrefault::kOn, ExtentPrefault::kSlots, ExtentPrefault::kOff}) {
        CAPTURE(static_cast<int>(mode));
        (*r)->set_prefault_mode(mode);
        std::atomic<bool> stop{false};
        std::atomic<unsigned> bad{0}, reads{0}, absent{0};
        std::thread reader{[&] {
            uint8_t buf[256];
            while (!stop.load(std::memory_order_relaxed)) {
                auto n = (*r)->get_copy(hot, buf, sizeof buf);
                ++reads;
                if (!n) {
                    ++absent;
                    continue;
                }
                if (*n < 16 || *n >= 56) {
                    ++bad;
                    continue;
                }
                const uint8_t v = buf[0];
                bool ok = (*n - 16) == v;
                for (size_t i = 0; ok && i < *n; ++i) ok = buf[i] == v;
                if (!ok) ++bad;
            }
        }};
        for (unsigned v = 0; v < 1500; ++v) {
            ++tag;
            std::vector<ExtentRegion::Put> p(1);
            p[0].path_len = 3;
            std::memcpy(p[0].path.data(), hot.data(), 3);
            p[0].row = row_of(tag);
            REQUIRE((*r)->apply(p, tag).has_value());
            if (tag % 500 == 0) REQUIRE((*r)->checkpoint().has_value());
        }
        stop = true;
        reader.join();
        CAPTURE(reads.load(), bad.load(), absent.load());
        CHECK(bad == 0);
        CHECK(absent == 0);
        CHECK(reads > 100);
    }
}

TEST_CASE("extent store: undo_last puts back a prefix that the batch moved to a larger class",
          "[node][extent]") {
    TempDir tmp{"undomove"};
    std::mt19937_64 rng{5};
    auto o = small_opts();
    o.prefix_nibbles = 2;
    o.max_class = 8;
    Model model;
    auto r = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(r.has_value());
    {
        ExtentRegion::Builder b{**r};
        for (int i = 0; i < 10; ++i) {
            Path p{0x4, 0x2, static_cast<uint8_t>(i)};
            model[p] = random_row(rng);
        }
        for (const auto& [p, row] : model) REQUIRE(b.add(p, ByteView{row}).has_value());
        REQUIRE(b.finish().has_value());
    }
    const Model before = model;
    const auto entry_before = (*r)->dir_entry(0x42);
    REQUIRE(entry_before.unit != 0);
    // One batch big enough to force the 4 KB extent into a larger class.
    std::vector<ExtentRegion::Put> puts;
    for (int i = 0; i < 60; ++i) {
        Path p{0x4, 0x2, static_cast<uint8_t>(i & 0xF), static_cast<uint8_t>(i >> 4)};
        ExtentRegion::Put put{};
        put.path_len = static_cast<uint8_t>(p.size());
        std::memcpy(put.path.data(), p.data(), p.size());
        put.row = random_row(rng);
        model[p] = put.row;
        puts.push_back(std::move(put));
    }
    REQUIRE((*r)->apply(puts, 1).has_value());
    CHECK((*r)->stats().moves >= 1);
    CHECK((*r)->dir_entry(0x42).cls > entry_before.cls);
    check_model(**r, model);
    // The owner's commit failed: the batch is taken back and the prefix is
    // where it was, with what it had.
    REQUIRE((*r)->undo_last().has_value());
    CHECK((*r)->dir_entry(0x42).unit == entry_before.unit);
    CHECK((*r)->dir_entry(0x42).cls == entry_before.cls);
    check_model(**r, before);
    // And it survives a reopen.
    r->reset();
    auto again = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(again.has_value());
    check_model(**again, before);
}

TEST_CASE("extent store: checkpoint fsyncs the parent directory after the .dir rename", "[node][extent]") {
    TempDir tmp{"dirsync"};
    auto r = ExtentRegion::open(tmp.dir, "t", small_opts());
    REQUIRE(r.has_value());
    const auto before = ExtentRegion::dir_syncs();
    REQUIRE((*r)->checkpoint().has_value());
    CHECK(ExtentRegion::dir_syncs() == before + 1);
    REQUIRE((*r)->checkpoint().has_value());
    CHECK(ExtentRegion::dir_syncs() == before + 2);
}

TEST_CASE("extent store: opening for write fsyncs the directory that holds the new .wal", "[node][extent]") {
    TempDir tmp{"opensync"};
    const auto before = ExtentRegion::dir_syncs();
    auto r = ExtentRegion::open(tmp.dir, "t", small_opts());
    REQUIRE(r.has_value());
    CHECK(ExtentRegion::dir_syncs() > before);
}

TEST_CASE("extent store: a failed directory fsync fails the checkpoint and leaves the WAL", "[node][extent]") {
    TempDir tmp{"dirsyncfail"};
    auto r = ExtentRegion::open(tmp.dir, "t", small_opts());
    REQUIRE(r.has_value());
    ExtentRegion::Put put{};
    put.path_len = 3;
    put.path[0] = 1, put.path[1] = 2, put.path[2] = 3;
    put.row = Bytes(40, 0xAB);
    REQUIRE((*r)->apply({put}).has_value());
    const auto wal = tmp.dir / "t.wal";
    REQUIRE(std::filesystem::file_size(wal) > 0);

    ExtentRegion::fail_dir_sync_in(1);
    auto bad = (*r)->checkpoint();
    ExtentRegion::fail_dir_sync_in(0);
    REQUIRE(!bad.has_value());
    CHECK(bad.error() == Error::kDbIo);
    CHECK(std::filesystem::file_size(wal) > 0);  // not truncated: the new .dir is not durable

    REQUIRE((*r)->checkpoint().has_value());
    CHECK(std::filesystem::file_size(wal) == 0);
}

TEST_CASE("extent store: a fresh region directory's own entry is synced", "[node][extent]") {
    TempDir tmp{"freshdir"};
    const auto before = ExtentRegion::dir_syncs();
    auto r = ExtentRegion::open(tmp.dir / "sub" / "region", "t", small_opts());
    REQUIRE(r.has_value());
    CHECK(ExtentRegion::dir_syncs() == before + 3);  // entries of sub and region, then the files' directory
}

TEST_CASE("extent store: every advice arm answers the same rows and names only its own bytes", "[node][extent]") {
    TempDir tmp{"advise"};
    auto o = small_opts();
    auto r = ExtentRegion::open(tmp.dir, "t", o);
    REQUIRE(r.has_value());
    std::mt19937_64 rng{5};
    Model m;
    // Spread over the 256 prefixes, so no 4 KB extent overflows whatever its rows' sizes; the builder wants
    // the rows in key order, which Model's iteration is.
    for (int i = 0; i < 200; ++i) {
        Path p{static_cast<uint8_t>(rng() & 0xF), static_cast<uint8_t>(rng() & 0xF),
               static_cast<uint8_t>(rng() & 0xF)};
        m.emplace(p, random_row(rng));
    }
    {
        ExtentRegion::Builder b{**r};
        for (const auto& [p, row] : m) REQUIRE(b.add(p, ByteView{row}).has_value());
        REQUIRE(b.finish().has_value());
    }
    // What each arm must name over one read of every row: the whole extent, or the 64-byte header and the slot table.
    uint64_t on_bytes = 0, slots_bytes = 0;
    for (const auto& [p, row] : m) {
        (void)row;
        const uint64_t prefix = (uint64_t{p[0]} << 4) | p[1];
        const auto e = (*r)->dir_entry(prefix);
        REQUIRE(e.unit != 0);
        on_bytes += size_t{1} << (o.base_class_log2 + e.cls);
        slots_bytes += 64 + 4 * (*r)->record_count(prefix);
    }
    std::array<uint8_t, 512> buf{};
    for (const auto mode : {ExtentPrefault::kOff, ExtentPrefault::kOn, ExtentPrefault::kSlots}) {
        CAPTURE(static_cast<int>(mode));
        (*r)->set_prefault_mode(mode);
        (*r)->reset_meter();
        for (const auto& [p, row] : m) {
            const auto got = (*r)->get(p);
            REQUIRE(got.has_value());
            CHECK(*got == ByteView{row});
            const auto n = (*r)->get_copy(p, buf.data(), buf.size());
            REQUIRE(n.has_value());
            CHECK(*n == row.size());
            CHECK(std::memcmp(buf.data(), row.data(), row.size()) == 0);
        }
        CHECK((*r)->lookups() == 2 * m.size());
        // Two lookups per row (get and get_copy), each advising the row's extent.
        const uint64_t want = mode == ExtentPrefault::kOff ? 0
                              : 2 * (mode == ExtentPrefault::kOn ? on_bytes : slots_bytes);
        CHECK((*r)->willneed_bytes() == want);
    }
    // slots names a fraction of the whole extent: the header page and a few hundred slot bytes, not the extent.
    CHECK(slots_bytes * 4 < on_bytes);
}

TEST_CASE("extent store: --extent-prefault random draws a mode per block", "[node][extent]") {
    unsigned seen[3]{};
    for (uint64_t n = 1; n <= 96; ++n) {
        const uint8_t a = extent_prefault_arm(n);
        CHECK(a <= 2);
        CHECK(extent_prefault_arm(n) == a);  // the same block draws the same arm
        ++seen[a];
    }
    CHECK(seen[0] > 0);
    CHECK(seen[1] > 0);
    CHECK(seen[2] > 0);
}
