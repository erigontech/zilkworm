// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Following the CL onto a different branch (impl unit 11).
//
// This exists because the node stranded itself on hoodi: the chain reorged,
// engine_forkchoiceUpdated only reported rather than acted, and the node sat on
// a block the network had abandoned. Erigon had never heard of its head hash.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <filesystem>
#include <map>
#include <string>

#include <zilk_core/node/reorg.hpp>

using namespace zilkworm::host;
using silkworm::BlockHeader;

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_reorg_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    std::unique_ptr<HostDb> open() const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

//! A header chain held in memory, standing in for the beacon blocks or peer EL
//! the other branch would really come from.
struct FakeSource final : HeaderSource {
    std::map<std::string, BlockHeader> by;
    size_t lookups{0};
    std::optional<BlockHeader> by_hash(const evmc::bytes32& h) override {
        ++lookups;
        auto it = by.find(std::string(reinterpret_cast<const char*>(h.bytes), 32));
        if (it == by.end()) return std::nullopt;
        return it->second;
    }
    void add(const BlockHeader& h) {
        const auto hh = h.hash();
        by[std::string(reinterpret_cast<const char*>(hh.bytes), 32)] = h;
    }

    //! Set when the source is standing in for a peer execution client, which can
    //! index by number; left empty to exercise the parent-walk path.
    std::map<uint64_t, evmc::bytes32> canon;
    std::optional<evmc::bytes32> canonical_at(uint64_t n) override {
        if (canon.empty()) return std::nullopt;
        auto it = canon.find(n);
        if (it == canon.end()) return std::nullopt;
        return it->second;
    }
};

BlockHeader hdr(uint64_t n, const evmc::bytes32& parent, uint8_t salt) {
    BlockHeader h{};
    h.number = n;
    h.parent_hash = parent;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000 + n;
    h.difficulty = 0;
    h.base_fee_per_gas = 7;
    // Distinguishes the two branches at the same height.
    h.extra_data = silkworm::Bytes(1, salt);
    return h;
}

}  // namespace

TEST_CASE("plan_reorg finds the fork point and its depth", "[node][reorg]") {
    TempDb tmp{"fork"};
    auto db = tmp.open();
    FakeSource src;

    // Shared history 1..10, then two branches diverging at 11.
    std::vector<BlockHeader> shared;
    evmc::bytes32 prev{};
    for (uint64_t n = 1; n <= 10; ++n) {
        auto h = hdr(n, prev, 0);
        prev = h.hash();
        shared.push_back(h);
        src.add(h);
    }
    std::vector<BlockHeader> ours, theirs;
    evmc::bytes32 po = prev, pt = prev;
    for (uint64_t n = 11; n <= 15; ++n) {
        auto a = hdr(n, po, 0xAA);
        po = a.hash();
        ours.push_back(a);
        auto b = hdr(n, pt, 0xBB);
        pt = b.hash();
        theirs.push_back(b);
        src.add(b);  // only the other branch needs fetching
    }

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& h : shared) {
            REQUIRE(db->put_canonical(*w, h.number, h.hash()).has_value());
        }
        for (const auto& h : ours) {
            REQUIRE(db->put_canonical(*w, h.number, h.hash()).has_value());
        }
        Meta m{};
        m.head = 15;
        m.head_hash = ours.back().hash();
        m.chain_id = 1;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(w->commit().has_value());
    }

    auto r = db->begin_read();
    REQUIRE(r.has_value());

    SECTION("a competing branch unwinds to the fork point") {
        auto p = plan_reorg(**&db, *r, src, theirs.back().hash(), 128);
        REQUIRE(p.has_value());
        CHECK(p->common_ancestor == 10);  // last block both agree on
        CHECK(p->depth == 5);             // 11..15 must be undone
        CHECK_FALSE(p->is_extension);
    }

    SECTION("our own head is not a reorg") {
        auto p = plan_reorg(**&db, *r, src, ours.back().hash(), 128);
        REQUIRE(p.has_value());
        CHECK(p->is_extension);
        CHECK(p->depth == 0);
    }

    SECTION("a descendant of our head is an extension, not a reorg") {
        auto ext = hdr(16, ours.back().hash(), 0xAA);
        src.add(ext);
        auto p = plan_reorg(**&db, *r, src, ext.hash(), 128);
        REQUIRE(p.has_value());
        CHECK(p->is_extension);
        CHECK(p->depth == 0);
        CHECK(p->common_ancestor == 15);
    }

    SECTION("a divergence deeper than the limit is refused, not half-applied") {
        // Refusing beats unwinding as far as allowed and ending up on neither
        // branch, which is a state no consensus client asked for.
        auto p = plan_reorg(**&db, *r, src, theirs.back().hash(), 2);
        CHECK_FALSE(p.has_value());
    }

    SECTION("an unknown target is refused") {
        evmc::bytes32 nope{};
        nope.bytes[0] = 0x99;
        CHECK_FALSE(plan_reorg(**&db, *r, src, nope, 128).has_value());
    }
}

TEST_CASE("plan_reorg binary-searches the fork when the peer indexes by number",
          "[node][reorg]") {
    TempDb tmp{"bsearch"};
    auto db = tmp.open();
    FakeSource src;

    // The shape that broke hoodi: a fork one block below our head, while the
    // peer is tens of thousands of blocks ahead. Walking back from the peer's
    // head would take the whole distance; the fork is one step away from ours.
    constexpr uint64_t kOurHead = 3'471'834;
    constexpr uint64_t kForkAt = kOurHead - 1;
    constexpr uint64_t kTheirHead = 3'538'305;

    auto mk = [](uint64_t n, uint8_t salt) { return hdr(n, evmc::bytes32{}, salt); };

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        // Only the retention window needs to exist on our side.
        for (uint64_t n = kOurHead - 600; n <= kOurHead; ++n) {
            const uint8_t salt = (n <= kForkAt) ? 0 : 0xAA;  // ours diverges above the fork
            REQUIRE(db->put_canonical(*w, n, mk(n, salt).hash()).has_value());
        }
        Meta m{};
        m.head = kOurHead;
        m.head_hash = mk(kOurHead, 0xAA).hash();
        m.chain_id = 1;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(w->commit().has_value());
    }

    // The peer agrees up to the fork and differs above it.
    for (uint64_t n = kOurHead - 600; n <= kOurHead; ++n) {
        src.canon[n] = mk(n, (n <= kForkAt) ? 0 : 0xBB).hash();
    }
    const auto their_head = mk(kTheirHead, 0xBB);
    src.add(their_head);

    auto r = db->begin_read();
    REQUIRE(r.has_value());
    const size_t before = src.lookups;
    auto p = plan_reorg(**&db, *r, src, their_head.hash(), 512);
    REQUIRE(p.has_value());
    CHECK(p->common_ancestor == kForkAt);
    CHECK(p->depth == 1);
    CHECK_FALSE(p->is_extension);
    // And it did not walk: by_hash is what the slow path uses.
    INFO("by_hash lookups = " << (src.lookups - before));
    CHECK(src.lookups - before == 0);
}
