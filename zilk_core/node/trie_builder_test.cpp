// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// BulkTrieBuilder (impl unit 09 §9.4) against a second, independent trie
// engine, plus a read-back of every leaf through the rows it wrote.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <bit>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/common_zz/mphf_builder.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/trie_builder.hpp>
#include <zilk_core/node/trie_reader.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using zilkworm::bytes32;
using zilkworm::DirectState;
using zilkworm::keccak_bytes;
using zilkworm::TrieNodeFlat;

namespace {

struct Bytes32Less {
    bool operator()(const bytes32& a, const bytes32& b) const {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }
};

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_triebuild_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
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
        o.map_size = 1024ull << 20;
        o.retention = 8;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

Bytes value_rlp(uint64_t v) {
    bytes32 val{};
    for (int i = 0; i < 8; ++i) val.bytes[31 - i] = static_cast<uint8_t>(v >> (8 * i));
    Bytes out;
    silkworm::rlp::encode(out, silkworm::zeroless_view(ByteView{val.bytes, 32}));
    return out;
}

//! Root via GridMPT, which shares no code with HashBuilder: unfold/fold over a
//! grid rather than Erigon's GenStructStep. It is the oracle here because it is
//! the engine already validated against mainnet block-by-block, which is far
//! stronger evidence than a reference implementation written for this test.
bytes32 gridmpt_root(const std::map<bytes32, Bytes, Bytes32Less>& leaves) {
    const auto prestate =
        DirectState::build_blob_from_accounts({}, /*block_hashes=*/{}, /*code_store=*/{});
    std::vector<uint8_t> empty_nodes;
    {
        zilkworm::MphfBuilder<32> nb{zilkworm::kMphfNodeStoreMagic, zilkworm::kMphfMapVersion};
        empty_nodes = std::move(nb).finalize();
    }
    auto pre = prestate;
    DirectState direct{std::span<uint8_t>{pre}, std::span<uint8_t>{empty_nodes}};

    std::vector<TrieNodeFlat> updates;
    updates.reserve(leaves.size());
    for (const auto& [k, v] : leaves) {
        REQUIRE(v.size() <= 112);
        auto& n = updates.emplace_back(k);
        n.self_initial_len = 0;  // insert: no pre-existing leaf
        n.ext_initial = {};
        std::memcpy(n.buf, v.data(), v.size());
        n.current_off = 0;
        n.current_len = static_cast<uint8_t>(v.size());
    }
    zilkworm::GridMPT<true> trie{direct, silkworm::kEmptyRoot};
    const auto root = trie.calc_root_from_updates({updates.data(), updates.size()});
    REQUIRE_FALSE(trie.failed());
    return root;
}

}  // namespace

TEST_CASE("BulkTrieBuilder agrees with GridMPT and its rows are readable",
          "[node][trie][unit09]") {
    constexpr size_t kN = 4000;
    std::map<bytes32, Bytes, Bytes32Less> leaves;
    for (size_t i = 0; i < kN; ++i) {
        bytes32 raw{};
        for (int b = 0; b < 8; ++b) raw.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
        leaves.emplace(keccak_bytes(ByteView{raw.bytes, 32}), value_rlp(i + 1));
    }
    REQUIRE(leaves.size() == kN);

    const bytes32 expected = gridmpt_root(leaves);

    TempDb tmp{"diff"};
    auto db = tmp.open();
    const evmc::bytes32 owner{};  // account trie

    bytes32 built{};
    {
        auto txn = db->begin_write();
        REQUIRE(txn.has_value());
        BulkTrieBuilder b{*db, *txn, owner};
        for (const auto& [k, v] : leaves) b.add_leaf(k, ByteView{v.data(), v.size()});
        auto r = b.finish();
        REQUIRE(r.has_value());
        built = *r;
        CHECK(b.leaves_added() == kN);
        CHECK(b.rows_written() > 0);
        REQUIRE(txn->commit().has_value());
    }

    // Two independent engines on the same leaves.
    CHECK(built == expected);

    // And the rows the builder wrote must be walkable: this is what a node
    // actually does with them, and it is a different code path again.
    auto rtxn = db->begin_read();
    REQUIRE(rtxn.has_value());
    size_t found = 0;
    for (const auto& [k, v] : leaves) {
        const auto got = lookup_trie(*db, *rtxn, owner, built, k);
        REQUIRE(got.status == TrieLookup::Status::kFound);
        REQUIRE(got.value.size() == v.size());
        REQUIRE(std::memcmp(got.value.data(), v.data(), v.size()) == 0);
        ++found;
    }
    CHECK(found == kN);

    // A key that is not present must be proved absent, not merely unfound: the
    // descent has to reach a point where the trie excludes it.
    bytes32 absent_raw{};
    absent_raw.bytes[0] = 0xAB;
    absent_raw.bytes[31] = 0xCD;
    const auto absent = lookup_trie(*db, *rtxn, owner, built, keccak_bytes(ByteView{absent_raw.bytes, 32}));
    CHECK(absent.status == TrieLookup::Status::kAbsent);
}

TEST_CASE("BulkTrieBuilder namespaces tries by owner", "[node][trie][unit09]") {
    TempDb tmp{"owner"};
    auto db = tmp.open();

    bytes32 k = keccak_bytes(ByteView{reinterpret_cast<const uint8_t*>("k"), 1});
    evmc::bytes32 owner_a{};
    evmc::bytes32 owner_b{};
    owner_b.bytes[0] = 0x01;

    bytes32 ra{}, rb{};
    {
        auto txn = db->begin_write();
        REQUIRE(txn.has_value());
        BulkTrieBuilder a{*db, *txn, owner_a};
        a.add_leaf(k, ByteView{reinterpret_cast<const uint8_t*>("\x01"), 1});
        auto r1 = a.finish();
        REQUIRE(r1.has_value());
        ra = *r1;

        BulkTrieBuilder b{*db, *txn, owner_b};
        b.add_leaf(k, ByteView{reinterpret_cast<const uint8_t*>("\x02"), 1});
        auto r2 = b.finish();
        REQUIRE(r2.has_value());
        rb = *r2;
        REQUIRE(txn->commit().has_value());
    }

    // Same key, different value, different owner: neither may overwrite the
    // other, which is the property that lets one store hold every storage trie.
    CHECK(ra != rb);
    auto rtxn = db->begin_read();
    REQUIRE(rtxn.has_value());
    const auto ga = lookup_trie(*db, *rtxn, owner_a, ra, k);
    const auto gb = lookup_trie(*db, *rtxn, owner_b, rb, k);
    REQUIRE(ga.status == TrieLookup::Status::kFound);
    REQUIRE(gb.status == TrieLookup::Status::kFound);
    REQUIRE(ga.value.size() == 1);
    REQUIRE(gb.value.size() == 1);
    CHECK(ga.value[0] == 0x01);
    CHECK(gb.value[0] == 0x02);
}
