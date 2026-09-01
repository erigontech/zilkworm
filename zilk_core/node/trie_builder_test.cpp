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
#include <zilk_core/node/trie_test_util.hpp>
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

}  // namespace


TEST_CASE("BulkTrieBuilder agrees with GridMPT and its rows are readable",
          "[node][trie][unit09]") {
    constexpr size_t kN = 4000;
    zilkworm::host::testutil::LeafMap leaves;
    for (size_t i = 0; i < kN; ++i) {
        bytes32 raw{};
        for (int b = 0; b < 8; ++b) raw.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
        leaves.emplace(keccak_bytes(ByteView{raw.bytes, 32}), value_rlp(i + 1));
    }
    REQUIRE(leaves.size() == kN);

    const bytes32 expected = zilkworm::host::testutil::gridmpt_root(leaves);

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

// Do the import and the fold put nodes in the SAME places?
//
// The existing differential test above compares roots, and roots agreeing does
// not mean the two engines laid the trie out identically -- a node embedded in
// its parent by one and given its own row by the other produces the same root
// and a different set of positions. That matters because the import builds the
// trie with HashBuilder and every subsequent block reads it with GridMPT: if
// they disagree about where a node lives, chained execution asks for nodes the
// path store does not hold, which is exactly the symptom in unit 17 §17.9.
TEST_CASE("BulkTrieBuilder and GridMPT agree on node positions, not just the root",
          "[node][trie][unit17]") {
    constexpr size_t kN = 3000;
    zilkworm::host::testutil::LeafMap leaves;
    for (size_t i = 0; i < kN; ++i) {
        bytes32 raw{};
        for (int b = 0; b < 8; ++b) raw.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
        leaves.emplace(keccak_bytes(ByteView{raw.bytes, 32}), value_rlp(i + 1));
    }

    // --- the import's layout -------------------------------------------------
    TempDb tmp{"layout"};
    auto db = tmp.open();
    const evmc::bytes32 owner{};
    std::map<std::string, bytes32> built;
    bytes32 built_root{};
    {
        auto txn = db->begin_write();
        REQUIRE(txn.has_value());
        BulkTrieBuilder b{
            [&](const evmc::bytes32& o, std::span<const uint8_t> path, const evmc::bytes32& h,
                ByteView rlp) {
                std::string key(path.begin(), path.end());
                built[key] = h;
                return db->put_node_at(*txn, o, path, h, rlp).has_value();
            },
            owner};
        for (const auto& [k, v] : leaves) b.add_leaf(k, ByteView{v.data(), v.size()});
        auto r = b.finish();
        REQUIRE(r.has_value());
        built_root = *r;
        REQUIRE(txn->commit().has_value());
    }

    // --- the fold's layout ---------------------------------------------------
    std::map<std::string, bytes32> folded;
    const bytes32 folded_root =
        zilkworm::host::testutil::gridmpt_positions(leaves, folded);

    CHECK(built_root == folded_root);  // the weaker property, already covered

    // The stronger one: same positions, same node at each.
    std::vector<std::string> only_built, only_folded, differing;
    for (const auto& [k, h] : built) {
        auto it = folded.find(k);
        if (it == folded.end()) only_built.push_back(k);
        else if (it->second != h) differing.push_back(k);
    }
    for (const auto& [k, h] : folded) {
        if (!built.count(k)) only_folded.push_back(k);
    }
    auto show = [](const std::vector<std::string>& v) {
        std::string out;
        for (size_t i = 0; i < v.size() && i < 5; ++i) {
            out += " [";
            for (char c : v[i]) out.push_back("0123456789abcdef"[static_cast<unsigned char>(c) & 0x0F]);
            out += "]";
        }
        return out;
    };
    INFO("built=" << built.size() << " folded=" << folded.size()
                  << " only_built=" << only_built.size() << show(only_built)
                  << " only_folded=" << only_folded.size() << show(only_folded)
                  << " differing=" << differing.size() << show(differing));
    CHECK(only_built.empty());
    CHECK(only_folded.empty());
    CHECK(differing.empty());
}

// Small tries are where extensions live, and the layout test above does not
// reach them.
//
// A 3,000-leaf trie of sequential keccaks is broad and shallow: mostly branches,
// few extensions. A contract with two or three storage slots is the opposite --
// long extension paths and nodes near the 32-byte embedding boundary. Unit 17
// §17.10's stale positions are all depth 1-4 with 39 to 66 byte nodes, and the
// same paths recur across unrelated accounts, which is what proxy contracts
// sharing a storage layout would produce.
TEST_CASE("BulkTrieBuilder and GridMPT agree on small, extension-heavy tries",
          "[node][trie][unit17]") {
    TempDb tmp{"small"};
    auto db = tmp.open();

    auto key_of = [](uint64_t i) {
        bytes32 raw{};
        for (int b = 0; b < 8; ++b) raw.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
        return keccak_bytes(ByteView{raw.bytes, 32});
    };

    size_t shapes = 0, mismatched = 0;
    std::string first_detail;
    for (uint64_t base = 0; base < 60; ++base) {
        for (size_t count = 1; count <= 5; ++count) {
            zilkworm::host::testutil::LeafMap leaves;
            for (size_t j = 0; j < count; ++j) {
                // Mix short and long values so nodes land on both sides of the
                // 32-byte boundary where a node stops having a row of its own.
                leaves.emplace(key_of(base * 7 + j),
                               value_rlp((j % 2) ? (1u + j) : (0x1000000ull + base + j)));
            }
            ++shapes;

            std::map<std::string, bytes32> built;
            evmc::bytes32 owner{};
            owner.bytes[0] = static_cast<uint8_t>(base);
            owner.bytes[1] = static_cast<uint8_t>(count);
            bytes32 built_root{};
            {
                auto txn = db->begin_write();
                REQUIRE(txn.has_value());
                BulkTrieBuilder b{[&](const evmc::bytes32& o, std::span<const uint8_t> path,
                                      const evmc::bytes32& h, ByteView rlp) {
                                      built[std::string(path.begin(), path.end())] = h;
                                      return db->put_node_at(*txn, o, path, h, rlp).has_value();
                                  },
                                  owner};
                for (const auto& [k, v] : leaves) b.add_leaf(k, ByteView{v.data(), v.size()});
                auto r = b.finish();
                REQUIRE(r.has_value());
                built_root = *r;
                REQUIRE(txn->commit().has_value());
            }

            std::map<std::string, bytes32> folded;
            const bytes32 folded_root =
                zilkworm::host::testutil::gridmpt_positions(leaves, folded);

            auto hexpath = [](const std::string& p) {
                std::string o;
                for (char c : p) o.push_back("0123456789abcdef"[static_cast<unsigned char>(c) & 0x0F]);
                return o.empty() ? std::string{"(root)"} : o;
            };
            if (built_root != folded_root || built != folded) {
                ++mismatched;
                if (first_detail.empty()) {
                    first_detail = "base=" + std::to_string(base) +
                                   " count=" + std::to_string(count) + " roots_equal=" +
                                   (built_root == folded_root ? "yes" : "no");
                    for (const auto& [k, h] : built) {
                        auto it = folded.find(k);
                        if (it == folded.end()) first_detail += " import-only[" + hexpath(k) + "]";
                        else if (it->second != h) first_detail += " differs[" + hexpath(k) + "]";
                    }
                    for (const auto& [k, h] : folded) {
                        if (!built.count(k)) first_detail += " fold-only[" + hexpath(k) + "]";
                    }
                }
            }
        }
    }
    INFO("shapes=" << shapes << " mismatched=" << mismatched << "  " << first_detail);
    CHECK(mismatched == 0);
}
