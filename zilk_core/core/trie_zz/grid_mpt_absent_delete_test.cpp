// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
// A delete of an absent key is a no-op in GridMPT.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <map>
#include <span>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/mphf_builder.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/types_zz/flat_kv.hpp>

using namespace zilkworm;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

struct Bytes32Less {
    bool operator()(const bytes32& a, const bytes32& b) const noexcept {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }
};
using Bytes32Map = std::map<bytes32, Bytes, Bytes32Less>;

bytes32 hashbuilder_root(const Bytes32Map& leaves, Bytes32Map* sink) {
    if (leaves.empty()) return silkworm::kEmptyRoot;
    silkworm::trie::HashBuilder hb;
    if (sink != nullptr) {
        hb.rlp_collector = [sink](ByteView, ByteView node_rlp) { sink->emplace(keccak_bytes(node_rlp), Bytes{node_rlp}); };
    }
    for (const auto& [k, v] : leaves) {
        hb.add_leaf(silkworm::trie::unpack_nibbles(ByteView{k.bytes, 32}), v);
    }
    return hb.root_hash();
}

std::vector<uint8_t> build_node_store(const Bytes32Map& nodes) {
    MphfBuilder<32> nb{kMphfNodeStoreMagic, kMphfMapVersion};
    for (const auto& [h, rlp] : nodes) {
        std::vector<uint8_t> body;
        FlatKv::encode(body, h, rlp);
        nb.add(hash_key8(h), ByteView{body.data(), body.size()});
    }
    return std::move(nb).finalize();
}

// A hashed trie key: the given nibbles, then `fill` repeated.
bytes32 key_with_nibbles(std::initializer_list<uint8_t> nibs, uint8_t fill) {
    bytes32 k{};
    size_t i = 0;
    for (uint8_t n : nibs) {
        k.bytes[i / 2] |= static_cast<uint8_t>(i % 2 == 0 ? n << 4 : n);
        ++i;
    }
    for (; i < 64; ++i) k.bytes[i / 2] |= static_cast<uint8_t>(i % 2 == 0 ? fill << 4 : fill);
    return k;
}

Bytes value(uint8_t v) { return Bytes{0x84, v, v, v, v}; }

// The initial claim for an absent key: zero slot or nothing.
enum class Claim { kZero, kNone };
const uint8_t kZeroRlp[1] = {0x80};

struct Update {
    bytes32 key;
    ByteView initial;
    Bytes current;  // empty: a read
};

bytes32 walk(const Bytes32Map& pre, std::vector<Update> updates) {
    Bytes32Map nodes;
    const bytes32 pre_root = hashbuilder_root(pre, &nodes);
    std::vector<uint8_t> prestate = DirectState::build_blob_from_accounts({}, /*block_hashes=*/{}, /*code_store=*/{});
    std::vector<uint8_t> nodestore = build_node_store(nodes);
    DirectState direct{std::span<uint8_t>{prestate}, std::span<uint8_t>{nodestore}};

    std::ranges::sort(updates, [](const Update& a, const Update& b) {
        return std::memcmp(a.key.bytes, b.key.bytes, 32) < 0;
    });
    std::vector<TrieNodeFlat> flat;  // must never reallocate: GridMPT keeps views into TrieNodeFlat::buf
    flat.reserve(updates.size());
    for (const auto& u : updates) {
        auto& node = flat.emplace_back(u.key);
        node.ext_initial = u.initial;
        node.current_off = 40;
        node.current_len = static_cast<uint8_t>(u.current.size());
        if (!u.current.empty()) std::memcpy(node.buf + 40, u.current.data(), u.current.size());
    }
    GridMPT<true, DirectState> trie{direct, pre_root};
    const bytes32 got = trie.calc_root_from_updates({flat.data(), flat.size()});
    CHECK(trie.missing_count() == 0);
    CHECK_FALSE(trie.failed());
    return got;
}

}  // namespace

namespace {
const Bytes kDelete{0x80};

void check_absent_delete(const Bytes32Map& pre, const bytes32& absent_key) {
    for (const Claim claim : {Claim::kZero, Claim::kNone}) {
        const ByteView init = claim == Claim::kZero ? ByteView{kZeroRlp, 1} : ByteView{};
        CAPTURE(claim == Claim::kZero);
        CHECK(walk(pre, {{absent_key, init, kDelete}}) == hashbuilder_root(pre, nullptr));
    }
}
}  // namespace

TEST_CASE("GridMPT<true, DirectState> delete of an absent key in an empty trie", "[trie][gridmpt]") {
    check_absent_delete({}, key_with_nibbles({3, 4}, 5));
}

TEST_CASE("GridMPT<true, DirectState> delete of an absent key at an empty branch slot", "[trie][gridmpt]") {
    const Bytes32Map pre{{key_with_nibbles({1}, 1), value(1)}, {key_with_nibbles({2}, 2), value(2)}};
    check_absent_delete(pre, key_with_nibbles({9}, 5));
}

TEST_CASE("GridMPT<true, DirectState> delete of an absent key leaving an extension", "[trie][gridmpt]") {
    const Bytes32Map pre{{key_with_nibbles({2, 0, 2, 0}, 1), value(1)}, {key_with_nibbles({2, 0, 2, 1}, 2), value(2)}};
    check_absent_delete(pre, key_with_nibbles({2, 0, 5}, 5));
}

TEST_CASE("GridMPT<true, DirectState> delete of an absent key leaving a leaf", "[trie][gridmpt]") {
    const Bytes32Map pre{{key_with_nibbles({6, 1, 2}, 1), value(1)}};
    check_absent_delete(pre, key_with_nibbles({6, 1, 3}, 5));
}

TEST_CASE("GridMPT<true, DirectState> absent deletes between real writes", "[trie][gridmpt]") {
    const Bytes32Map pre{{key_with_nibbles({1}, 1), value(1)}, {key_with_nibbles({6, 1, 2}, 1), value(2)}};
    const bytes32 w = key_with_nibbles({1}, 1);
    Bytes32Map post = pre;
    post[w] = value(7);
    const Bytes v1 = pre.at(w);
    CHECK(walk(pre, {{key_with_nibbles({0, 5}, 4), {}, kDelete},
                     {w, ByteView{v1}, value(7)},
                     {key_with_nibbles({6, 1, 3}, 5), {}, kDelete},
                     {key_with_nibbles({9}, 6), {}, kDelete}}) == hashbuilder_root(post, nullptr));
}

TEST_CASE("GridMPT<true, DirectState> delete of an absent key with a bogus claim fails", "[trie][gridmpt]") {
    const Bytes32Map pre{{key_with_nibbles({1}, 1), value(1)}, {key_with_nibbles({2}, 2), value(2)}};
    Bytes32Map nodes;
    const bytes32 pre_root = hashbuilder_root(pre, &nodes);
    std::vector<uint8_t> prestate = DirectState::build_blob_from_accounts({}, {}, {});
    std::vector<uint8_t> nodestore = build_node_store(nodes);
    DirectState direct{std::span<uint8_t>{prestate}, std::span<uint8_t>{nodestore}};
    const Bytes bogus = value(9);
    TrieNodeFlat node{key_with_nibbles({9}, 5)};
    node.ext_initial = ByteView{bogus};
    node.current_off = 40;
    node.current_len = 1;
    node.buf[40] = 0x80;
    GridMPT<true, DirectState> trie{direct, pre_root};
    trie.calc_root_from_updates({&node, 1});
    CHECK(trie.failed());
}
