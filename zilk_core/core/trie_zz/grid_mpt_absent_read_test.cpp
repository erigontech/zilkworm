// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// GridMPT<true, DirectState> regression tests: updates that read a key the trie does not have (no value to
// write; claimed as zero, 0x80, or as nothing), and lines that go away while the seek still
// climbs through them.
//
// A read of an absent key used to insert a leaf with an empty value at the point where the key
// leaves the trie, which folded away again. Folding it deleted it and every ancestor it left empty
// (cascade_delete), and the seek went on from lines it had just popped; and a branch left with a
// single child the walk had already folded could not absorb it, the new hash not being in the
// witness. A read of an absent key now inserts nothing, and a witness leaf without a value, the
// other way an empty line got into the grid, is rejected.

#include <algorithm>
#include <array>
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
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>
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

bytes32 key_from_hex(const char* s) {
    const auto b = silkworm::from_hex(s);
    REQUIRE((b && b->size() == 32));
    bytes32 k;
    std::memcpy(k.bytes, b->data(), 32);
    return k;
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

// What an update claims as the value before the block for a key absent from the trie: a zero slot (0x80)
// or nothing. A claim of an empty value must not be a null view: a forged empty-valued leaf is compared
// against it.
enum class Claim { kZero, kNone };
const uint8_t kZeroRlp[1] = {0x80};

struct Update {
    bytes32 key;
    ByteView initial;
    Bytes current;  // empty: a read
};

// Runs `updates` (sorted here) against a complete witness of the trie `pre` (leaves as given, an
// empty value included) and returns the root. `valid`: the witness holds only nodes a trie can have.
bytes32 walk(const Bytes32Map& pre, std::vector<Update> updates, bool valid = true) {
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
    if (valid) {
        CHECK(trie.missing_count() == 0);
        CHECK_FALSE(trie.failed());
    } else {
        CHECK(trie.failed());
    }
    return got;
}

}  // namespace

// Two reads of absent keys that share 8 nibbles, after an insert: the second read split the first one's
// empty leaf into an extension over a branch of the two, all of it empty. The next update's seek folded
// both leaves, the cascade took the branch and the extension, and the seek went on to the popped
// extension's line and descended from it, into std::unreachable() in fold_line.
TEST_CASE("GridMPT<true, DirectState> reads of absent keys that share a prefix", "[trie][gridmpt]") {
    const bytes32 k1 = key_from_hex("6d6c288fd01ac4893bdbcdc3b9717bba13a845056ba772398a7eaae0fffa47d9");
    const bytes32 a1 = key_from_hex("8600baa419999186f17a33e3b26008a6485f6a918223719d7d3a6f39092c4621");
    const bytes32 a2 = key_from_hex("8600baa43020cf1673e00210b7a2eccfc4fb8711dbda71bddfe0d69722b4aa79");
    const bytes32 k4 = key_from_hex("895ee3e68994cc766f08bfa57440dc818ebc401ba875058cc9e979ef89f132f1");
    for (const Claim claim : {Claim::kZero, Claim::kNone}) {
        const ByteView absent = claim == Claim::kZero ? ByteView{kZeroRlp, 1} : ByteView{};
        CAPTURE(claim == Claim::kZero);
        const bytes32 got = walk({}, {{k1, {}, value(1)}, {a1, absent, {}}, {a2, absent, {}}, {k4, {}, value(4)}});
        CHECK(got == hashbuilder_root({{k1, value(1)}, {k4, value(4)}}, nullptr));
    }
}

// A read of an absent key that leaves an extension inside its path, then a write below that extension.
// The read split the extension into a branch over its empty leaf and the extension's child; the write
// folded that child into the branch with a new hash, and only then did the empty leaf fold away, leaving
// the branch a single child to absorb whose hash the witness does not have.
TEST_CASE("GridMPT<true, DirectState> read of an absent key inside an extension before a write below it", "[trie][gridmpt]") {
    // branch{2 -> ext(0,2) -> branch{0 -> K0, 1 -> ext(2) -> branch{0 -> K1, 1 -> K2}}, 7 -> R}; the absent
    // key goes 2,0,2,1 then 0, where the inner extension has 2.
    const bytes32 k0 = key_with_nibbles({2, 0, 2, 0}, 1);
    const bytes32 k1 = key_with_nibbles({2, 0, 2, 1, 2, 0}, 2);
    const bytes32 k2 = key_with_nibbles({2, 0, 2, 1, 2, 1}, 3);
    const bytes32 r = key_with_nibbles({7}, 4);
    const bytes32 absent_key = key_with_nibbles({2, 0, 2, 1, 0}, 5);
    const Bytes32Map pre{{k0, value(1)}, {k1, value(2)}, {k2, value(3)}, {r, value(4)}};
    for (const Claim claim : {Claim::kZero, Claim::kNone}) {
        const ByteView absent = claim == Claim::kZero ? ByteView{kZeroRlp, 1} : ByteView{};
        CAPTURE(claim == Claim::kZero);
        const Bytes v3 = pre.at(k2);
        const bytes32 got = walk(pre, {{absent_key, absent, {}}, {k2, ByteView{v3}, value(9)}});
        Bytes32Map post = pre;
        post[k2] = value(9);
        CHECK(got == hashbuilder_root(post, nullptr));
    }
}

// A forged witness: two leaves without a value under an extension, which the batch reads as such. As
// with the empty leaves above, the next update's seek folded them, the cascade took the branch and the
// extension too, and the seek descended from the popped extension's line, into std::unreachable(). No
// trie has a leaf without a value: decode_node() rejects it, and the walk fails.
TEST_CASE("GridMPT<true, DirectState> rejects a witness leaf without a value", "[trie][gridmpt]") {
    const bytes32 k1 = key_from_hex("6d6c288fd01ac4893bdbcdc3b9717bba13a845056ba772398a7eaae0fffa47d9");
    const bytes32 a1 = key_from_hex("8600baa419999186f17a33e3b26008a6485f6a918223719d7d3a6f39092c4621");
    const bytes32 a2 = key_from_hex("8600baa43020cf1673e00210b7a2eccfc4fb8711dbda71bddfe0d69722b4aa79");
    const bytes32 k4 = key_from_hex("895ee3e68994cc766f08bfa57440dc818ebc401ba875058cc9e979ef89f132f1");
    const Bytes32Map pre{{k1, value(1)}, {a1, Bytes{}}, {a2, Bytes{}}};
    const ByteView empty{kZeroRlp, 0};
    CHECK(walk(pre, {{a1, empty, {}}, {a2, empty, {}}, {k4, {}, value(4)}}, /*valid=*/false) == bytes32{});
}

// A fold whose updates change no node -- a read-only proof of a slot's pre-value, or a claim of absence
// walked -- used to put its unchanged root row again: an identical rewrite of the row the store already
// holds (an undo record for a write that changes nothing), and with the hash-node table on one node_link
// more than anything ever unlinks, a refcount that drifted up one such fold at a time. The sink-path root
// now takes the shortcut the no-sink paths always took, and a fold that does change the root still puts it.
TEST_CASE("GridMPT<true, DirectState> an unchanged root is not put again", "[trie][gridmpt]") {
    const bytes32 k1 = key_from_hex("6d6c288fd01ac4893bdbcdc3b9717bba13a845056ba772398a7eaae0fffa47d9");
    const bytes32 k2 = key_from_hex("895ee3e68994cc766f08bfa57440dc818ebc401ba875058cc9e979ef89f132f1");
    const bytes32 k3 = key_with_nibbles({3, 7}, 5);
    const bytes32 a1 = key_with_nibbles({9, 0}, 6);  // a key the trie does not have
    const Bytes32Map pre{{k1, value(1)}, {k2, value(2)}, {k3, value(3)}};
    Bytes32Map nodes;
    const bytes32 pre_root = hashbuilder_root(pre, &nodes);
    std::vector<uint8_t> prestate = DirectState::build_blob_from_accounts({}, /*block_hashes=*/{}, /*code_store=*/{});
    std::vector<uint8_t> nodestore = build_node_store(nodes);
    DirectState direct{std::span<uint8_t>{prestate}, std::span<uint8_t>{nodestore}};

    struct PutSink final : NodeSink {
        std::vector<std::string> paths;
        void put(const evmc::bytes32&, std::span<const uint8_t> path, const evmc::bytes32&,
                 ByteView) override {
            paths.emplace_back(path.begin(), path.end());
        }
        void unlink(const evmc::bytes32&) override {}
    } sink;

    // The values the updates' ext_initial views point into: alive for every walk below.
    const Bytes v1 = pre.at(k1);
    const Bytes v9 = value(9);

    // A claim of absence: the update's initial value is the zero RLP and it carries no current.
    std::vector<TrieNodeFlat> flat;  // must never reallocate: GridMPT keeps views into TrieNodeFlat::buf
    const ByteView zero{kZeroRlp, 1};
    {
        auto& node = flat.emplace_back(a1);
        node.ext_initial = zero;
    }
    GridMPT<true, DirectState> trie{direct, pre_root};
    trie.set_node_sink(&sink);
    const bytes32 got = trie.calc_root_from_updates({flat.data(), flat.size()});
    CHECK(trie.missing_count() == 0);
    CHECK_FALSE(trie.failed());
    CHECK(got == pre_root);
    INFO("puts: " << sink.paths.size());
    CHECK(sink.paths.empty());

    // A read-only proof of a slot's pre-value: the same, with an update whose current is empty and whose
    // initial is the value the trie holds.
    sink.paths.clear();
    direct.reset_for_block();
    flat.clear();
    {
        auto& node = flat.emplace_back(k1);
        node.ext_initial = ByteView{v1.data(), v1.size()};
    }
    GridMPT<true, DirectState> trie2{direct, pre_root};
    trie2.set_node_sink(&sink);
    CHECK(trie2.calc_root_from_updates({flat.data(), flat.size()}) == pre_root);
    CHECK(trie2.missing_count() == 0);
    CHECK_FALSE(trie2.failed());
    CHECK(sink.paths.empty());

    // A fold that changes the root puts its row, once, at the empty path.
    sink.paths.clear();
    direct.reset_for_block();
    flat.clear();
    {
        auto& node = flat.emplace_back(k1);
        node.ext_initial = ByteView{v1.data(), v1.size()};
        node.current_off = 40;
        node.current_len = static_cast<uint8_t>(v9.size());
        std::memcpy(node.buf + 40, v9.data(), v9.size());
    }
    GridMPT<true, DirectState> trie3{direct, pre_root};
    trie3.set_node_sink(&sink);
    Bytes32Map post = pre;
    post[k1] = v9;
    CHECK(trie3.calc_root_from_updates({flat.data(), flat.size()}) == hashbuilder_root(post, nullptr));
    CHECK(trie3.missing_count() == 0);
    CHECK_FALSE(trie3.failed());
    // The changed leaf's row and the root's row at the empty path.
    REQUIRE(sink.paths.size() == 2);
    REQUIRE(std::count_if(sink.paths.begin(), sink.paths.end(),
                          [](const std::string& p) { return p.empty(); }) == 1);
}

// 32-byte cells are rejected at decode.
TEST_CASE("GridMPT<true, DirectState> rejects a branch holding a 32-byte cell", "[trie][gridmpt]") {
    const bytes32 ka = key_with_nibbles({2}, 0xA);
    const bytes32 kb = key_with_nibbles({7}, 0xB);
    Bytes32Map nodes;
    hashbuilder_root({{ka, value(1)}, {kb, value(2)}}, &nodes);
    Bytes payload;
    for (uint8_t i = 0; i < 16; ++i) {
        if (i == 5) {
            payload.push_back(0xdf);
            for (uint8_t j = 1; j <= 31; ++j) payload.push_back(j);
            continue;
        }
        if (i != 2 && i != 7) {
            payload.push_back(0x80);
            continue;
        }
        // Leaf whose hp path starts with the fill nibble.
        const uint8_t fill_hp = i == 2 ? 0x3a : 0x3b;
        bool found = false;
        for (const auto& [h, rlp] : nodes) {
            if (rlp.size() > 3 && rlp[0] <= 0xf7 && std::memchr(rlp.data(), fill_hp, 4) != nullptr &&
                rlp.size() < 60) {
                payload.push_back(0xa0);
                payload.append(ByteView{h.bytes, 32});
                found = true;
                break;
            }
        }
        REQUIRE(found);
    }
    payload.push_back(0x80);
    Bytes root_rlp;
    silkworm::rlp::encode_header(root_rlp, {.list = true, .payload_length = payload.size()});
    root_rlp.append(payload);
    const bytes32 pre_root = keccak_bytes(root_rlp);
    nodes.emplace(pre_root, root_rlp);

    std::vector<uint8_t> prestate = DirectState::build_blob_from_accounts({}, /*block_hashes=*/{}, /*code_store=*/{});
    std::vector<uint8_t> nodestore = build_node_store(nodes);
    DirectState direct{std::span<uint8_t>{prestate}, std::span<uint8_t>{nodestore}};
    const Bytes v1 = value(1);
    std::vector<TrieNodeFlat> flat;
    flat.reserve(1);
    auto& node = flat.emplace_back(ka);
    node.ext_initial = ByteView{v1};
    const Bytes v9 = value(9);
    node.current_off = 40;
    node.current_len = static_cast<uint8_t>(v9.size());
    std::memcpy(node.buf + 40, v9.data(), v9.size());
    {
        BranchNode b;
        bool is_leaf{};
        std::array<uint8_t, 64> path{};
        uint8_t plen{};
        ByteView second{};
        CHECK(decode_node(ByteView{payload}, b, is_leaf, path, plen, second) == kInvalid);
    }
    GridMPT<true, DirectState> trie{direct, pre_root};
    (void)trie.calc_root_from_updates({flat.data(), flat.size()});
    CHECK(trie.failed());
}
