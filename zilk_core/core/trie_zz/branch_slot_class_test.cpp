// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Branch slot and extension child encodings.

#include <array>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>

using namespace zilkworm;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

Bytes cell(size_t payload) {
    Bytes c;
    c.push_back(static_cast<uint8_t>(0xc0 + payload));
    for (size_t j = 1; j <= payload; ++j) c.push_back(static_cast<uint8_t>(j));
    return c;
}

Bytes hash_ref() {
    Bytes h;
    h.push_back(0xa0);
    for (uint8_t j = 0; j < 32; ++j) h.push_back(static_cast<uint8_t>(0x40 + j));
    return h;
}

// Branch payload with one slot set.
Bytes payload_with(unsigned at, const Bytes& slot, const Bytes& value = Bytes{0x80}) {
    Bytes p;
    for (unsigned i = 0; i < 16; ++i) {
        if (i == at) {
            p.append(slot);
        } else {
            p.push_back(0x80);
        }
    }
    p.append(value);
    return p;
}

Kind node_kind(const Bytes& p, BranchNode& b) {
    bool is_leaf{};
    std::array<uint8_t, 64> path{};
    uint8_t plen{};
    ByteView second{};
    return decode_node(ByteView{p}, b, is_leaf, path, plen, second);
}

}  // namespace

TEST_CASE("branch slots: a 31-byte-payload cell is rejected, not read as a hash reference", "[trie][decode]") {
    for (unsigned at : {0u, 1u, 2u, 9u, 15u}) {
        CAPTURE(at);
        BranchNode b;
        const Bytes bad = payload_with(at, cell(31));
        CHECK(node_kind(bad, b) == kInvalid);
        BranchNode d;
        CHECK_FALSE(decode_branch(ByteView{bad}, d));
    }
}

TEST_CASE("branch slots: cells up to 30 payload bytes, empty and hash slots keep their classes", "[trie][decode]") {
    for (unsigned at : {0u, 1u, 2u, 9u, 15u}) {
        CAPTURE(at);
        for (size_t n : {size_t{1}, size_t{29}, size_t{30}}) {
            CAPTURE(n);
            const Bytes p = payload_with(at, cell(n));
            BranchNode b;
            REQUIRE(node_kind(p, b) == kBranch);
            CHECK(b.child_len[at] == n + 1);
            CHECK(b.child_ptr[at] == nullptr);
            CHECK(b.mask == (1u << at));
            BranchNode d;
            REQUIRE(decode_branch(ByteView{p}, d));
            CHECK(d.child_len[at] == n + 1);
            CHECK(d.mask == (1u << at));
            // Re-encoding reproduces the witness bytes.
            Bytes want;
            silkworm::rlp::encode_header(want, {.list = true, .payload_length = p.size()});
            want.append(p);
            CHECK(Bytes{encode_branch(b)} == want);
        }
        const Bytes h = payload_with(at, hash_ref());
        BranchNode b;
        REQUIRE(node_kind(h, b) == kBranch);
        CHECK(b.child_len[at] == 32);
        CHECK(b.child_ptr[at] == h.data() + at * 1 + 1);
        BranchNode d;
        REQUIRE(decode_branch(ByteView{h}, d));
        CHECK(d.child_len[at] == 32);
        CHECK(d.child_ptr[at] != nullptr);
    }
}

TEST_CASE("branch slots: a non-empty 17th value is rejected by both decoders", "[trie][decode]") {
    const Bytes valued = payload_with(3, hash_ref(), Bytes{0x84, 1, 2, 3, 4});
    BranchNode b;
    CHECK(node_kind(valued, b) == kInvalid);
    BranchNode d;
    CHECK_FALSE(decode_branch(ByteView{valued}, d));

    const Bytes plain = payload_with(3, hash_ref());
    CHECK(node_kind(plain, b) == kBranch);
    CHECK(decode_branch(ByteView{plain}, d));
}

TEST_CASE("branch slots: strings other than 0x80 and 0xa0+32 are rejected at every slot", "[trie][decode]") {
    const Bytes str31 = [] { Bytes c{0x9f}; for (uint8_t j = 1; j <= 31; ++j) c.push_back(j); return c; }();
    const Bytes str20 = [] { Bytes c{0x94}; for (uint8_t j = 1; j <= 20; ++j) c.push_back(j); return c; }();
    for (unsigned at : {0u, 1u, 2u, 15u}) {
        CAPTURE(at);
        for (const Bytes& slot : {str31, str20, Bytes{0x05}, Bytes{0x7f}}) {
            BranchNode b;
            const Bytes p = payload_with(at, slot);
            CHECK(node_kind(p, b) == kInvalid);
            BranchNode d;
            CHECK_FALSE(decode_branch(ByteView{p}, d));
        }
    }
}

TEST_CASE("extension children: only a 32-byte hash", "[trie][decode]") {
    const auto ext = [](const Bytes& child) {
        Bytes payload;
        payload.push_back(0x11);
        payload.append(child);
        return payload;
    };
    BranchNode b;
    bool is_leaf{};
    std::array<uint8_t, 64> path{};
    uint8_t plen{};
    ByteView second{};
    const Bytes ok = ext(hash_ref());
    CHECK(node_kind(ok, b) == kExtOrLeaf);
    CHECK(decode_ext_or_leaf(ByteView{ok}, is_leaf, path, plen, second));
    CHECK_FALSE(is_leaf);
    CHECK(second.size() == 32);
    Bytes str31{0x9f};
    for (uint8_t j = 1; j <= 31; ++j) str31.push_back(j);
    Bytes str20{0x94};
    for (uint8_t j = 1; j <= 20; ++j) str20.push_back(j);
    for (const Bytes& child : {str31, str20, cell(5)}) {
        const Bytes p = ext(child);
        CHECK(node_kind(p, b) == kInvalid);
        CHECK_FALSE(decode_ext_or_leaf(ByteView{p}, is_leaf, path, plen, second));
    }
}
