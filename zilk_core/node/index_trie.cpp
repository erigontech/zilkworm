// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "index_trie.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstring>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>

namespace zilkworm::host {

namespace {

    using silkworm::Bytes;
    using silkworm::ByteView;

    // Hex-prefix encoding (hash_builder.cpp's encode_path).
    Bytes hex_prefix(ByteView nibbles, bool leaf) {
        Bytes res(nibbles.size() / 2 + 1, '\0');
        const bool odd = (nibbles.size() & 1u) != 0;
        res[0] = static_cast<uint8_t>((leaf ? 0x20 : 0x00) + (odd ? 0x10 : 0x00));
        if (odd) {
            res[0] |= nibbles[0];
            nibbles = nibbles.substr(1);
        }
        for (size_t k = 1; k < res.size(); ++k) res[k] = static_cast<uint8_t>((nibbles[2 * k - 2] << 4) + nibbles[2 * k - 1]);
        return res;
    }

    // hash_builder.cpp's node_ref: the RLP itself under 32 bytes, else the wrapped keccak.
    Bytes as_ref(const Bytes& rlp) {
        if (rlp.size() < 32) return rlp;
        Bytes r(33, '\0');
        r[0] = silkworm::rlp::kEmptyStringCode + 32;
        const auto h = silkworm::keccak256(rlp);
        std::memcpy(&r[1], h.bytes, 32);
        return r;
    }

    Bytes list(const Bytes& payload) {
        Bytes out;
        out.reserve(payload.size() + 9);
        silkworm::rlp::encode_header(out, silkworm::rlp::Header{.list = true, .payload_length = payload.size()});
        out.append(payload);
        return out;
    }

    size_t lcp(ByteView a, ByteView b) {
        size_t k = 0;
        while (k < a.size() && k < b.size() && a[k] == b[k]) ++k;
        return k;
    }

}  // namespace

IndexTrie::IndexTrie(size_t n) : keys_(n), order_(n), depth_(n, 0) {
    assert(n <= kMaxSize);
    Bytes k;
    for (size_t i = 0; i < n; ++i) {
        k.clear();
        silkworm::rlp::encode(k, static_cast<uint64_t>(i));
        Key& key = keys_[i];
        const size_t kb = std::min<size_t>(k.size(), 4);  // 4 for i < kMaxSize
        key.len = static_cast<uint8_t>(2 * kb);
        for (size_t b = 0; b < kb; ++b) {
            key.nib[2 * b] = k[b] >> 4;
            key.nib[2 * b + 1] = k[b] & 0x0f;
        }
        order_[i] = static_cast<uint32_t>(i);
    }
    std::sort(order_.begin(), order_.end(), [&](uint32_t a, uint32_t b) { return keys_[a].view() < keys_[b].view(); });
    if (n > 0) shape_(0, n, 0);
}

void IndexTrie::shape_(size_t lo, size_t hi, size_t depth) {
    if (hi - lo == 1) {
        depth_[order_[lo]] = static_cast<uint8_t>(depth);
        return;
    }
    const size_t d = lcp(keys_[order_[lo]].view(), keys_[order_[hi - 1]].view());  // >= depth: one subtree
    for (size_t a = lo; a < hi;) {
        size_t b = a + 1;
        while (b < hi && keys_[order_[b]].nib[d] == keys_[order_[a]].nib[d]) ++b;
        shape_(a, b, d + 1);
        a = b;
    }
}

void IndexTrie::leaf_ref(size_t i, ByteView value, Bytes& ref) const {
    const Bytes path = hex_prefix(keys_[i].view().substr(depth_[i]), true);
    Bytes payload;
    payload.reserve(path.size() + value.size() + 12);
    silkworm::rlp::encode(payload, ByteView{path});
    silkworm::rlp::encode(payload, value);
    ref = as_ref(list(payload));
}

Bytes IndexTrie::node_(size_t lo, size_t hi, size_t depth, const std::vector<Bytes>& refs) const {
    if (hi - lo == 1) return refs[order_[lo]];
    const size_t d = lcp(keys_[order_[lo]].view(), keys_[order_[hi - 1]].view());
    Bytes branch;
    unsigned next = 0;
    for (size_t a = lo; a < hi;) {
        const uint8_t nib = keys_[order_[a]].nib[d];
        size_t b = a + 1;
        while (b < hi && keys_[order_[b]].nib[d] == nib) ++b;
        for (; next < nib; ++next) branch.push_back(silkworm::rlp::kEmptyStringCode);
        branch.append(node_(a, b, d + 1, refs));
        ++next;
        a = b;
    }
    for (; next < 17; ++next) branch.push_back(silkworm::rlp::kEmptyStringCode);  // the rest, and the value slot
    Bytes ref = as_ref(list(branch));
    if (d == depth) return ref;
    // The keys share d - depth more nibbles: an extension above the branch.
    Bytes ext;
    silkworm::rlp::encode(ext, ByteView{hex_prefix(keys_[order_[lo]].view().substr(depth, d - depth), false)});
    ext.append(ref);
    return as_ref(list(ext));
}

evmc::bytes32 IndexTrie::root(const std::vector<Bytes>& refs) const {
    if (depth_.empty()) return silkworm::kEmptyRoot;
    const Bytes r = node_(0, depth_.size(), 0, refs);
    if (r.size() == 33) {
        evmc::bytes32 h;
        std::memcpy(h.bytes, &r[1], 32);
        return h;
    }
    return std::bit_cast<evmc::bytes32>(silkworm::keccak256(r));
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
