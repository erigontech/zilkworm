// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "leaf_stub.hpp"

#ifdef HOST_EXEC

#include <bit>
#include <cstring>

#include <zilk_core/core/common/endian.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>

namespace zilkworm::host {

namespace {

    evmc::bytes32 keccak_of(ByteView v) {
        return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v));
    }

    //! RLP list header for a payload of `n` bytes, written at `dst`.
    size_t list_header_into(uint8_t* dst, size_t n) noexcept {
        if (n < 56) {
            dst[0] = static_cast<uint8_t>(0xc0 + n);
            return 1;
        }
        const ByteView be = ::silkworm::endian::to_big_compact(static_cast<uint64_t>(n));
        dst[0] = static_cast<uint8_t>(0xf7 + be.size());
        std::memcpy(dst + 1, be.data(), be.size());
        return 1 + be.size();
    }

    //! leaf = [hp(suffix), value]. `value_rlp` is the leaf's value item payload
    //! (an account's RLP list, or a storage value's RLP string), which the leaf
    //! wraps as a string.
    size_t leaf_into(const evmc::bytes32& hashed_key, size_t depth, ByteView value_rlp,
                     uint8_t* out) noexcept {
        const auto nibs = ::zilkworm::nibbles64::from_bytes32(hashed_key);
        uint8_t hp[1 + 32];
        const uint8_t* hp_end =
            ::zilkworm::encode_hp_path(hp, nibs.nib.data() + depth, 64 - depth, /*leaf=*/true);
        const ByteView hp_view{hp, static_cast<size_t>(hp_end - hp)};

        const size_t payload = ::silkworm::rlp::length(hp_view) + ::silkworm::rlp::length(value_rlp);
        uint8_t* p = out;
        p += list_header_into(p, payload);
        p += ::silkworm::rlp::encode_into(p, hp_view);
        p += ::silkworm::rlp::encode_into(p, value_rlp);
        return static_cast<size_t>(p - out);
    }

    std::string key32(const evmc::bytes32& h) {
        return std::string{reinterpret_cast<const char*>(h.bytes), 32};
    }
    std::string key64(const evmc::bytes32& owner, const evmc::bytes32& h) {
        std::string k;
        k.reserve(64);
        k.append(reinterpret_cast<const char*>(owner.bytes), 32);
        k.append(reinterpret_cast<const char*>(h.bytes), 32);
        return k;
    }

}  // namespace

bool parse_leaf(ByteView rlp, LeafView& out) noexcept {
    auto h = ::silkworm::rlp::decode_header(rlp);
    if (!h || !h->list || h->payload_length != rlp.size()) return false;
    bool is_leaf = false;
    ByteView second{};
    // Fails on a branch: 17 items leave bytes over after the second.
    if (!::zilkworm::decode_ext_or_leaf(rlp, is_leaf, out.path, out.plen, second)) return false;
    if (!is_leaf) return false;
    out.value = second;
    return true;
}

bool leaf_full_key(std::span<const uint8_t> path, const LeafView& leaf, evmc::bytes32& out) noexcept {
    if (path.size() + leaf.plen != 64) return false;
    uint8_t nib[64];
    std::memcpy(nib, path.data(), path.size());
    std::memcpy(nib + path.size(), leaf.path.data(), leaf.plen);
    for (size_t i = 0; i < 32; ++i) {
        out.bytes[i] = static_cast<uint8_t>((nib[2 * i] << 4) | (nib[2 * i + 1] & 0x0F));
    }
    return true;
}

size_t synth_account_leaf(const evmc::bytes32& hashed_key, size_t depth, const AccountRow& row,
                          uint8_t* out) noexcept {
    // [nonce, balance, storage_root, code_hash] -- the same bytes
    // encode_account_into produces, without going through the 256-byte POD.
    uint8_t acct[kAccRlpBufSize];
    const size_t payload = ::silkworm::rlp::length(row.nonce) + ::silkworm::rlp::length(row.balance) +
                           2 * (1 + 32);
    uint8_t* p = acct;
    p += list_header_into(p, payload);
    p += ::silkworm::rlp::encode_uint_into(p, row.nonce);
    p += ::silkworm::rlp::encode_uint_into(p, row.balance);
    *p++ = 0xa0;
    std::memcpy(p, row.storage_root.bytes, 32);
    p += 32;
    *p++ = 0xa0;
    std::memcpy(p, row.code_hash.bytes, 32);
    p += 32;
    return leaf_into(hashed_key, depth, ByteView{acct, static_cast<size_t>(p - acct)}, out);
}

size_t synth_storage_leaf(const evmc::bytes32& hashed_slot, size_t depth, const evmc::bytes32& value,
                          uint8_t* out) noexcept {
    uint8_t v[1 + 32];
    const size_t n = ::silkworm::rlp::encode_into(v, ::silkworm::zeroless_view(ByteView{value.bytes, 32}));
    return leaf_into(hashed_slot, depth, ByteView{v, n}, out);
}

// ---- PreimageMap -----------------------------------------------------------

void PreimageMap::add_account(const evmc::address& a) {
    add_account_hashed(keccak_of(ByteView{a.bytes, 20}), a);
}

void PreimageMap::add_account_hashed(const evmc::bytes32& hashed, const evmc::address& a) {
    acct_.insert_or_assign(key32(hashed), a);
}

void PreimageMap::add_slot(const evmc::bytes32& owner, const evmc::bytes32& slot) {
    add_slot_hashed(owner, keccak_of(ByteView{slot.bytes, 32}), slot);
}

void PreimageMap::add_slot_hashed(const evmc::bytes32& owner, const evmc::bytes32& hashed,
                                  const evmc::bytes32& slot) {
    slot_.insert_or_assign(key64(owner, hashed), slot);
}

const evmc::address* PreimageMap::account(const evmc::bytes32& hashed) const noexcept {
    const auto it = acct_.find(key32(hashed));
    return it == acct_.end() ? nullptr : &it->second;
}

const evmc::bytes32* PreimageMap::slot(const evmc::bytes32& owner,
                                       const evmc::bytes32& hashed) const noexcept {
    const auto it = slot_.find(key64(owner, hashed));
    return it == slot_.end() ? nullptr : &it->second;
}

void PreimageMap::erase_account(const evmc::bytes32& hashed) { acct_.erase(key32(hashed)); }

void PreimageMap::erase_slot(const evmc::bytes32& owner, const evmc::bytes32& hashed) {
    slot_.erase(key64(owner, hashed));
}

void PreimageMap::harvest(const evmc::bytes32& owner, ByteView payload) {
    if (!is_stub_payload(payload)) return;
    if (payload[0] == kStubAccount && payload.size() == 21 && evmc::is_zero(owner)) {
        evmc::address a{};
        std::memcpy(a.bytes, payload.data() + 1, 20);
        add_account(a);
    } else if (payload[0] == kStubStorage && payload.size() == 33 && !evmc::is_zero(owner)) {
        evmc::bytes32 s{};
        std::memcpy(s.bytes, payload.data() + 1, 32);
        add_slot(owner, s);
    }
}

StubKind stub_payload(const evmc::bytes32& owner, std::span<const uint8_t> path, ByteView rlp,
                      const PreimageMap& pre, bool allow_storage, Bytes& out) {
    out.clear();
    LeafView leaf{};
    evmc::bytes32 key{};
    if (parse_leaf(rlp, leaf) && leaf_full_key(path, leaf, key)) {
        if (evmc::is_zero(owner)) {
            if (const auto* a = pre.account(key)) {
                out.push_back(kStubAccount);
                out.append(a->bytes, a->bytes + 20);
                return StubKind::kAccount;
            }
        } else if (allow_storage) {
            if (const auto* s = pre.slot(owner, key)) {
                out.push_back(kStubStorage);
                out.append(s->bytes, s->bytes + 32);
                return StubKind::kStorage;
            }
        }
    }
    out.assign(rlp.begin(), rlp.end());
    return StubKind::kNone;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
