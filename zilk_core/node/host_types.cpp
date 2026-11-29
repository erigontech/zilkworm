// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "host_types.hpp"

#include <cstring>

namespace zilkworm::host {

namespace {
    // Account::balance is NATIVE-endian, not big-endian, despite the names of
    // the helpers that write it: direct_state.cpp's store_be_u256 /
    // load_be_u256 are a plain memcpy of intx::uint256's in-memory form (see
    // direct_state.cpp:204 and the "// native-endian" comment on Account).
    // Using intx::be::store here silently byte-swaps every balance, which the
    // trie then hashes into a wrong-but-self-consistent leaf.
    inline void store_native(uint8_t (&out)[32], const intx::uint256& v) noexcept {
        std::memcpy(out, &v, 32);
    }
    inline intx::uint256 load_native(const uint8_t (&in)[32]) noexcept {
        intx::uint256 v;
        std::memcpy(&v, in, 32);
        return v;
    }
}  // namespace

const char* to_string(Error e) noexcept {
    switch (e) {
        case Error::kDbIo: return "db io";
        case Error::kDbCorrupt: return "db corrupt";
        case Error::kDbNoWrite: return "db is in never-commit mode: writes are refused";
        case Error::kOverlayFull: return "the catch-up overlay is at its memory bound and cannot flush";
        case Error::kDbFull: return "db full";
        case Error::kMapFull: return "mdbx map full";
        case Error::kNotFound: return "not found";
        case Error::kBadSnapshot: return "bad snapshot";
        case Error::kRootMismatch: return "state root mismatch";
        case Error::kWitnessIncomplete: return "witness incomplete";
        case Error::kTrieNodeMissing: return "trie node missing from the database";
        case Error::kWitnessCodeMismatch: return "witness code-hash mismatch";
        case Error::kBadRlp: return "bad rlp";
        case Error::kBadPayload: return "bad payload";
        case Error::kUnauthorized: return "unauthorized";
        case Error::kUpstream: return "upstream error";
        case Error::kGloasNotSupported: return "gloas block: the payload envelope is not fetched yet";
    }
    return "unknown";
}

ByteView trim_left(ByteView v) noexcept {
    size_t i = 0;
    while (i < v.size() && v[i] == 0) ++i;
    return v.substr(i);
}

evmc::bytes32 pad_left32(ByteView v) noexcept {
    evmc::bytes32 out{};
    if (v.size() > 32) v = v.substr(v.size() - 32);
    std::memcpy(out.bytes + (32 - v.size()), v.data(), v.size());
    return out;
}

namespace {

    // Big-endian, minimal-length encoding of a u64. Zero encodes to nothing --
    // the bitmap already says "absent", and absence means zero.
    size_t put_u64(uint64_t v, uint8_t* out) noexcept {
        uint8_t tmp[8];
        for (int i = 7; i >= 0; --i) {
            tmp[7 - i] = static_cast<uint8_t>(v >> (i * 8));
        }
        size_t lead = 0;
        while (lead < 8 && tmp[lead] == 0) ++lead;
        const size_t n = 8 - lead;
        std::memcpy(out, tmp + lead, n);
        return n;
    }

    uint64_t get_u64(ByteView v) noexcept {
        uint64_t out = 0;
        for (uint8_t b : v) out = (out << 8) | b;
        return out;
    }

    size_t put_u256(const intx::uint256& v, uint8_t* out) noexcept {
        uint8_t be[32];
        intx::be::store(be, v);
        size_t lead = 0;
        while (lead < 32 && be[lead] == 0) ++lead;
        const size_t n = 32 - lead;
        std::memcpy(out, be + lead, n);
        return n;
    }

}  // namespace

size_t encode(const AccountRow& a, uint8_t* out) noexcept {
    uint8_t* p = out + 1;  // reserve the bitmap byte
    uint8_t mask = 0;

    if (a.nonce != 0) {
        const size_t n = put_u64(a.nonce, p + 1);
        *p = static_cast<uint8_t>(n);
        p += 1 + n;
        mask |= 0x01;
    }
    if (a.balance != 0) {
        const size_t n = put_u256(a.balance, p + 1);
        *p = static_cast<uint8_t>(n);
        p += 1 + n;
        mask |= 0x02;
    }
    if (a.code_hash != ::silkworm::kEmptyHash) {
        std::memcpy(p, a.code_hash.bytes, 32);
        p += 32;
        mask |= 0x04;
    }
    if (a.storage_root != ::silkworm::kEmptyRoot) {
        std::memcpy(p, a.storage_root.bytes, 32);
        p += 32;
        mask |= 0x08;
    }

    out[0] = mask;
    return static_cast<size_t>(p - out);
}

Result<AccountRow> decode_account_row(ByteView v) noexcept {
    if (v.empty()) return std::unexpected(Error::kDbCorrupt);
    AccountRow a{};
    const uint8_t mask = v[0];
    if ((mask & 0xF0) != 0) return std::unexpected(Error::kDbCorrupt);  // reserved bits
    v = v.substr(1);

    auto take = [&](size_t n) -> ByteView {
        const ByteView r = v.substr(0, n);
        v = v.substr(n);
        return r;
    };

    if (mask & 0x01) {
        if (v.empty()) return std::unexpected(Error::kDbCorrupt);
        const size_t n = v[0];
        v = v.substr(1);
        if (n == 0 || n > 8 || v.size() < n) return std::unexpected(Error::kDbCorrupt);
        a.nonce = get_u64(take(n));
    }
    if (mask & 0x02) {
        if (v.empty()) return std::unexpected(Error::kDbCorrupt);
        const size_t n = v[0];
        v = v.substr(1);
        if (n == 0 || n > 32 || v.size() < n) return std::unexpected(Error::kDbCorrupt);
        uint8_t be[32]{};
        const ByteView raw = take(n);
        std::memcpy(be + (32 - n), raw.data(), n);
        a.balance = intx::be::load<intx::uint256>(be);
    }
    if (mask & 0x04) {
        if (v.size() < 32) return std::unexpected(Error::kDbCorrupt);
        std::memcpy(a.code_hash.bytes, take(32).data(), 32);
    }
    if (mask & 0x08) {
        if (v.size() < 32) return std::unexpected(Error::kDbCorrupt);
        std::memcpy(a.storage_root.bytes, take(32).data(), 32);
    }
    if (!v.empty()) return std::unexpected(Error::kDbCorrupt);  // trailing garbage
    return a;
}

::zilkworm::Account AccountRow::to_pod(const evmc::address& addr) const noexcept {
    ::zilkworm::Account p{};
    std::memcpy(p.addr, addr.bytes, 20);
    p.nonce = nonce;
    store_native(p.balance, balance);
    std::memcpy(p.code_hash, code_hash.bytes, 32);
    std::memcpy(p.storage_root, storage_root.bytes, 32);
    p.deleted = false;
    p.modified = false;
    p.slot_count = 0;
    p.code_store_offset = 0;
    p.code_store_len = 0;  // resolved lazily on the first read_code (unit 03 §3.5)

    // The pre-block leaf RLP. Survives execution because set_account_from_diff
    // only clears acc_rlp_sroot_off -- it invalidates the cache-validity flag,
    // never the buffer contents. Unit 03 I-7 depends on this.
    p.rlp_into_cache(storage_root);
    return p;
}

AccountRow AccountRow::from_pod(const ::zilkworm::Account& p) noexcept {
    AccountRow a{};
    a.nonce = p.nonce;
    a.balance = load_native(p.balance);
    std::memcpy(a.code_hash.bytes, p.code_hash, 32);
    std::memcpy(a.storage_root.bytes, p.storage_root, 32);
    return a;
}

}  // namespace zilkworm::host
