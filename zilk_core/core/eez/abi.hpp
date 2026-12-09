// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Solidity abi.encode for the EEZ batch structs (IEEZ.sol field order).

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

#include <zilk_core/core/eez/types.hpp>

namespace zilkworm::eez::abi {

inline void store_u64(uint8_t* word, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) word[24 + i] = static_cast<uint8_t>(v >> (56 - 8 * i));
}

inline void store_u256(uint8_t* word, const intx::uint256& v) noexcept {
    for (int limb = 0; limb < 4; ++limb) {
        const uint64_t w = v[static_cast<size_t>(3 - limb)];
        for (int i = 0; i < 8; ++i) word[limb * 8 + i] = static_cast<uint8_t>(w >> (56 - 8 * i));
    }
}

inline void put_u64(Buf& o, uint64_t v) {
    const size_t n = o.size();
    o.resize(n + 32);
    store_u64(o.data() + n, v);
}

inline void put_u256(Buf& o, const intx::uint256& v) {
    const size_t n = o.size();
    o.resize(n + 32);
    store_u256(o.data() + n, v);
}

inline void put_hash(Buf& o, const Hash& h) { o.insert(o.end(), h.bytes, h.bytes + 32); }

inline void put_address(Buf& o, const evmc::address& a) {
    const size_t n = o.size();
    o.resize(n + 32);
    std::memcpy(o.data() + n + 12, a.bytes, 20);
}

inline void put_bytes(Buf& o, std::span<const uint8_t> d) {
    put_u64(o, d.size());
    o.insert(o.end(), d.begin(), d.end());
    o.resize(o.size() + ((32 - d.size() % 32) % 32));
}

// Head of a tuple: static words in place, dynamic words as offsets to tails appended after.
struct Tuple {
    Buf& o;
    size_t base;
    size_t slot;

    Tuple(Buf& out, size_t words) : o(out), base(out.size()), slot(out.size()) { o.resize(base + words * 32); }

    void u64(uint64_t v) {
        store_u64(o.data() + slot, v);
        slot += 32;
    }
    void boolean(bool v) { u64(v ? 1 : 0); }
    void hash(const Hash& h) {
        std::memcpy(o.data() + slot, h.bytes, 32);
        slot += 32;
    }
    void address(const evmc::address& a) {
        std::memcpy(o.data() + slot + 12, a.bytes, 20);
        slot += 32;
    }
    void u256(const intx::uint256& v) {
        store_u256(o.data() + slot, v);
        slot += 32;
    }
    void dyn() { u64(o.size() - base); }
};

inline void put_rollup_update(Buf& o, const RollupUpdate& u) {
    put_u64(o, u.rollup_id);
    put_u256(o, u.ether_delta);
    put_hash(o, u.current_root);
    put_hash(o, u.new_root);
}

inline void put_expected_root(Buf& o, const ExpectedRootPerRollup& e) {
    put_u64(o, e.rollup_id);
    put_hash(o, e.root);
}

template <class T, class F>
void put_static_array(Buf& o, std::span<const T> v, F f) {
    put_u64(o, v.size());
    for (const T& x : v) f(o, x);
}

template <class T, class F>
void put_dynamic_array(Buf& o, std::span<const T> v, F f) {
    put_u64(o, v.size());
    const size_t area = o.size();
    o.resize(area + v.size() * 32);
    for (size_t i = 0; i < v.size(); ++i) {
        store_u64(o.data() + area + i * 32, o.size() - area);
        f(o, v[i]);
    }
}

inline void put_call(Buf& o, const L2ToL1Call& c) {
    Tuple t(o, 8);
    t.u64(c.revert_next_n_calls);
    t.boolean(c.is_static);
    t.u64(c.gas);
    t.address(c.source_address);
    t.u64(c.source_rollup_id);
    t.address(c.target_address);
    t.u256(c.value);
    t.dyn();
    put_bytes(o, c.data);
}

inline void put_expected_l1_to_l2_call(Buf& o, const ExpectedL1ToL2Call& c) {
    Tuple t(o, 5);
    t.hash(c.expected_l1_to_l2_hash);
    t.dyn();
    put_dynamic_array<L2ToL1Call>(o, c.l2_to_l1_calls, put_call);
    t.hash(c.reverted_or_static_rolling_hash);
    t.boolean(c.success);
    t.dyn();
    put_bytes(o, c.return_data);
}

inline void put_entry(Buf& o, const ExecutionEntry& e) {
    Tuple t(o, 8);
    t.dyn();
    put_static_array<RollupUpdate>(o, e.rollup_updates, put_rollup_update);
    t.hash(e.proxy_entry_hash);
    t.dyn();
    put_dynamic_array<L2ToL1Call>(o, e.l2_to_l1_calls, put_call);
    t.dyn();
    put_dynamic_array<ExpectedL1ToL2Call>(o, e.expected_l1_to_l2_calls, put_expected_l1_to_l2_call);
    t.hash(e.rolling_hash);
    t.u64(e.destination_rollup_id);
    t.boolean(e.success);
    t.dyn();
    put_bytes(o, e.return_data);
}

inline void put_static_entry(Buf& o, const StaticExecutionEntry& e) {
    Tuple t(o, 7);
    t.dyn();
    put_static_array<ExpectedRootPerRollup>(o, e.expected_roots, put_expected_root);
    t.hash(e.proxy_entry_hash);
    t.dyn();
    put_dynamic_array<L2ToL1Call>(o, e.l2_to_l1_calls, put_call);
    t.hash(e.rolling_hash);
    t.u64(e.destination_rollup_id);
    t.boolean(e.success);
    t.dyn();
    put_bytes(o, e.return_data);
}

// abi.encode(entry): a dynamic struct is one tuple behind a 0x20 offset.
inline Buf encode(const ExecutionEntry& e) {
    Buf o;
    put_u64(o, 0x20);
    put_entry(o, e);
    return o;
}

inline Buf encode(const StaticExecutionEntry& e) {
    Buf o;
    put_u64(o, 0x20);
    put_static_entry(o, e);
    return o;
}

inline void put_l2_entry(Buf& o, const L2ExecutionEntry& e) {
    Tuple t(o, 6);
    t.hash(e.proxy_entry_hash);
    t.dyn();
    put_dynamic_array<L2ToL1Call>(o, e.incoming_calls, put_call);
    t.dyn();
    put_u64(o, 0);
    t.hash(e.rolling_hash);
    t.boolean(e.success);
    t.dyn();
    put_bytes(o, e.return_data);
}

// selector || abi.encode(L2ExecutionEntry[]{e}, L2StaticExecutionEntry[]{})
inline Buf encode_l2_table_call(const uint8_t (&selector)[4], const L2ExecutionEntry& e) {
    Buf o(selector, selector + 4);
    Tuple t(o, 2);
    t.dyn();
    put_dynamic_array<L2ExecutionEntry>(o, std::span<const L2ExecutionEntry>{&e, 1}, put_l2_entry);
    t.dyn();
    put_u64(o, 0);
    return o;
}

// abi.encode(bool, address, uint64, address, uint64, uint256, uint64, bytes): the call-hash preimage
inline Buf encode_call_hash_preimage(bool is_static, const evmc::address& source, uint64_t source_rollup,
                                     const evmc::address& target, uint64_t target_rollup, const intx::uint256& value,
                                     uint64_t call_gas, std::span<const uint8_t> data) {
    Buf o;
    Tuple t(o, 8);
    t.boolean(is_static);
    t.address(source);
    t.u64(source_rollup);
    t.address(target);
    t.u64(target_rollup);
    t.u256(value);
    t.u64(call_gas);
    t.dyn();
    put_bytes(o, data);
    return o;
}

// abi.encode(address, bytes, uint256, uint64): data of the six-field CrossChainCallExecuted
inline Buf encode_outbound_event_data(const evmc::address& source, std::span<const uint8_t> call_data,
                                      const intx::uint256& value, uint64_t call_gas) {
    Buf o;
    Tuple t(o, 4);
    t.address(source);
    t.dyn();
    put_bytes(o, call_data);
    t.u256(value);
    t.u64(call_gas);
    return o;
}

// abi.encode(string, uint256, bytes32, uint64)
inline Buf encode_source_entry(std::string_view tag, uint64_t chain_id, const Hash& parent, uint64_t index) {
    Buf o;
    Tuple t(o, 4);
    t.dyn();
    put_bytes(o, std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
    t.u64(chain_id);
    t.hash(parent);
    t.u64(index);
    return o;
}

// abi.encode(bytes32[])
inline void put_hash_array(Buf& o, std::span<const Hash> v) {
    put_u64(o, 0x20);
    put_u64(o, v.size());
    for (const Hash& h : v) put_hash(o, h);
}

// abi.encode(uint64 id, bytes data)
inline void put_id_bytes(Buf& o, uint64_t id, std::span<const uint8_t> d) {
    put_u64(o, id);
    put_u64(o, 0x40);
    put_bytes(o, d);
}

}  // namespace zilkworm::eez::abi
