// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <cstring>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/test/state/state_diff.hpp>

namespace silkworm {

//! The keys a block's serial pass has written so far, as 64-bit fingerprints.
//! Sound for "never written": a collision only makes an unwritten key look written.
class WrittenSet {
  public:
    void clear() noexcept {
        if (n_ != 0) std::memset(t_.data(), 0, t_.size() * sizeof(uint64_t));
        n_ = 0;
    }
    void note(const evmone::state::StateDiff& d) {
        for (const auto& m : d.modified_accounts) {
            put(acc_fp(m.addr));
            for (const auto& [k, v] : m.modified_storage) put(slot_fp(m.addr, k));
        }
        for (const auto& a : d.deleted_accounts) {
            put(acc_fp(a));
            put(wipe_fp(a));  // its storage is gone: every slot counts as written
        }
    }
    void note_account(const evmc::address& a) { put(acc_fp(a)); }
    bool account(const evmc::address& a) const noexcept { return has(acc_fp(a)); }
    bool slot(const evmc::address& a, const evmc::bytes32& k) const noexcept {
        return has(slot_fp(a, k)) || has(wipe_fp(a));
    }

  private:
    static uint64_t mix(uint64_t h) noexcept {
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdULL;
        h ^= h >> 33;
        h *= 0xc4ceb9fe1a85ec53ULL;
        h ^= h >> 33;
        return h | 1;  // 0 = empty
    }
    static uint64_t words(const uint8_t* p, size_t n, uint64_t h) noexcept {
        for (size_t i = 0; i < n; i += 8) {
            uint64_t w = 0;
            std::memcpy(&w, p + i, n - i < 8 ? n - i : 8);
            h = (h ^ w) * 0x9e3779b97f4a7c15ULL;
            h ^= h >> 29;
        }
        return h;
    }
    static uint64_t acc_fp(const evmc::address& a) noexcept { return mix(words(a.bytes, 20, 0x1)); }
    static uint64_t wipe_fp(const evmc::address& a) noexcept { return mix(words(a.bytes, 20, 0x2)); }
    static uint64_t slot_fp(const evmc::address& a, const evmc::bytes32& k) noexcept {
        return mix(words(k.bytes, 32, words(a.bytes, 20, 0x3)));
    }
    void put(uint64_t f) {
        if ((n_ + 1) * 2 > t_.size()) grow();
        const size_t m = t_.size() - 1;
        for (size_t i = f & m;; i = (i + 1) & m) {
            if (t_[i] == f) return;
            if (t_[i] == 0) {
                t_[i] = f;
                ++n_;
                return;
            }
        }
    }
    bool has(uint64_t f) const noexcept {
        if (t_.empty()) return false;
        const size_t m = t_.size() - 1;
        for (size_t i = f & m;; i = (i + 1) & m) {
            if (t_[i] == f) return true;
            if (t_[i] == 0) return false;
        }
    }
    void grow() {
        std::vector<uint64_t> old;
        old.swap(t_);
        t_.assign(old.empty() ? 4096 : old.size() * 2, 0);
        n_ = 0;
        for (const uint64_t f : old)
            if (f != 0) put(f);
    }
    std::vector<uint64_t> t_;  // open addressing, power-of-two size, load <= 1/2
    size_t n_{0};
};

}  // namespace silkworm
