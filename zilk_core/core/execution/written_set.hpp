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
        if (n_ * 8 > t_.size()) {
            std::memset(t_.data(), 0, t_.size() * sizeof(uint64_t));
        } else {
            for (const uint32_t i : used_) t_[i] = 0;
        }
        used_.clear();
        n_ = 0;
        wipes_.clear();
    }
    void note(const evmone::state::StateDiff& d) {
        for (const auto& m : d.modified_accounts) {
            put(acc_fp(m.addr));
            for (const auto& [k, v] : m.modified_storage) put(slot_fp(m.addr, k));
        }
        for (const auto& a : d.deleted_accounts) {
            put(acc_fp(a));
            wipes_.push_back(acc_fp(a));  // its storage is gone: every slot counts as written
        }
    }
    bool empty() const noexcept { return n_ == 0 && wipes_.empty(); }
    void note_account(const evmc::address& a) { put(acc_fp(a)); }
    void note_slot(const evmc::address& a, const evmc::bytes32& k) { put(slot_fp(a, k)); }
    bool account(const evmc::address& a) const noexcept { return n_ != 0 && has(acc_fp(a)); }
    bool slot(const evmc::address& a, const evmc::bytes32& k) const noexcept {
        if (n_ != 0 && has(slot_fp(a, k))) return true;
        if (wipes_.empty()) return false;
        const uint64_t f = acc_fp(a);
        for (const uint64_t w : wipes_)
            if (w == f) return true;
        return false;
    }

  private:
    static uint64_t load(const uint8_t* p) noexcept {
        uint64_t w;
        std::memcpy(&w, p, 8);
        return w;
    }
    static uint64_t fin(uint64_t h) noexcept {
        h ^= h >> 32;
        h *= 0xd6e8feb86659fd93ULL;
        h ^= h >> 32;
        return h != 0 ? h : 1;  // 0 = empty
    }
    static uint64_t addr_h(const evmc::address& a, uint64_t seed) noexcept {
        uint32_t w2;
        std::memcpy(&w2, a.bytes + 16, 4);
        return (load(a.bytes) + seed) * 0x9e3779b97f4a7c15ULL ^ load(a.bytes + 8) * 0xc2b2ae3d27d4eb4fULL ^
               (w2 + seed) * 0x165667b19e3779f9ULL;
    }
    static uint64_t acc_fp(const evmc::address& a) noexcept { return fin(addr_h(a, 1)); }
    static uint64_t slot_fp(const evmc::address& a, const evmc::bytes32& k) noexcept {
        const uint64_t h = addr_h(a, 3) ^ load(k.bytes) * 0x27d4eb2f165667c5ULL ^ load(k.bytes + 8) * 0x94d049bb133111ebULL ^
                           load(k.bytes + 16) * 0xbf58476d1ce4e5b9ULL ^ load(k.bytes + 24) * 0xff51afd7ed558ccdULL;
        return fin(h);
    }
    void put(uint64_t f) {
        if ((n_ + 1) * 2 > t_.size()) grow();
        const size_t m = t_.size() - 1;
        for (size_t i = f & m;; i = (i + 1) & m) {
            if (t_[i] == f) return;
            if (t_[i] == 0) {
                t_[i] = f;
                used_.push_back(static_cast<uint32_t>(i));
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
        used_.clear();
        n_ = 0;
        for (const uint64_t f : old)
            if (f != 0) put(f);
    }
    std::vector<uint64_t> t_;  // open addressing, power-of-two size, load <= 1/2
    std::vector<uint32_t> used_;   // filled positions, for a cheap clear()
    std::vector<uint64_t> wipes_;  // deleted accounts (rare): their slots all count as written
    size_t n_{0};
};

}  // namespace silkworm
