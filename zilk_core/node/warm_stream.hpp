// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --warm-stream (design/replan-1212b.md item 1): trie paths published while a long run is still going.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <evmc/evmc.hpp>

namespace zilkworm::host {

//! A backend's first-touch key reads, on the reading thread (account: slot null).
struct KeyTap {
    virtual void on_key(const evmc::address& a, const evmc::bytes32* slot) noexcept = 0;

  protected:
    ~KeyTap() = default;
};

//! SPSC: the engine thread pushes the pass's own-run keys (while *open), the stream thread pops.
class StreamRing final : public KeyTap {
  public:
    static constexpr size_t kCap = 2048;  // power of two
    static_assert((kCap & (kCap - 1)) == 0);
    struct Key {
        evmc::address a;
        evmc::bytes32 s;
        bool slot{false};
    };

    explicit StreamRing(const bool* open) : open_{open}, buf_{std::make_unique<Key[]>(kCap)} {}

    void on_key(const evmc::address& a, const evmc::bytes32* slot) noexcept override {
        if (!*open_) return;
        const uint64_t h = head_.load(std::memory_order_relaxed);
        if (h - tail_.load(std::memory_order_acquire) >= kCap) {
            ++dropped_;
            return;
        }
        Key& k = buf_[h & (kCap - 1)];
        k.a = a;
        k.slot = slot != nullptr;
        if (slot != nullptr) k.s = *slot;
        head_.store(h + 1, std::memory_order_release);
    }

    bool pop(Key& out) noexcept {
        const uint64_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) return false;
        out = buf_[t & (kCap - 1)];
        tail_.store(t + 1, std::memory_order_release);
        return true;
    }

    //! Producer side only (the engine thread).
    uint64_t dropped() const noexcept { return dropped_; }

  private:
    const bool* const open_;
    std::unique_ptr<Key[]> buf_;
    alignas(64) std::atomic<uint64_t> head_{0};
    uint64_t dropped_{0};
    alignas(64) std::atomic<uint64_t> tail_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
