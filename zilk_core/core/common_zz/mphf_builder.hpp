// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <vector>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common_zz/mphf_map.hpp>

namespace zilkworm {
using ::silkworm::ByteView;

// MphfBuilder<KeySize> — host-only construction. add() copies the body bytes
// into the builder; finalize() consumes the builder and returns the ready-to-embed blob.
template <size_t KeySize>
class MphfBuilder {
  public:
    MphfBuilder(uint32_t magic, uint32_t version) noexcept
        : magic_{magic}, version_{version} {}

    // Add a (key, body) pair. Body bytes are copied. Duplicate keys are marked with 0 body
    // Existing value for a collision key is thrown to collision_bodies_
    void add(uint64_t key, ByteView body);

    // Consume the builder, produce the final blob.
    std::vector<uint8_t> finalize() &&;

    // Test-only overrides. 0 = use production defaults (kMaxSeedRetries /
    // kMaxDisplacement). Per-instance — no process-wide state.
    void set_max_retries_for_test(uint32_t v) noexcept { max_retries_override_ = v; }
    uint32_t max_retries_for_test() const noexcept { return max_retries_override_; }
    void set_max_displacement_for_test(uint32_t v) noexcept { max_displacement_override_ = v; }
    uint32_t max_displacement_for_test() const noexcept { return max_displacement_override_; }

  private:
    uint32_t magic_;
    uint32_t version_;
    // Bodies live in one arena; entries hold (offset, length) into it. One
    // allocation and one copy per body instead of a vector each: ~20 k
    // bodies per mainnet witness. len == 0 means "no body" (sidecar-resolved).
    struct Range {
        uint32_t off{0};
        uint32_t len{0};
    };
    std::vector<uint8_t> arena_;
    ByteView body_of(Range r) const noexcept { return ByteView{arena_.data() + r.off, r.len}; }
    // std::map keeps iteration order deterministic (ascending order).
    std::map<uint64_t, Range> unique_kv_entries_;
    std::vector<MphfCollisionEntry> collision_keys_;
    std::vector<Range> collision_bodies_;
    uint32_t max_retries_override_{0u};
    uint32_t max_displacement_override_{0u};
};

}  // namespace zilkworm
