// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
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

    // Add a (key, body) pair. Body bytes are copied. Several calls with the same key are
    // all kept: the key resolves through the collision sidecar (see finalize()).
    void add(uint64_t key, ByteView body);

    // Add a (key, body) pair whose body is head ++ tail, without copying: the bytes are
    // read only inside finalize(). head and tail must stay valid and unchanged until
    // finalize() returns. Same semantics as add() otherwise.
    void add_ref(uint64_t key, ByteView head, ByteView tail);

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
    // A body is either a copy in arena_ (ext == false: bytes [off, off + len)) or a
    // reference to a two-part body in ext_ (ext == true: index off). len == 0 means
    // "no body" (sidecar-resolved).
    struct Range {
        uint32_t off{0};
        uint32_t len{0};
        bool ext{false};
    };
    struct ExtBody {
        const uint8_t* head;
        uint32_t head_len;
        const uint8_t* tail;
        uint32_t tail_len;
    };
    std::vector<uint8_t> arena_;
    std::vector<ExtBody> ext_;
    // One record per add() / add_ref() call, in arrival order. Sorting, duplicate-key
    // resolution and CHD placement are deferred to finalize(), which keeps
    // add() to an append per call.
    struct Entry {
        uint64_t key;
        Range r;
    };
    std::vector<Entry> entries_;
    uint32_t max_retries_override_{0u};
    uint32_t max_displacement_override_{0u};
};

}  // namespace zilkworm
