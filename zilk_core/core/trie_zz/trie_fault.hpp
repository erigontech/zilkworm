// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <cstdint>

namespace zilkworm {

//! What a trie walk met that is the store's fault, not the block's; the worst of several wins (merge_fault).
//! corrupt: a node row that is there and does not decode. absent: no row answered where a node ref pointed.
enum class TrieFault : uint8_t { none, corrupt, absent };

inline void merge_fault(TrieFault& to, TrieFault f) noexcept { to = std::max(to, f); }

}  // namespace zilkworm
