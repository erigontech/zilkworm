// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <cstdint>

namespace zilkworm {

//! What a trie walk met that is the store's fault, not the block's; the worst of several wins (merge_fault).
//! absent: no row answered where a node ref pointed. walk: the walk could not go on (its own bookkeeping).
//! corrupt: a row is there and does not decode, is not the node the ref named, or its payload no longer hashes
//! to the stored fingerprint. corrupt is the worst, so it wins over every other fault.
enum class TrieFault : uint8_t { none, absent, walk, corrupt };

inline void merge_fault(TrieFault& to, TrieFault f) noexcept { to = std::max(to, f); }

}  // namespace zilkworm
