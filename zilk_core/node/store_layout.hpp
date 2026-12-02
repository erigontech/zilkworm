// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// What each store layout can hold. The CLI and HostDb::open refuse an option the layout lacks (HostDb::unsupported_option).

#pragma once

#include <cstdint>

namespace zilkworm::host {

//! A store's layout: meta `schema_version`, fixed at creation.
enum class StoreLayout : uint8_t { kSchema3 = 3 };

struct LayoutCaps {
    bool extent;      //! the account trie's extent region (--extent-dir)
    bool stubs;       //! leaf stubs: rows rebuilt from the flat tables (--stub-storage-leaves, --verify-stub-reads)
    bool hash_nodes;  //! the hash-keyed node table (--no-hash-nodes turns its writes off)
    bool owner_ids;   //! the owners / owners_rev index: trie rows keyed by a 6-byte owner id
};

//! One row per layout; schema 4 adds its row with its code.
constexpr LayoutCaps caps_of(StoreLayout l) noexcept {
    switch (l) {
        case StoreLayout::kSchema3: return {true, true, true, true};
    }
    return {};
}

}  // namespace zilkworm::host
