// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez.hpp"

#ifdef Z6M_EEZ

namespace silkworm::protocol::eez {

ValidationResult check_block(const Block& block) noexcept {
    if (block.withdrawals && !block.withdrawals->empty()) return ValidationResult::kEezWithdrawals;
    if (block.header.parent_beacon_block_root && !evmc::is_zero(*block.header.parent_beacon_block_root)) {
        return ValidationResult::kEezParentBeaconRoot;
    }
    return ValidationResult::kOk;
}

}  // namespace silkworm::protocol::eez

#endif
