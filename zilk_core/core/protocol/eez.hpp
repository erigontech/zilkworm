// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef Z6M_EEZ

#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/validation.hpp>

namespace silkworm::protocol::eez {

//! Rollup0 blocks carry no withdrawals, a zero parent beacon root and, from Prague, the empty requests hash
ValidationResult check_block(const Block& block, evmc_revision rev) noexcept;

//! Header fields the deriver fixes: timestamp step, zero prev_randao, gas limit
ValidationResult check_header(const BlockHeader& header, const BlockHeader& parent, const EezRules& rules) noexcept;

//! Tracks the `[load, user]` pairs of native deliveries across a block
class GroupCursor {
  public:
    ValidationResult next(const Transaction& txn) noexcept;
    ValidationResult finish() const noexcept;

  private:
    bool awaiting_user_{false};
};

//! State-dependent checks of one transaction at its position in the block
ValidationResult validate_transaction(const Transaction& txn, const ::zilkworm::ActiveState& state, uint64_t available_gas,
                                      uint64_t block_gas_limit, uint64_t cumulative_gas_used) noexcept;

}  // namespace silkworm::protocol::eez

#endif
