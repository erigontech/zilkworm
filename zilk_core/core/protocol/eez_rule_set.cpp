// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_rule_set.hpp"

#ifdef Z6M_EEZ

#include "eez.hpp"

namespace silkworm::protocol {

ValidationResult EezRuleSet::pre_validate_block_body(const Block& block, const BlockState& state) {
    if (const auto err{eez::check_block(block, chain_config_.revision(block.header.number, block.header.timestamp))}; err != ValidationResult::kOk) return err;
    return MergeRuleSet::pre_validate_block_body(block, state);
}

}  // namespace silkworm::protocol

#endif
