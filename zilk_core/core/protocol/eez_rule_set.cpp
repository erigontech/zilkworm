// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_rule_set.hpp"

#ifdef Z6M_EEZ

#include "eez.hpp"

namespace silkworm::protocol {

ValidationResult EezRuleSet::validate_block_header(const BlockHeader& header, const BlockState& state,
                                                   bool with_future_timestamp_check) {
    if (const auto err{MergeRuleSet::validate_block_header(header, state, with_future_timestamp_check)};
        err != ValidationResult::kOk) {
        return err;
    }
    const auto parent{get_parent_header(state, header)};
    if (!parent) [[unlikely]] return ValidationResult::kUnknownParent;
    return eez::check_header(header, *parent, *chain_config_.eez);
}

ValidationResult EezRuleSet::pre_validate_block_body(const Block& block, const BlockState& state) {
    if (const auto err{eez::check_block(block, chain_config_.revision(block.header.number, block.header.timestamp))}; err != ValidationResult::kOk) return err;
    return MergeRuleSet::pre_validate_block_body(block, state);
}

}  // namespace silkworm::protocol

#endif
