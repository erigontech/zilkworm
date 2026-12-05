// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef Z6M_EEZ

#include <zilk_core/core/protocol/merge_rule_set.hpp>

namespace silkworm::protocol {

//! Rollup0: Merge rules without withdrawals, rewards or consensus-layer requests
class EezRuleSet final : public MergeRuleSet {
  public:
    explicit EezRuleSet(const ChainConfig& chain_config) : MergeRuleSet{nullptr, chain_config} {}

    ValidationResult validate_block_header(const BlockHeader& header, const BlockState& state,
                                           bool with_future_timestamp_check) override;

    ValidationResult pre_validate_block_body(const Block& block, const BlockState& state) override;

    ValidationResult finalize(ActiveState&, const Block&) override { return ValidationResult::kOk; }
};

}  // namespace silkworm::protocol

#endif
