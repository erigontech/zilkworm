// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <evmc/evmc.hpp>
#include <evmone/test/state/block.hpp>
#include <evmone/test/state/state_diff.hpp>
#include <zilk_core/core/protocol/merge_rule_set.hpp>

namespace silkworm::protocol {

class GnosisRuleSet final : public MergeRuleSet {
  public:
    explicit GnosisRuleSet(const ChainConfig& chain_config) : MergeRuleSet{nullptr, chain_config} {}

    ValidationResult finalize(ActiveState&, const Block&) override { return ValidationResult::kOk; }

  protected:
    ValidationResult validate_difficulty_and_seal(const BlockHeader& header, const BlockHeader& parent) override;
};

//! Reward call and mint, then the withdrawals call
ValidationResult gnosis_post_tx_calls(const evmone::state::StateView& state_view, const ChainConfig& config,
                                      const Block& block, const evmone::state::BlockInfo& info,
                                      const evmone::state::BlockHashes& block_hashes, evmc_revision rev,
                                      evmc::VM& vm, evmone::state::StateDiff& diff);

Bytes encode_reward_call(const evmc::address& benefactor);

Bytes encode_withdrawals_call(const std::vector<Withdrawal>& withdrawals);

struct RewardPair {
    evmc::address receiver;
    intx::uint256 amount;
};

//! Decodes (address[],uint256[]); false on malformed
bool decode_reward_answer(ByteView out, std::vector<RewardPair>& rewards);

}  // namespace silkworm::protocol
