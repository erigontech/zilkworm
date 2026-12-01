// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "blockchain.hpp"

#include <zilk_core/core/common/assert.hpp>
#include <zilk_core/core/execution/processor.hpp>

namespace silkworm::protocol {

Blockchain::Blockchain(ActiveState& direct, const ChainConfig& config, const Block& genesis_block)
    : direct_{direct}, config_{config}, rule_set_{rule_set_factory(config)} {
    prime_state_with_genesis(genesis_block);
}

ValidationResult Blockchain::insert_block(Block& block, bool check_state_root) {
    ValidationResult err{rule_set_->validate_block_header(block.header, direct_, /*with_future_timestamp_check=*/false)};
    if (err != ValidationResult::kOk) {
        return err;
    }
#if defined(AIRBENDER) || defined(SP1)
    // From Amsterdam the intrinsic gas reads the senders in pre_validate_block_body()
    // (amsterdam_tx_gas_cost()), which would recover each one alone before
    // ExecutionProcessor::execute_block() recovers them as a batch that shares inversions:
    // recover them as that batch first.
    if (config_.revision(block.header.number, block.header.timestamp) >= EVMC_AMSTERDAM) {
        Transaction::recover_senders(block.transactions);
    }
#endif
    err = rule_set_->pre_validate_block_body(block, direct_);
    if (err != ValidationResult::kOk) {
        return err;
    }
    // Single-block witness flow: no fork resolution, just execute the block.
    return execute_block(block, check_state_root);
}

ValidationResult Blockchain::execute_block(const Block& block, bool check_state_root) {
    ExecutionProcessor processor{block, *rule_set_, direct_, config_};
#ifdef HOST_EXEC
    processor.set_reuse(reuse_);
    processor.set_access_observer(observer_);
    processor.set_applied_observer(applied_);
    processor.set_deferred(deferred_, &deferred_err_);
#endif

    if (const ValidationResult res = processor.execute_block(receipts_); res != ValidationResult::kOk) {
        return res;
    }
#ifdef HOST_EXEC
    deferred_pending_ = processor.deferred_pending();
#endif

    if (check_state_root) {
        // DirectState-backed Yellow-Paper state root.
        const auto state_root = direct_.state_root_hash();
        if (!state_root || *state_root != block.header.state_root) {
            return ValidationResult::kWrongStateRoot;
        }
    }

    return ValidationResult::kOk;
}

#ifdef HOST_EXEC
ValidationResult Blockchain::finish_deferred_checks() noexcept {
    if (!deferred_pending_) return ValidationResult::kOk;
    deferred_pending_ = false;
    if (deferred_ != nullptr) deferred_->wait();  // joins what execute_block posted
    return deferred_err_.load(std::memory_order_relaxed);
}
#endif

void Blockchain::prime_state_with_genesis(const Block& genesis_block) {
    direct_.insert_header(genesis_block.header);
}

}  // namespace silkworm::protocol
