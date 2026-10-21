// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <unordered_map>
#include <vector>

#include <evmc/evmc.h>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/state_zz/active_state.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#ifdef Z6M_HASH_STATE
#include <zilk_core/core/state_zz/hash_state.hpp>
#endif
#include <zilk_core/core/types/receipt.hpp>

using ::zilkworm::ActiveState;

#ifdef HOST_EXEC
namespace silkworm {
class ReuseTable;
struct AccessObserver;
}  // namespace silkworm
#endif

namespace silkworm::protocol {

/**
 * Reference implementation of Ethereum blockchain logic.
 * Used for running Ethereum EL tests; the real node will use staged sync instead
 * (https://github.com/erigontech/erigon/blob/main/eth/stagedsync/README.md)
 */
class Blockchain {
  public:
    //! Creates a new instance of Blockchain.
    /**
     * In the beginning the state must have the genesis allocation.
     * Later on the state may only be modified by the created instance of Blockchain.
     */
    Blockchain(ActiveState& direct, const ChainConfig& config, const Block& genesis_block);

    // Not copyable nor movable
    Blockchain(const Blockchain&) = delete;
    Blockchain& operator=(const Blockchain&) = delete;

    ValidationResult insert_block(Block& block, bool check_state_root);

#ifdef HOST_EXEC
    //! Captures from a speculative pass, for the block's execution to reuse.
    void set_reuse(ReuseTable* t) noexcept { reuse_ = t; }
    //! Told of every state diff the block's execution applies (ExecutionProcessor::set_access_observer).
    void set_access_observer(AccessObserver* o) noexcept { observer_ = o; }
#endif
    inline const ChainConfig& config() { return config_;}

  private:
    ValidationResult execute_block(const Block& block, bool check_state_root);

    void prime_state_with_genesis(const Block& genesis_block);

    ActiveState& direct_;
    const ChainConfig& config_;
    RuleSetPtr rule_set_;
    std::vector<Receipt> receipts_;
#ifdef HOST_EXEC
    ReuseTable* reuse_{nullptr};
    AccessObserver* observer_{nullptr};
#endif
};

}  // namespace silkworm::protocol
