// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <atomic>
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
struct AppliedObserver;
class DeferredJobs;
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
    //! Told of every state diff after it is applied (ExecutionProcessor::set_applied_observer).
    void set_applied_observer(AppliedObserver* o) noexcept { applied_ = o; }
    //! Where the block's receipts-root and logs-bloom checks are computed when
    //! they are deferred (ExecutionProcessor::set_deferred): null, the checks
    //! run on the executing thread as they always did. With one set,
    //! execute_block posts them and returns kOk without them; the caller
    //! joins with finish_deferred_checks() before it decides anything the
    //! checks would have decided, and re-runs the block first if it must join
    //! before touching what the jobs read.
    void set_deferred(DeferredJobs* d) noexcept { deferred_ = d; }
    //! Joins the posted checks and answers what they found: kOk, or the error
    //! execute_block would have returned (kWrongReceiptsRoot before
    //! kWrongLogsBloom, as the checks are ordered). Idempotent.
    ValidationResult finish_deferred_checks() noexcept;
#endif
    inline const ChainConfig& config() { return config_;}
    //! Receipts of the last executed block.
    const std::vector<Receipt>& receipts() const noexcept { return receipts_; }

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
    AppliedObserver* applied_{nullptr};
    DeferredJobs* deferred_{nullptr};
    //! What the deferred checks found (ExecutionProcessor writes it from its
    //! helper before the caller's wait; read after finish_deferred_checks()
    //! joined). kOk until then.
    std::atomic<ValidationResult> deferred_err_{ValidationResult::kOk};
    bool deferred_pending_{false};
#endif
};

}  // namespace silkworm::protocol
