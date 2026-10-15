// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/test/state/bal.hpp>
#include <evmone/test/state/block.hpp>
#include <evmone/test/state/state_diff.hpp>
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/state_zz/active_state.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#ifdef Z6M_HASH_STATE
#include <zilk_core/core/state_zz/hash_state.hpp>
#endif
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>

using ::zilkworm::ActiveState;
using ::zilkworm::ActiveStateView;

namespace silkworm {

class ExecutionProcessor {
  public:
    ExecutionProcessor(const ExecutionProcessor&) = delete;
    ExecutionProcessor& operator=(const ExecutionProcessor&) = delete;

    ExecutionProcessor(const Block& block, protocol::RuleSet& rule_set,
                       ActiveState& direct, const ChainConfig& config);

    ~ExecutionProcessor();

    /**
     * Execute a transaction, but do not write to the DB yet.
     * Precondition: transaction must be valid.
     */
    void execute_transaction(const Transaction& txn, Receipt& receipt) noexcept;

    //! \brief Execute the block.
    //! \remarks Warning: This method does not verify state root; pre-Byzantium receipt root isn't validated either.
    //! \pre RuleSet's validate_block_header & pre_validate_block_body must return kOk.
    ValidationResult execute_block(std::vector<Receipt>& receipts) noexcept;

    uint64_t available_gas() const noexcept;

    //! The next execute_transaction records its observations and results into
    //! `c` (speculative workers). Cleared after one transaction.
    void set_capture(TxCapture* c) noexcept { capture_ = c; }

    //! Captures from the speculative pass, consulted by execute_block.
    void set_reuse(ReuseTable* t) noexcept { reuse_ = t; }

  public:
    //! The hash of an ancestor of the block, see DirectState::get_block_hash().
    //! Public so the file-local BlockHashes adapter (evmone callback) can forward.
    evmc::bytes32 get_block_hash_for_evm(int64_t block_num) const noexcept;

  private:
    //! Evaluate the chain's revision at the current block's number/timestamp.
    evmc_revision revision() const noexcept;

    /// Apply an evmone StateDiff to DirectState.
    void apply_state_diff(const evmone::state::StateDiff& diff);
    ValidationResult execute_block_no_post_validation(std::vector<Receipt>& receipts) noexcept;

    //! Re-asks every question `cap` recorded against the current state. True if
    //! every answer is unchanged (the beneficiary's balance aside, unless it was
    //! observed); `cb_delta` then says whether its balance is to be rebased.
    struct CbRebase {
        bool on{false};  //!< rebase the beneficiary's nonce and balance
        uint64_t nonce{0};
        intx::uint256 balance{0};  //!< what the speculative execution saw
    };
    bool capture_holds(const TxCapture& cap, const Transaction& txn, CbRebase& cb,
                       std::string* why = nullptr) const noexcept;
    //! The diff `cap` would apply now: the beneficiary rebased onto the current state.
    evmone::state::StateDiff rebased_diff(const TxCapture& cap, const CbRebase& cb) const noexcept;
    //! Empty if a real execution and a capture (its diff already rebased)
    //! produced the same result, else what differs.
    static std::string compare_results(const TxCapture& real, const TxCapture& spec,
                                       const evmone::state::StateDiff& spec_diff);

    uint64_t cumulative_gas_used_{0};
    // EIP-7778/8037 (Amsterdam): per-dimension block gas accounting.
    int64_t sum_regular_block_gas_{0};
    int64_t sum_state_block_gas_{0};
    // EIP-7928 (Amsterdam): block-level access list under construction.
    evmone::state::BalBuilder bal_builder_{};
    size_t tx_index_{0};
    ActiveState& direct_;
    protocol::RuleSet& rule_set_;
    const Block& block_;
    const ChainConfig& config_;
    evmc::address beneficiary_;
    evmc::VM vm_;
    evmone::state::BlockInfo evm1_block_;
    TxCapture* capture_{nullptr};
    ReuseTable* reuse_{nullptr};
};

}  // namespace silkworm
