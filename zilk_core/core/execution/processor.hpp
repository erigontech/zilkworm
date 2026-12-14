// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/call_ahead.hpp>
#include <evmone/test/state/bal.hpp>
#include <evmone/test/state/block.hpp>
#include <evmone/test/state/state_diff.hpp>
#include <zilk_core/core/chain/config.hpp>
#ifdef HOST_EXEC
#include <atomic>
#include <optional>
#include <zilk_core/core/execution/defer.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/execution/written_set.hpp>
#endif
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

#ifdef HOST_EXEC
#endif

#ifdef HOST_EXEC
//! Process-wide: every ExecutionProcessor's VM uses one shared, thread-safe
//! code-analysis cache instead of a fresh per-block one (off by default).
void set_shared_code_cache(bool on) noexcept;
//! Hits and misses of the shared cache so far (0, 0 when it is off).
std::pair<uint64_t, uint64_t> shared_code_cache_stats() noexcept;
#endif

#ifdef HOST_EXEC
//! What a block's execution tells about the state it changes, as it changes it (EIP-7928 block access lists,
//! zilk_core/node/bal_recorder.hpp): every StateDiff the processor applies, tagged with the block_access_index the EIP
//! gives it -- 0 for the block-start system calls, i + 1 for transaction i, n + 1 for the block-end system calls and the
//! withdrawals -- and told BEFORE the diff is applied, so that the observer can read the state as of just before that
//! index. The withdrawals reach the state through the rule set's finalize, not as a diff: on_finalized says they are in.
struct AccessObserver {
    virtual ~AccessObserver() = default;
    virtual void on_state_diff(uint32_t block_access_index, const evmone::state::StateDiff&) noexcept = 0;
    virtual void on_finalized(uint32_t block_access_index) noexcept = 0;
};
#endif

#ifdef HOST_EXEC
//! Told after each state diff the block's execution has applied: the block_access_index of AccessObserver, then the
//! diff, and `captured` 1 when it was a capture applied in place of the execution (0: the transaction ran).
struct AppliedObserver {
    virtual ~AppliedObserver() = default;
    virtual void on_applied(uint32_t block_access_index, const evmone::state::StateDiff&, bool captured) noexcept = 0;
};
#endif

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

#ifdef HOST_EXEC
    //! --nocap-ahead: runs `msg` (a call of `txn`) alone on the state as it stands and drops what it did; `hook`
    //! takes its nested calls, `*stop == 1` aborts it. Reads only: nothing is applied.
    void run_message_ahead(const Transaction& txn, const evmc_message& msg, evmone::CallAhead& hook,
                           const std::atomic<uint8_t>* stop) noexcept;
    //! execute_transaction that aborts when `*mark == on` (evmone::AbortWatch). False: aborted, and nothing of the
    //! run is kept (state, receipt, gas sums, BAL, capture). Precondition: no EIP-7702 authorizations.
    bool execute_transaction_watched(const Transaction& txn, Receipt& receipt, const std::atomic<uint8_t>* mark,
                                     uint8_t on) noexcept;
#endif

    //! \brief Execute the block.
    //! \remarks Warning: This method does not verify state root; pre-Byzantium receipt root isn't validated either.
    //! \pre RuleSet's validate_block_header & pre_validate_block_body must return kOk.
    ValidationResult execute_block(std::vector<Receipt>& receipts) noexcept;

    uint64_t available_gas() const noexcept;
    //! The gas every transaction run on this processor has used so far (the last receipt's cumulative_gas_used).
    uint64_t cumulative_gas_used() const noexcept { return cumulative_gas_used_; }

#ifdef HOST_EXEC
    //! The next execute_transaction records its observations and results into
    //! `c` (speculative workers). Cleared after one transaction.
    void set_capture(TxCapture* c) noexcept { capture_ = c; }
    //! The state was reset to the parent: forget what earlier applies wrote (RespecWorker).
    void wset_reset() noexcept {
        written_.clear();
        wset_ok_ = true;
    }

    //! Captures from the speculative pass, consulted by execute_block.
    void set_reuse(ReuseTable* t) noexcept { reuse_ = t; }

    //! Told of every state diff this block applies, with its block_access_index. Null: nothing is told.
    void set_access_observer(AccessObserver* o) noexcept { observer_ = o; }

    //! Told of every state diff after it is applied. Null: nothing is told.
    void set_applied_observer(AppliedObserver* o) noexcept { applied_ = o; }

    //! Where the block's last two checks (the receipts root and the logs
    //! bloom) are computed when the caller wants them off the executing
    //! thread: execute_block posts them here -- after the gas check, so every
    //! earlier failure still comes back the way it did -- returns kOk without
    //! them, and the caller joins with Blockchain::finish_deferred_checks(),
    //! which answers what they found. Null: the checks run here, as they
    //! always did. The slot is the caller's cell for the result (one block at
    //! a time).
    void set_deferred(DeferredJobs* d, std::atomic<ValidationResult>* slot) noexcept {
        deferred_ = d;
        deferred_receipts_ = slot;
    }

    //! True when the last execute_block posted its receipts-root and bloom
    //! checks instead of running them (Blockchain::finish_deferred_checks).
    bool deferred_pending() const noexcept { return deferred_pending_; }

    //! The diff `cap` would apply now: every modified account's nonce and
    //! balance rebased from what the speculative execution saw onto the
    //! current state (current + (left - seen)). Where a field was compared
    //! exactly, current == seen and this changes nothing. Public for the
    //! tests of the version map (respec.hpp), which must do what this does.
    evmone::state::StateDiff rebased_diff(const TxCapture& cap) const noexcept;
#endif

  public:
    //! The hash of an ancestor of the block, see DirectState::get_block_hash().
    //! Public so the file-local BlockHashes adapter (evmone callback) can forward.
    evmc::bytes32 get_block_hash_for_evm(int64_t block_num) const noexcept;

  private:
    //! Evaluate the chain's revision at the current block's number/timestamp.
    evmc_revision revision() const noexcept;

    /// Apply an evmone StateDiff to DirectState.
    void apply_state_diff(const evmone::state::StateDiff& diff);

    //! Re-asks every question `cap` recorded against the current state. True if
    //! every answer is unchanged; a field the transaction did not observe is
    //! rebased as a delta instead (AccountCheck, capture_check.hpp).
    //! Non-const: the check asks through the state's peek (ProbeJournal), which
    //! journals what the database answered for a later commit.
#ifdef HOST_EXEC
    //! `lap`, if given, is the serial pass's meter: the read loops charge themselves to it (SerialStats), or all
    //! to the lap `charge_as` if it names one (the check of a second capture).
    bool capture_holds(const TxCapture& cap, const Transaction& txn, std::string* why = nullptr,
                       SerialLap* lap = nullptr, SerialStats::Id charge_as = SerialStats::kIds) noexcept;
    //! One transaction of the serial pass by one capture of it (a first or a second): the check, and if it holds the
    //! capture's rebased diff and receipt -- applied, or in shadow mode compared with a real execution of the transaction.
    //! True if the transaction is done that way; false if the check failed (`why` says which observation). `what`, if
    //! not null, names the capture in a shadow mismatch (the first capture is the one that is not named).
    bool use_capture(TxCapture& cap, const Transaction& txn, Receipt& receipt, size_t tx_index, SerialLap& lap,
                     std::string* why, SerialStats::Id charge_as, const char* what);
    //! The serial race: the pass runs transaction i while a worker makes its capture. True: the pass's run finished
    //! first and is applied (the worker is cancelled; `real` holds it under round three). False: the worker published
    //! first, the run is dropped, and `spec` is the capture.
    bool race_serial(const Transaction& txn, Receipt& receipt, size_t tx_index, std::optional<TxCapture>& real,
                     TxCapture*& spec) noexcept;
    //! Empty if a real execution and a capture (its diff already rebased)
    //! produced the same result, else what differs.
    static std::string compare_results(const TxCapture& real, const TxCapture& spec,
                                       const evmone::state::StateDiff& spec_diff);
    //! Empty if a real execution and a capture read the same keys (accounts,
    //! absent ones too, slots, code, and the observations of balances and
    //! nonces), else the first key only one of them read: a witness gap.
    static std::string compare_reads(const TxCapture& real, const TxCapture& spec);
    //! Marks the capture's reads that this state's earlier applies wrote (TxCapture::wset_dirty).
    void wset_mark_dirty(TxCapture& cap) const noexcept;
    //! Notes the block's first written-set disagreement (SerialStats::Wset).
    void wset_first(SerialStats::Wset& w, char kind, const evmc::address& a, const evmc::bytes32& k = {}) const noexcept;

#endif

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
#ifdef HOST_EXEC
    TxCapture* capture_{nullptr};
    ReuseTable* reuse_{nullptr};
    AccessObserver* observer_{nullptr};
    AppliedObserver* applied_{nullptr};
    uint32_t access_index_{0};  //!< the EIP-7928 index of the work in progress, for observer_
    bool applied_from_capture_{false};  //!< the diff being applied is a capture's, not an execution's (AppliedObserver)
    WrittenSet written_;              //!< the serial pass's writes so far (SerialStats::Wset)
    std::vector<uint8_t> wset_elig_;  //!< per key of the check in hand: eligible
    bool wset_round_{false};          //!< the check in hand is not a first capture's
    bool wset_track_{true};           //!< written_ follows every apply (workers always; the serial pass with a table)
    bool wset_ok_{true};              //!< ...and has missed none
    bool time_evm_{false};      //!< the next execute_transaction times transition() into evm_ns_
    uint64_t evm_ns_{0};
    DeferredJobs* deferred_{nullptr};
    std::atomic<ValidationResult>* deferred_receipts_{nullptr};
    //! Set when the last execute_block posted its receipts-root and bloom
    //! checks (Blockchain::finish_deferred_checks joins and answers).
    bool deferred_pending_{false};
#endif
};

}  // namespace silkworm
