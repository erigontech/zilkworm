// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Recording a block's EIP-7928 access list as the block runs. See
// docs/host-exec/impl/19-state-checkpoint-and-diff.md §19.3.
//
// Two observers see a block, and the list is their union at block end:
//   - the WitnessRecorder (witness_recorder.hpp) sees every account and slot
//     execution loads from the database -- once per block, on first use --
//     which is the EIP's "accessed" set: the addresses, present or absent,
//     and the slots read;
//   - this recorder is the ExecutionProcessor's AccessObserver: it is handed
//     every StateDiff the block applies, tagged with its block_access_index,
//     BEFORE the diff lands, and compares each field with the state as of
//     just before -- so a balance a transaction moved and moved back, or a
//     slot written with the value it held, is no change (the EIP's rule), and
//     the value recorded is the one the transaction left. The withdrawals do
//     not travel as a diff (the rule set adds them to the state directly), so
//     on_finalized walks the block's withdrawals at n + 1.
//
// The hot path appends to vectors; nothing is sorted or deduplicated until
// build(), which runs once, off the serial pass, in the write-set phase.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>

#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/witness_recorder.hpp>

namespace zilkworm::host::bal {

class BlockRecorder final : public ::silkworm::AccessObserver {
  public:
    //! Start a block: `state` is the serial pass's DirectState (what the diffs
    //! are applied to; read for the value as of just before each index) and
    //! `block` the block being run (its withdrawals). Both must outlive the
    //! recording; reset() lets go of them.
    void begin(const ::zilkworm::DirectState& state, const ::silkworm::Block& block) noexcept;

    void on_state_diff(uint32_t block_access_index, const evmone::state::StateDiff&) noexcept override;
    void on_finalized(uint32_t block_access_index) noexcept override;

    //! The block's list: every address the witness recorder or a diff named,
    //! sorted; per account the slot changes (by slot, then index, the value
    //! each index left), the slots read but never changed, and the balance /
    //! nonce / code changes by index. Two events at one (address, field,
    //! index) keep the later one (a withdrawal to the EIP-7002 contract's
    //! address and that contract's block-end diff both land at n + 1).
    //! Fails with kBadPayload when a balance does not fit the SSZ's uint128,
    //! an index does not fit uint16, or an append ran out of memory.
    Result<BlockAccessList> build(const WitnessRecorder&) const;

    //! Forget the block, keeping capacity.
    void reset() noexcept;

    bool active() const noexcept { return state_ != nullptr; }
    //! How many events the block produced (diagnostics).
    size_t events() const noexcept { return slots_.size() + balances_.size() + nonces_.size() + codes_.size(); }

  private:
    struct SlotEvent {
        evmc::address addr;
        evmc::bytes32 slot;
        evmc::bytes32 value;  //!< what the index left
        uint32_t index;
        bool changed;  //!< false: written with the value it held (a read, per the EIP)
    };
    struct BalanceEvent {
        evmc::address addr;
        intx::uint256 post;
        uint32_t index;
    };
    struct NonceEvent {
        evmc::address addr;
        uint64_t nonce;
        uint32_t index;
    };
    struct CodeEvent {
        evmc::address addr;
        Bytes code;
        uint32_t index;
    };

    const ::zilkworm::DirectState* state_{nullptr};
    const ::silkworm::Block* block_{nullptr};
    std::vector<evmc::address> touched_;  //!< named by a diff or a withdrawal (the witness has the rest)
    std::vector<SlotEvent> slots_;
    std::vector<BalanceEvent> balances_;
    std::vector<NonceEvent> nonces_;
    std::vector<CodeEvent> codes_;
    bool failed_{false};  //!< an append threw: the list would be incomplete
};

}  // namespace zilkworm::host::bal

#endif  // HOST_EXEC
