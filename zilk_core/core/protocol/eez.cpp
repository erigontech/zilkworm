// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez.hpp"

#ifdef Z6M_EEZ

#include <cstring>

#include <zilk_core/core/common/empty_hashes.hpp>

namespace silkworm::protocol::eez {

namespace {
    constexpr uint8_t kLoadExecutionTable[4]{0xbf, 0x2e, 0xeb, 0xd3};
    constexpr uint8_t kExecuteIncoming[4]{0xc3, 0xfb, 0x5f, 0x3d};
}  // namespace

ValidationResult check_block(const Block& block, evmc_revision rev) noexcept {
    if (block.withdrawals && !block.withdrawals->empty()) return ValidationResult::kEezWithdrawals;
    if (block.header.parent_beacon_block_root && !evmc::is_zero(*block.header.parent_beacon_block_root)) {
        return ValidationResult::kEezParentBeaconRoot;
    }
    if (rev >= EVMC_PRAGUE && block.header.requests_hash != kEmptyRequestsHash) return ValidationResult::kRequestsRootMismatch;
    return ValidationResult::kOk;
}

ValidationResult check_header(const BlockHeader& header, const BlockHeader& parent, const EezRules& rules) noexcept {
    if (rules.l2_block_time_secs && header.timestamp != parent.timestamp + *rules.l2_block_time_secs) {
        return ValidationResult::kInvalidTimestamp;
    }
    if (!evmc::is_zero(header.prev_randao)) return ValidationResult::kEezPrevRandao;
    if (rules.l2_gas_limit && header.gas_limit != *rules.l2_gas_limit) return ValidationResult::kInvalidGasLimit;
    return ValidationResult::kOk;
}

ValidationResult GroupCursor::next(const Transaction& txn) noexcept {
    if (txn.type != TransactionType::kEezSystem) {
        awaiting_user_ = false;
        return ValidationResult::kOk;
    }
    if (awaiting_user_) return ValidationResult::kEezGroup;
    if (!txn.to || *txn.to != kL2Address || txn.data.size() < 4) return ValidationResult::kEezGroup;
    if (std::memcmp(txn.data.data(), kLoadExecutionTable, 4) == 0) {
        awaiting_user_ = true;
    } else if (std::memcmp(txn.data.data(), kExecuteIncoming, 4) != 0) {
        return ValidationResult::kEezGroup;
    }
    return ValidationResult::kOk;
}

ValidationResult GroupCursor::finish() const noexcept {
    return awaiting_user_ ? ValidationResult::kEezGroup : ValidationResult::kOk;
}

ValidationResult validate_transaction(const Transaction& txn, const ::zilkworm::ActiveState& state, uint64_t available_gas,
                                      uint64_t block_gas_limit, uint64_t cumulative_gas_used) noexcept {
    if (txn.type == TransactionType::kBlob) return ValidationResult::kUnsupportedTransactionType;
    if (txn.type != TransactionType::kEezSystem) {
        const auto sender{txn.sender()};
        if (sender && *sender == kSystemAddress) return ValidationResult::kEezReservedSender;
        return protocol::validate_transaction(txn, state, available_gas);
    }

    if (txn.gas_limit != system_tx_gas_limit(block_gas_limit, cumulative_gas_used)) {
        return ValidationResult::kEezNativeGas;
    }
    const auto* acc{state.read_account(kSystemAddress)};
    if (acc != nullptr && std::memcmp(acc->code_hash, kEmptyHash.bytes, 32) != 0 &&
        !eip7702::is_code_delegated(state.read_code(kSystemAddress))) {
        return ValidationResult::kSenderNoEOA;
    }
    if (txn.value > ~state.get_balance(kSystemAddress)) return ValidationResult::kEezMintOverflow;
    return ValidationResult::kOk;
}

}  // namespace silkworm::protocol::eez

#endif
