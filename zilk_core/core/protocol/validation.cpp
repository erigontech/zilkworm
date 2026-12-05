// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "validation.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>

#include <evmone/constants.hpp>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/crypto/secp256k1n.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/trie/vector_root.hpp>

#include <zilk_core/print.hpp>

#include <zilk_core/core/common_zz/data_byte_count.hpp>
#ifdef Z6M_EEZ
#include <zilk_core/core/protocol/eez_param.hpp>
#endif

#include "intrinsic_gas.hpp"
#include "param.hpp"

namespace silkworm::protocol {

bool transaction_type_is_supported(TransactionType type, evmc_revision rev) {
#ifdef Z6M_EEZ
    if (type == TransactionType::kEezSystem) return true;
#endif
    static constexpr evmc_revision kMinRevisionByType[]{
        EVMC_FRONTIER,  // kLegacy
        EVMC_BERLIN,    // kAccessList
        EVMC_LONDON,    // kDynamicFee
        EVMC_CANCUN,    // kBlob
        EVMC_PRAGUE,    // kSetCode
    };
    const auto i{static_cast<size_t>(type)};
    return i < std::size(kMinRevisionByType) && rev >= kMinRevisionByType[i];
}

#ifdef Z6M_EEZ
static ValidationResult pre_validate_transaction_impl(const Transaction& txn, const evmc_revision rev, const uint64_t chain_id,
                                                      const std::optional<intx::uint256>& base_fee_per_gas,
                                                      const std::optional<intx::uint256>& blob_gas_price) {
#else
ValidationResult pre_validate_transaction(const Transaction& txn, const evmc_revision rev, const uint64_t chain_id,
                                          const std::optional<intx::uint256>& base_fee_per_gas,
                                          const std::optional<intx::uint256>& blob_gas_price) {
#endif
    const auto non_zero_bytes = zilkworm::count_nonzero_bytes(txn.data);
#ifdef HOST_EXEC
    // The node's speculative workers read the count of the same transaction while the serial pass validates it;
    // the pipeline set it before they started (SpecLimits::admits), so a store of the same value is skipped.
    if (txn.data_non_zero_bytes() != non_zero_bytes)
#endif
    txn.set_data_non_zero_bytes(non_zero_bytes);

    if (const auto common_check = pre_validate_common_base(txn, rev, chain_id, non_zero_bytes); common_check != ValidationResult::kOk) {
        return common_check;
    }

#ifdef Z6M_EEZ
    // Native transactions have no signature and pay no fee
    if (txn.type == TransactionType::kEezSystem) [[unlikely]] {
        return pre_validate_common_forks(txn, rev, blob_gas_price, non_zero_bytes);
    }
#endif

    if (!is_valid_signature(txn.r, txn.s, rev >= EVMC_HOMESTEAD)) {
        return ValidationResult::kInvalidSignature;
    }

    if (rev >= EVMC_LONDON) {
        if (base_fee_per_gas.has_value() && txn.max_fee_per_gas < base_fee_per_gas.value()) {
            return ValidationResult::kMaxFeeLessThanBase;
        }

        // https://github.com/ethereum/EIPs/pull/3594
        if (txn.max_priority_fee_per_gas > txn.max_fee_per_gas) {
            return ValidationResult::kMaxPriorityFeeGreaterThanMax;
        }
    }

    if (const auto forks_check = pre_validate_common_forks(txn, rev, blob_gas_price, non_zero_bytes); forks_check != ValidationResult::kOk) {
        return forks_check;
    }

    return ValidationResult::kOk;
}

#ifdef Z6M_EEZ
ValidationResult pre_validate_transaction(const Transaction& txn, const evmc_revision rev, const uint64_t chain_id,
                                          const std::optional<intx::uint256>& base_fee_per_gas,
                                          const std::optional<intx::uint256>& blob_gas_price, const bool eez) {
    if (txn.type == TransactionType::kEezSystem && !eez) [[unlikely]] return ValidationResult::kUnsupportedTransactionType;
    return pre_validate_transaction_impl(txn, rev, chain_id, base_fee_per_gas, blob_gas_price);
}

ValidationResult pre_validate_transaction(const Transaction& txn, const evmc_revision rev, const uint64_t chain_id,
                                          const std::optional<intx::uint256>& base_fee_per_gas,
                                          const std::optional<intx::uint256>& blob_gas_price) {
    return pre_validate_transaction(txn, rev, chain_id, base_fee_per_gas, blob_gas_price, false);
}
#endif

ValidationResult validate_transaction(const Transaction& txn, const ::zilkworm::ActiveState& state,
                                      uint64_t available_gas) noexcept {
    const std::optional<evmc::address> sender{txn.sender()};
    if (!sender) {
        return ValidationResult::kInvalidSignature;
    }

    const auto* acc = state.read_account(*sender);
    const bool has_code = acc && std::memcmp(acc->code_hash, kEmptyHash.bytes, 32) != 0;
    if (has_code) {
        const auto code = state.read_code(*sender);
        if (!eip7702::is_code_delegated(code)) {
            return ValidationResult::kSenderNoEOA;
        }
    }

    if (state.get_nonce(*sender) != txn.nonce) {
        return ValidationResult::kWrongNonce;
    }

    // See YP, Eq (61) in Section 6.2 "Execution"
    const intx::uint512 v0{txn.maximum_gas_cost() + txn.value};
    if (state.get_balance(*sender) < v0) {
        return ValidationResult::kInsufficientFunds;
    }

    if (available_gas < txn.gas_limit) { 
        // Corresponds to the final condition of Eq (58) in Yellow Paper Section 6.2 "Execution".
        // The sum of the transaction’s gas limit and the gas utilized in this block prior
        // must be no greater than the block’s gas limit.
        return ValidationResult::kBlockGasLimitExceeded;
    }

    return ValidationResult::kOk;
}

ValidationResult pre_validate_transactions(const Block& block, const ChainConfig& config) {
    const BlockHeader& header{block.header};
    const evmc_revision rev{config.revision(header.number, header.timestamp)};
    const std::optional<intx::uint256> blob_gas_price{header.blob_gas_price(config)};

    for (const Transaction& txn : block.transactions) {
#ifdef Z6M_EEZ
        if (txn.type == TransactionType::kEezSystem && !config.eez) [[unlikely]] {
            return ValidationResult::kUnsupportedTransactionType;
        }
#endif
        ValidationResult err{pre_validate_transaction(txn, rev, config.chain_id,
                                                      header.base_fee_per_gas, blob_gas_price
#ifdef Z6M_EEZ
                                                      , config.eez.has_value()
#endif
                                                      )};
        if (err != ValidationResult::kOk) {
            return err;
        }
    }

    return ValidationResult::kOk;
}

ValidationResult pre_validate_common_base(const Transaction& txn, evmc_revision revision, uint64_t chain_id,
                                          size_t non_zero_bytes) noexcept {
    if (txn.chain_id.has_value()) {
        if (revision < EVMC_SPURIOUS_DRAGON) {
            // EIP-155 transaction before EIP-155 was activated
            return ValidationResult::kUnsupportedTransactionType;
        }
        if (txn.type == TransactionType::kLegacy && *txn.chain_id > std::numeric_limits<uint64_t>::max()) {
            return ValidationResult::kInvalidSignature;
        }
        if (txn.chain_id.value() != chain_id) {
            return ValidationResult::kWrongChainId;
        }
    }

    if (!transaction_type_is_supported(txn.type, revision)) {
        return ValidationResult::kUnsupportedTransactionType;
    }

    // EIP-2780/8037 (Amsterdam): g0 is the regular-gas intrinsic only; the state-dependent
    // charges are made at the top frame, not here.
    intx::uint128 g0;
    if (revision >= EVMC_AMSTERDAM) {
        const auto cost = amsterdam_tx_gas_cost(txn, non_zero_bytes);
        // EIP-8037: the gas limit above TX_MAX_GAS_LIMIT is the state-gas reservoir,
        // so min(gas_limit, TX_MAX_GAS_LIMIT) must cover the regular intrinsic and
        // the calldata floor. With the gas limit checks below this is evmone's
        // validate_transaction condition.
        constexpr int64_t kMaxTxGasLimit = 0x1000000;  // 2**24
        if (std::max(cost.regular, cost.floor) > kMaxTxGasLimit) {
            return ValidationResult::kIntrinsicGas;
        }
        g0 = static_cast<uint64_t>(cost.regular);
    } else {
        g0 = intrinsic_gas(txn, revision, non_zero_bytes);
    }
    if (txn.gas_limit < g0) {
        return ValidationResult::kIntrinsicGas;
    }

    if (intx::count_significant_bytes(txn.maximum_gas_cost()) > 32) {
        return ValidationResult::kInsufficientFunds;
    }

    // EIP-2681: Limit account nonce to 2^64-1
    if (txn.nonce >= UINT64_MAX) {
        return ValidationResult::kNonceTooHigh;
    }

    return ValidationResult::kOk;
}

ValidationResult pre_validate_common_forks(const Transaction& txn, evmc_revision rev,
                                           const std::optional<intx::uint256>& blob_gas_price,
                                           size_t non_zero_bytes) noexcept {
    // EIP-3860: Limit and meter initcode.
    // EIP-7954 (Amsterdam): MAX_INITCODE_SIZE doubles to 2 * 0x10000.
    // Duplicate of evmone lib/evmone/constants.hpp.
    const bool contract_creation{!txn.to};
    const size_t max_initcode =
        (rev >= EVMC_AMSTERDAM) ? size_t{evmone::MAX_INITCODE_SIZE_AMSTERDAM} : kMaxInitCodeSize;
    if (rev >= EVMC_SHANGHAI && contract_creation && txn.data.size() > max_initcode) {
        return ValidationResult::kMaxInitCodeSizeExceeded;
    }

    if (rev >= EVMC_CANCUN) {
        // EIP-4844: Shard Blob Transactions
        if (txn.type == TransactionType::kBlob) {
            if (txn.blob_versioned_hashes.empty()) {
                return ValidationResult::kNoBlobs;
            }
            for (const Hash& h : txn.blob_versioned_hashes) {
                if (h.bytes[0] != kBlobCommitmentVersionKzg) {
                    return ValidationResult::kWrongBlobCommitmentVersion;
                }
            }
            // SILKWORM_ASSERT(blob_gas_price);
            if (txn.max_fee_per_blob_gas < blob_gas_price) {
                return ValidationResult::kMaxFeePerBlobGasTooLow;
            }
            if (!txn.to) {
                return ValidationResult::kProhibitedContractCreation;
            }
        }
    }

    if (rev >= EVMC_PRAGUE) {
        // EIP-7702
        if (txn.type == TransactionType::kSetCode) {
            // Contract creation is disallowed for SetCode transactions
            if (contract_creation) {
                return ValidationResult::kProhibitedContractCreation;
            }
            if (std::empty(txn.authorizations)) {
                return ValidationResult::kEmptyAuthorizations;
            }
        }
        // EIP-7623 (Prague) / EIP-7976 + EIP-7981 (Amsterdam): revision-aware floor.
        const auto floor = rev >= EVMC_AMSTERDAM
                               ? static_cast<uint64_t>(amsterdam_tx_gas_cost(txn, non_zero_bytes).floor)
                               : protocol::floor_cost(txn, non_zero_bytes);
        if (txn.gas_limit < floor) {
            return ValidationResult::kFloorCost;
        }
    }

    // Duplicate of evmone::state validation in state.cpp.
    if (rev >= EVMC_OSAKA && rev < EVMC_AMSTERDAM) {
        /// The maximum allowed gas limit for a transaction (EIP-7825).
        constexpr auto MAX_TX_GAS_LIMIT = 0x1000000;  // 2**24
        if (txn.gas_limit > MAX_TX_GAS_LIMIT) {
            return ValidationResult::kMaxTransactionGasLimitExceeded;
        }
    }
    if (rev >= EVMC_AMSTERDAM) {
        /// The maximum allowed gas limit of both dimensions: execution + state (EIP-8037).
        constexpr uint64_t MAX_TX_TOTAL_GAS_LIMIT = std::numeric_limits<uint32_t>::max();
        if (txn.gas_limit > MAX_TX_TOTAL_GAS_LIMIT) {
            return ValidationResult::kMaxTransactionGasLimitExceeded;
        }
    }
    if (rev >= EVMC_OSAKA) {
        if (txn.blob_versioned_hashes.size() > 6) {
            return ValidationResult::kTooManyBlobs;
        }
    }

    return ValidationResult::kOk;
}

intx::uint256 expected_base_fee_per_gas(const BlockHeader& parent) {
    if (!parent.base_fee_per_gas) {
        return kInitialBaseFee;
    }

    const uint64_t parent_gas_target{parent.gas_limit / kElasticityMultiplier};
    const intx::uint256& parent_base_fee_per_gas{*parent.base_fee_per_gas};

    if (parent.gas_used == parent_gas_target) {
        return parent_base_fee_per_gas;
    }

    if (parent.gas_used > parent_gas_target) {
        const intx::uint256 gas_used_delta{parent.gas_used - parent_gas_target};
        intx::uint256 base_fee_per_gas_delta{parent_base_fee_per_gas * gas_used_delta / parent_gas_target /
                                             kBaseFeeMaxChangeDenominator};
        if (base_fee_per_gas_delta < 1) {
            base_fee_per_gas_delta = 1;
        }
        return parent_base_fee_per_gas + base_fee_per_gas_delta;
    }

    const intx::uint256 gas_used_delta{parent_gas_target - parent.gas_used};
    const intx::uint256 base_fee_per_gas_delta{parent_base_fee_per_gas * gas_used_delta / parent_gas_target /
                                               kBaseFeeMaxChangeDenominator};
    if (parent_base_fee_per_gas > base_fee_per_gas_delta) {
        return parent_base_fee_per_gas - base_fee_per_gas_delta;
    }
    return 0;
}

uint64_t calc_excess_blob_gas(const BlockHeader& header, const BlockHeader& parent, const ChainConfig& chain_config) {
    const uint64_t parent_excess_blob_gas{parent.excess_blob_gas.value_or(0)};
    const uint64_t parent_blob_gas_used{parent.blob_gas_used.value_or(0)};
    const intx::uint256 parent_base_fee{parent.base_fee_per_gas.value_or(0)};

    const auto rev = chain_config.revision(header.number, header.timestamp);

    /// The base cost of a blob (EIP-7918).
    static constexpr auto BLOB_BASE_COST = 0x2000;

    const auto blob_params = chain_config.blob_params(header.timestamp);
    const intx::uint256 parent_blob_base_fee = calc_blob_gas_price(parent.excess_blob_gas.value_or(0), blob_params);

    const auto target_blob_gas_per_block = uint64_t{blob_params.target} * kGasPerBlob;
    if (parent_excess_blob_gas + parent_blob_gas_used < target_blob_gas_per_block)
        return 0;

    if (rev >= EVMC_OSAKA && BLOB_BASE_COST * parent_base_fee > kGasPerBlob * parent_blob_base_fee)
        return parent_excess_blob_gas +
               parent_blob_gas_used * (blob_params.max - blob_params.target) / blob_params.max;

    return parent_excess_blob_gas + parent_blob_gas_used - target_blob_gas_per_block;
}

evmc::bytes32 compute_transaction_root(const BlockBody& body) {
    const std::vector<Transaction>& txns{body.transactions};
    if (!std::ranges::all_of(txns, [](const Transaction& txn) { return !txn.rlp_encoded().empty(); })) {
        static constexpr auto kEncoder = [](Bytes& to, const Transaction& txn) {
            rlp::encode(to, txn, /*wrap_eip2718_into_string=*/false);
        };
        return trie::root_hash(txns, kEncoder);
    }
    // Decoded transactions: the trie values are their own bytes, so they need no encoding
    // (as in trie::root_hash, the builder borrows each until the next leaf).
    trie::HashBuilder hb;
    Bytes index_rlp;
    for (size_t j{0}; j < txns.size(); ++j) {
        const size_t index{trie::adjust_index_for_rlp(j, txns.size())};
        index_rlp.clear();
        rlp::encode(index_rlp, index);
        hb.add_leaf(trie::unpack_nibbles(index_rlp), txns[index].rlp_encoded());
    }
    return hb.root_hash();
}

std::optional<evmc::bytes32> compute_withdrawals_root(const BlockBody& body) {
    if (!body.withdrawals) {
        return std::nullopt;
    }

    static constexpr auto kEncoder = [](Bytes& to, const Withdrawal& w) {
        rlp::encode(to, w);
    };
    return trie::root_hash(*body.withdrawals, kEncoder);
}

evmc::bytes32 compute_ommers_hash(const BlockBody& body) {
    if (body.ommers.empty()) {
        return kEmptyListHash;
    }

    Bytes ommers_rlp;
    rlp::encode(ommers_rlp, body.ommers);
    return std::bit_cast<evmc_bytes32>(keccak256(ommers_rlp));
}


}  // namespace silkworm::protocol
