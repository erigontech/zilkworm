// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <intx/intx.hpp>
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/base.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/concurrency/resettable_once_flag.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types/hash.hpp>

namespace silkworm {

class Transaction;

namespace rlp {
    enum class Eip2718Wrapping;
    DecodingResult decode_transaction(ByteView& from, Transaction& to, Eip2718Wrapping accepted_typed_txn_wrapping,
                                      Leftover mode) noexcept;
}  // namespace rlp

// EIP-2930: Optional access lists
struct AccessListEntry {
    evmc::address account{};
    std::vector<evmc::bytes32> storage_keys{};

    friend bool operator==(const AccessListEntry&, const AccessListEntry&) = default;
};

// EIP-7702 Authorization
struct Authorization {
    intx::uint256 chain_id;
    evmc::address address;
    uint64_t nonce{};
    uint8_t y_parity{};
    intx::uint256 r;
    intx::uint256 s;

    friend bool operator==(const Authorization&, const Authorization&) = default;
    intx::uint256 v() const;
};

namespace eip7702 {
    // EIP-7702 Set EOA account code
    constexpr uint8_t kDelegationBytes[] = {0xef, 0x01, 0x00};
    constexpr ByteView kDelegationPrefix{kDelegationBytes, std::size(kDelegationBytes)};
    constexpr bool is_code_delegated(ByteView code) noexcept {
        return code.starts_with(kDelegationPrefix);
    }
}  // namespace eip7702

// EIP-2718 transaction type
// https://github.com/ethereum/eth1.0-specs/tree/master/lists/signature-types
enum class TransactionType : uint8_t {
    kLegacy = 0,
    kAccessList = 1,  // EIP-2930
    kDynamicFee = 2,  // EIP-1559
    kBlob = 3,        // EIP-4844
    kSetCode = 4,     // EIP-7702

    // System transactions are used for internal protocol operations like storing parent beacon root (EIP-4788).
    // They do not pay the base fee.
    kSystem = 0xff,
};

struct UnsignedTransaction {
    TransactionType type{TransactionType::kLegacy};

    std::optional<intx::uint256> chain_id{std::nullopt};  // nullopt means a pre-EIP-155 transaction

    uint64_t nonce{0};
    intx::uint256 max_priority_fee_per_gas{0};  // EIP-1559
    intx::uint256 max_fee_per_gas{0};
    uint64_t gas_limit{0};
    std::optional<evmc::address> to{std::nullopt};
    intx::uint256 value{0};
    ByteView data{};

    std::vector<AccessListEntry> access_list{};  // EIP-2930

    // EIP-4844: Shard Blob Transactions
    intx::uint256 max_fee_per_blob_gas{0};
    std::vector<Hash> blob_versioned_hashes{};

    // EIP-7702
    std::vector<Authorization> authorizations;

    //! \brief Maximum possible cost of normal and data (EIP-4844) gas
    intx::uint512 maximum_gas_cost() const;

    intx::uint256 priority_fee_per_gas(const intx::uint256& base_fee_per_gas) const;  // EIP-1559
    intx::uint256 effective_gas_price(const intx::uint256& base_fee_per_gas) const;   // EIP-1559

    uint64_t total_blob_gas() const;  // EIP-4844

    void encode_for_signing(Bytes& into) const;

    friend bool operator==(const UnsignedTransaction&, const UnsignedTransaction&) = default;
};

struct UnsignedTransaction2 {
    TransactionType type{TransactionType::kLegacy};
    // int myStuff;
    std::optional<intx::uint256> chain_id{std::nullopt};  // nullopt means a pre-EIP-155 transaction

    uint64_t nonce{0};
    intx::uint256 max_priority_fee_per_gas{0};  // EIP-1559
    intx::uint256 max_fee_per_gas{0};
    uint64_t gas_limit{0};
    std::optional<evmc::address> to{std::nullopt};
    intx::uint256 value{0};
    Bytes data{};

    // ======================================
    std::vector<AccessListEntry> access_list{};  // EIP-2930

    // EIP-4844: Shard Blob Transactions
    intx::uint256 max_fee_per_blob_gas{0};
    std::vector<Hash> blob_versioned_hashes{};

    // EIP-7702
    std::vector<Authorization> authorizations;

    //! \brief Maximum possible cost of normal and data (EIP-4844) gas
    intx::uint512 maximum_gas_cost() const;

    intx::uint256 priority_fee_per_gas(const intx::uint256& base_fee_per_gas) const;  // EIP-1559
    intx::uint256 effective_gas_price(const intx::uint256& base_fee_per_gas) const;   // EIP-1559

    uint64_t total_blob_gas() const;  // EIP-4844

    void encode_for_signing(Bytes& into) const;

    // friend bool operator==(const UnsignedTransaction&, const UnsignedTransaction&) = default;
};

class Transaction : public UnsignedTransaction {
  public:
    bool odd_y_parity{false};
    intx::uint256 r{0}, s{0};  // signature

    intx::uint256 v() const;  // EIP-155

    //! \brief Returns false if v is not acceptable (v != 27 && v != 28 && v < 35, see EIP-155)
    bool set_v(const intx::uint256& v);

    //! \brief Sender recovered from the signature.
    //! \see Yellow Paper, Appendix F "Signing Transactions",
    //! EIP-2: Homestead Hard-fork Changes and
    //! EIP-155: Simple replay attack protection.
    //! If recovery fails std::nullopt is returned.
    std::optional<evmc::address> sender() const;

    //! \brief Recovers and caches the senders of txs[0..n) that do not have
    //! one yet; a sender the pool already stamped is left exactly as it is.
    //! The signing RLPs are hashed in 4-way batches of equal length (AVX2
    //! where the CPU has it; four scalar hashes where it does not, and for
    //! unequal lengths, which pad a batch and hash slower than scalar). The
    //! recoveries themselves are the scalar libsecp256k1 calls sender()
    //! makes; same results as per-tx sender(), and each tx keeps its cached
    //! sender_ / sender_recovered_ state. Host-only (HOST_EXEC): the caller
    //! is the node's sender pass, behind --sender-batch-hash.
#ifdef HOST_EXEC
    static void recover_senders(Transaction* const* txs, size_t n);
#endif

    void set_sender(const evmc::address& sender);

    /// Recovers, as one batch, the senders of the transactions not recovered yet: afterwards
    /// sender() returns exactly what it would have computed on its own. On AIRBENDER this shares
    /// the field inversions of all signatures, on SP1 their scalar inversions r^-1 (see
    /// secp256k1::ecrecover_batch()).
    static void recover_senders(std::span<const Transaction> txns);

    evmc::bytes32 hash() const;

    //! Non-zero calldata byte count, so the gas functions need not rescan `data`.
    //! Written once by pre_validate_transaction; execution reads it. Callers pass the value on
    //! explicitly rather than have the gas functions reach for it.
    //! \pre set_data_non_zero_bytes() has run, i.e. pre_validate_block_body returned kOk.
    size_t data_non_zero_bytes() const noexcept { return data_non_zero_bytes_; }
    void set_data_non_zero_bytes(size_t n) const noexcept { data_non_zero_bytes_ = n; }
#ifdef HOST_EXEC
    //! Host only: calldata this transaction owns, for one built in memory (tests, tools) rather than decoded.
    //! `data` is a view (zilkworm #178): assigning it a temporary dangles. What the data decides is dropped
    //! (the encodings a decode left, the hash, the non-zero byte count) and so is a sender only RECOVERED:
    //! it was the signature over the data this replaces. A sender the caller set in code (set_sender) is
    //! the caller's and stays.
    void set_data(Bytes d);

    //! The hash, already known: keccak of the transaction's own bytes as they
    //! arrived (the payload's, verbatim -- the same bytes the transactions
    //! root commits to, and for a canonical encoding what hash() itself
    //! re-encodes to). The node's front pass (--front-overlap) computes it in
    //! the pass that decodes, and every later consumer reads the cache instead
    //! of re-encoding. Host-only: the guest has no writer for it.
    void seed_hash(const evmc::bytes32& h) noexcept {
        cached_hash_ = h;
        hash_computed_.call_once([] {});
    }
#endif

    //! Reset the computed values
    void reset();

    //! The bytes encode_for_signing() writes. A decoded transaction copies its own unsigned items
    //! instead of encoding them again; a transaction built in code is encoded.
    void signing_payload(Bytes& into) const;

    //! Set by rlp decoding, empty for a transaction built in code and after reset(): views into the
    //! decoded bytes, which must outlive this object (as `data` already requires), of the
    //! transaction-trie value (a typed transaction's type byte and list, without any string wrapper)
    //! and of the list items before the signature. The decoder accepts only canonical encodings, so
    //! these are the bytes the encoders would write.
    ByteView rlp_encoded() const noexcept { return rlp_encoded_; }
    ByteView rlp_unsigned() const noexcept { return rlp_unsigned_; }

  private:
    // Written only by decode_transaction, so they cannot go out of step with the fields.
    friend DecodingResult rlp::decode_transaction(ByteView&, Transaction&, rlp::Eip2718Wrapping, rlp::Leftover) noexcept;

    ByteView rlp_encoded_{};
    ByteView rlp_unsigned_{};
#ifdef HOST_EXEC
    // Host only. data, rlp_encoded_ and rlp_unsigned_ are views into the bytes the transaction was decoded from
    // (zilkworm #178): the guest's input outlives every transaction, but the node keeps transactions (the pool,
    // a payload's block, the speculative workers' copies) long after the buffer they arrived in is gone. So a host
    // decode copies the transaction's own bytes here and points the views into the copy; copies of the
    // Transaction share it.
    std::shared_ptr<const Bytes> backing_;
    void own_bytes_(const uint8_t* start, size_t len);
#endif

    mutable std::optional<evmc::address> sender_{std::nullopt};
    mutable bool sender_recovered_ = false;
    // set_sender() (the pool's stamp, a test's) against a sender() recovery: set_data drops only the latter.
    bool sender_stamped_ = false;

    mutable size_t data_non_zero_bytes_{0};

    // cached value for hash if already computed
    mutable evmc::bytes32 cached_hash_;
    mutable ResettableOnceFlag hash_computed_;
};

class Transaction2 : public UnsignedTransaction2 {
    //   public:
    //     bool odd_y_parity{false};
    //     intx::uint256 r{0}, s{0};  // signature

    //     intx::uint256 v() const;  // EIP-155

    //     //! \brief Returns false if v is not acceptable (v != 27 && v != 28 && v < 35, see EIP-155)
    //     bool set_v(const intx::uint256& v);

    //     //! \brief Sender recovered from the signature.
    //     //! \see Yellow Paper, Appendix F "Signing Transactions",
    //     //! EIP-2: Homestead Hard-fork Changes and
    //     //! EIP-155: Simple replay attack protection.
    //     //! If recovery fails std::nullopt is returned.
    //     std::optional<evmc::address> sender() const;

    //     void set_sender(const evmc::address& sender);

    //     evmc::bytes32 hash() const;

    //     //! Reset the computed values
    //     void reset();

    //   private:
    //     mutable std::optional<evmc::address> sender_{std::nullopt};
    //     mutable ResettableOnceFlag sender_recovered_;

    //     // cached value for hash if already computed
    //     mutable evmc::bytes32 cached_hash_;
    //     mutable ResettableOnceFlag hash_computed_;
};

namespace rlp {
    void encode(Bytes& to, const AccessListEntry&);
    size_t length(const AccessListEntry&);

    void encode(Bytes& to, const Authorization&);
    size_t length(const Authorization&);

    // According to EIP-2718, serialized transactions are prepended with 1 byte containing the type
    // (0x02 for EIP-1559 transactions); the same goes for receipts. This is true for signing and
    // transaction root calculation. However, in block body RLP serialized EIP-2718 transactions
    // are additionally wrapped into an RLP byte array (=string). (Refer to the geth implementation;
    // EIP-2718 is mute on block RLP.)
    void encode(Bytes& to, const Transaction& txn, bool wrap_eip2718_into_string = true);

    size_t length(const Transaction&, bool wrap_eip2718_into_string = true);

    DecodingResult decode(ByteView& from, AccessListEntry& to, Leftover mode = Leftover::kProhibit) noexcept;

    enum class Eip2718Wrapping {
        kNone,    // Serialized typed transactions must start with its type byte, e.g. 0x02
        kString,  // Serialized typed transactions must be additionally wrapped into an RLP string (=byte array)
        kBoth,    // Both options above are accepted
    };

    DecodingResult decode_transaction(ByteView& from, Transaction& to, Eip2718Wrapping accepted_typed_txn_wrapping,
                                      Leftover mode = Leftover::kProhibit) noexcept;

    inline DecodingResult decode(ByteView& from, Transaction& to, Leftover mode = Leftover::kProhibit) noexcept {
        return decode_transaction(from, to, Eip2718Wrapping::kString, mode);
    }

    DecodingResult decode_transaction_header_and_type(ByteView& from, Header& header, TransactionType& type) noexcept;
}  // namespace rlp

}  // namespace silkworm
