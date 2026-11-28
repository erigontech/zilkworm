// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Transaction::recover_senders(), which the guests call before validation and execution read the
// senders so that the recoveries share their inversions (secp256k1::ecrecover_batch()), must leave
// each transaction not recovered yet with exactly the sender that sender() recovers on its own, keep
// a sender set or recovered before, and leave an invalid signature without one. The signatures are
// made up: r is the x of a point (or not, for the invalid ones) and s is random, so the senders are
// arbitrary addresses. The native build runs the generic batch, which recovers each signature with
// ecrecover(); with EVMONE_RV32_DISPATCH_TEST, the Airbender one.

#include <array>
#include <cstdint>
#include <optional>
#include <random>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <evmone_precompiles/secp256k1.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/core/types/y_parity_and_chain_id.hpp>

namespace silkworm {

namespace {

    using intx::operator""_u256;
    using evmone::crypto::secp256k1::Curve;

    intx::uint256 random_uint256(std::mt19937_64& rng) { return intx::uint256{rng(), rng(), rng(), rng()}; }

    /// The x of a point below the group order, as a valid signature's r is.
    intx::uint256 random_point_x(std::mt19937_64& rng) {
        for (;;) {
            const auto x{random_uint256(rng) % Curve::ORDER};
            if (evmone::crypto::secp256k1::calculate_y(Curve::Fp{x}, false).has_value()) return x;
        }
    }

}  // namespace

TEST_CASE("Transaction::recover_senders caches what sender() recovers on its own") {
    using namespace evmc::literals;
    std::mt19937_64 rng{23};
    static const std::array<uint8_t, 70> kData{1, 2, 3, 0, 0, 5};
    const std::array types{TransactionType::kLegacy, TransactionType::kAccessList, TransactionType::kDynamicFee};
    std::vector<Transaction> txns;
    for (size_t i{0}; i < 40; ++i) {
        Transaction& txn{txns.emplace_back()};
        txn.type = types[i % types.size()];
        if (txn.type != TransactionType::kLegacy || i % 2 == 0) txn.chain_id = 1;  // EIP-155, or not
        txn.nonce = i;
        txn.max_fee_per_gas = 7 + i;
        txn.max_priority_fee_per_gas = txn.type == TransactionType::kDynamicFee ? 3 : txn.max_fee_per_gas;
        txn.gas_limit = 21000 + i;
        txn.to = evmc::address{static_cast<uint64_t>(0x1000 + i)};
        txn.value = i;
        txn.data = ByteView{kData.data(), i % kData.size()};
        txn.odd_y_parity = (rng() & 1) != 0;
        txn.r = random_point_x(rng);
        txn.s = random_uint256(rng) % Curve::ORDER;
        switch (i % 10) {
            case 3: txn.r = 0; break;
            case 5: txn.r = 5; break;  // 5^3 + 7 is not a square: no point has x == 5
            case 7: txn.s = 0; break;
            case 8: txn.r = Curve::ORDER; break;
            default: break;
        }
    }

    // Copies recover each sender on their own; two of the originals have one already.
    std::vector<std::optional<evmc::address>> expected;
    for (const auto& txn : txns) expected.push_back(Transaction{txn}.sender());
    const auto preset{0x00000000000000000000000000000000000000ff_address};
    txns[1].set_sender(preset);
    REQUIRE(txns[2].sender() == expected[2]);

    Transaction::recover_senders(txns);
    size_t invalid{0};
    for (size_t i{0}; i < txns.size(); ++i) {
        INFO("transaction " << i);
        CHECK(txns[i].sender() == (i == 1 ? std::optional{preset} : expected[i]));
        invalid += expected[i].has_value() ? size_t{0} : size_t{1};
    }
    CHECK(invalid >= 16);
    CHECK(invalid < txns.size());

    // A second call finds nothing to recover and changes nothing.
    Transaction::recover_senders(txns);
    for (size_t i{0}; i < txns.size(); ++i) CHECK(txns[i].sender() == (i == 1 ? std::optional{preset} : expected[i]));
}

#ifdef HOST_EXEC
TEST_CASE("Transaction::set_data drops a sender the data it replaces signed", "[transaction]") {
    using namespace evmc::literals;
    std::mt19937_64 rng{7};
    Transaction txn;
    txn.type = TransactionType::kLegacy;
    txn.nonce = 3;
    txn.max_fee_per_gas = 7;
    txn.gas_limit = 21000;
    txn.to = evmc::address{static_cast<uint64_t>(0x2001)};
    txn.value = 5;
    txn.odd_y_parity = true;
    txn.r = random_point_x(rng);
    txn.s = random_uint256(rng) % Curve::ORDER;
    static const std::array<uint8_t, 4> kNew{0xde, 0xad, 0xbe, 0xef};

    // The sender the OLD data's signature gives: a recovery, not a stamp.
    const auto before{txn.sender()};
    REQUIRE(before.has_value());
    // The new calldata's signature is not the one that was recovered over, so set_data must drop the
    // recovered sender: sender() answers what the current fields recover to, as a decoded transaction
    // would, and a transaction built with the new data recovers to exactly that.
    txn.set_data(silkworm::Bytes{kNew.begin(), kNew.end()});
    const auto after{txn.sender()};
    CHECK(after != before);
    Transaction fresh;
    fresh.type = txn.type;
    fresh.nonce = txn.nonce;
    fresh.max_fee_per_gas = txn.max_fee_per_gas;
    fresh.gas_limit = txn.gas_limit;
    fresh.to = txn.to;
    fresh.value = txn.value;
    fresh.odd_y_parity = txn.odd_y_parity;
    fresh.r = txn.r;
    fresh.s = txn.s;
    fresh.data = ByteView{kNew.data(), kNew.size()};
    CHECK(txn.sender() == fresh.sender());

    // A sender the caller set in code is the caller's: set_data keeps it.
    const auto stamped{0x00000000000000000000000000000000000000ff_address};
    txn.set_sender(stamped);
    txn.set_data(silkworm::Bytes{kNew.begin(), kNew.end()});
    CHECK(txn.sender() == stamped);
}
#endif  // HOST_EXEC

#ifdef HOST_EXEC
// set_v() runs reset() on the fields it re-signed; reset() must clear the stamp with them. It used to
// leave sender_stamped_ set, so the stamp survived a signature the stamped sender never went with: a
// sender() in between recovered from the new fields (a recovery, not the caller's stamp), and the next
// set_data -- whose whole job is to drop a sender the data it replaces signed -- kept it.
TEST_CASE("Transaction::set_data drops a sender a recovery after set_v left", "[transaction]") {
    std::mt19937_64 rng{11};
    Transaction txn;
    txn.type = TransactionType::kLegacy;
    txn.nonce = 3;
    txn.max_fee_per_gas = 7;
    txn.gas_limit = 21000;
    txn.to = evmc::address{static_cast<uint64_t>(0x2002)};
    txn.value = 5;
    txn.chain_id = 1;
    txn.odd_y_parity = false;
    txn.r = random_point_x(rng);
    txn.s = random_uint256(rng) % Curve::ORDER;
    static const std::array<uint8_t, 4> kNew{0xfe, 0xEd, 0xfa, 0xce};

    // The stamp, as the pool's would be, and set_v re-signing (the parity flips: v is read anew).
    const auto stamped{0x00000000000000000000000000000000000000ee_address};
    txn.set_sender(stamped);
    REQUIRE(txn.sender() == stamped);
    txn.set_v(silkworm::y_parity_and_chain_id_to_v(true, txn.chain_id));
    // sender() recovers from the fields set_v left: a recovery, whose stamp is now gone.
    const auto recovered_after_v{txn.sender()};
    REQUIRE(recovered_after_v.has_value());
    // The recovered sender does not go with the data set_data puts in: it must be dropped, and sender()
    // must answer what the new data's signing payload recovers to -- what a fresh transaction with the
    // same fields recovers to. The bug kept the recovery (the stamp was still on), and sender() answered
    // it instead.
    txn.set_data(silkworm::Bytes{kNew.begin(), kNew.end()});
    Transaction fresh;
    fresh.type = txn.type;
    fresh.nonce = txn.nonce;
    fresh.max_fee_per_gas = txn.max_fee_per_gas;
    fresh.gas_limit = txn.gas_limit;
    fresh.to = txn.to;
    fresh.value = txn.value;
    fresh.chain_id = txn.chain_id;
    fresh.odd_y_parity = txn.odd_y_parity;
    fresh.r = txn.r;
    fresh.s = txn.s;
    fresh.data = ByteView{kNew.data(), kNew.size()};
    CHECK(txn.sender() == fresh.sender());
}
#endif  // HOST_EXEC

}  // namespace silkworm
