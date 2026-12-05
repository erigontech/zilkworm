// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Rollup0 native transaction 0x45: 0x45 || RLP([chainId, sourceHash, gasLimit, to, value, input]).

#include <zilk_core/core/common/util.hpp>

#ifdef Z6M_EEZ

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/core/protocol/eez.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace silkworm {

namespace {

    // chainId 6290, sourceHash 0x11..11, gas 2^24, to EEZL2, value 13, input c3fb5f3d
    constexpr char kBody[] =
        "f844"
        "821892"
        "a01111111111111111111111111111111111111111111111111111111111111111"
        "8401000000"
        "944200000000000000000000000000000000000007"
        "0d"
        "84c3fb5f3d";

    Bytes envelope(const std::string& body, bool wrapped) {
        Bytes raw{*from_hex("45" + body)};
        if (!wrapped) return raw;
        Bytes out;
        rlp::encode_header(out, {false, raw.size()});
        out.append(raw);
        return out;
    }

    Bytes decode_error_input(const std::string& body) { return envelope(body, true); }

    DecodingResult decode_native(const Bytes& wire, Transaction& txn) {
        ByteView view{wire};
        return rlp::decode(view, txn);
    }

}  // namespace

TEST_CASE("Native transaction decodes the six fields and takes the system sender", "[eez]") {
    const Bytes wire{envelope(kBody, true)};
    Transaction txn;
    REQUIRE(decode_native(wire, txn));
    CHECK(txn.type == TransactionType::kEezSystem);
    CHECK(txn.chain_id == 6290);
    CHECK(to_hex(txn.source_hash) == std::string(64, '1'));
    CHECK(txn.gas_limit == 16'777'216);
    CHECK(txn.to == protocol::eez::kL2Address);
    CHECK(txn.value == 13);
    CHECK(to_hex(txn.data) == "c3fb5f3d");
    CHECK(txn.nonce == 0);
    CHECK(txn.max_fee_per_gas == 0);
    CHECK(txn.access_list.empty());
    REQUIRE(txn.sender().has_value());
    CHECK(*txn.sender() == protocol::eez::kSystemAddress);
}

TEST_CASE("Native transaction hash is keccak of the typed envelope", "[eez]") {
    const Bytes wire{envelope(kBody, true)};
    Transaction txn;
    REQUIRE(decode_native(wire, txn));
    const Bytes raw{envelope(kBody, false)};
    CHECK(std::bit_cast<evmc_bytes32>(keccak256(raw)) == txn.hash());
    CHECK(txn.rlp_encoded().size() == raw.size());
}

TEST_CASE("Native transaction encodes back to the same bytes", "[eez]") {
    Transaction txn;
    REQUIRE(decode_native(envelope(kBody, true), txn));

    Bytes wrapped;
    rlp::encode(wrapped, txn);
    CHECK(wrapped == envelope(kBody, true));
    CHECK(rlp::length(txn) == wrapped.size());

    Bytes typed;
    rlp::encode(typed, txn, /*wrap_eip2718_into_string=*/false);
    CHECK(typed == envelope(kBody, false));
    CHECK(rlp::length(txn, false) + 1 == typed.size());  // the type byte is not counted

    // A value rebuilt in code hashes through the encoder to the same hash
    Transaction built;
    built.type = TransactionType::kEezSystem;
    built.chain_id = 6290;
    built.source_hash = txn.source_hash;
    built.gas_limit = txn.gas_limit;
    built.to = txn.to;
    built.value = 13;
    built.data = txn.data;
    Bytes again;
    rlp::encode(again, built, false);
    CHECK(again == typed);
    CHECK(built.hash() == txn.hash());
}

TEST_CASE("Native transaction decodes raw outside a block body", "[eez]") {
    const Bytes wire{envelope(kBody, false)};
    ByteView view{wire};
    Transaction txn;
    REQUIRE(rlp::decode_transaction(view, txn, rlp::Eip2718Wrapping::kNone));
    CHECK(txn.type == TransactionType::kEezSystem);
    CHECK(*txn.sender() == protocol::eez::kSystemAddress);
}

TEST_CASE("Native transaction rejects a destination other than EEZL2", "[eez]") {
    std::string body{kBody};
    body.replace(body.find("4200000000000000000000000000000000000007"), 40, std::string(38, '4') + "07");
    Transaction txn;
    CHECK_FALSE(decode_native(decode_error_input(body), txn));
}

TEST_CASE("Native transaction rejects a gas limit above the cap", "[eez]") {
    std::string body{kBody};
    body.replace(body.find("8401000000"), 10, "8401000001");
    Transaction txn;
    CHECK_FALSE(decode_native(decode_error_input(body), txn));
}

TEST_CASE("Native transaction rejects a create form, extra fields and short lists", "[eez]") {
    Transaction txn;
    {
        std::string body{kBody};
        body.replace(body.find("944200000000000000000000000000000000000007"), 42, "80");
        body.replace(0, 4, "f82f");
        CHECK_FALSE(decode_native(decode_error_input(body), txn));
    }
    {
        // A seventh item: nonce-like trailing field
        std::string body{std::string{kBody} + "01"};
        body.replace(0, 4, "f845");
        CHECK_FALSE(decode_native(decode_error_input(body), txn));
    }
    {
        std::string body{kBody};
        body.replace(0, 4, "f843");
        body.pop_back();
        body.pop_back();
        CHECK_FALSE(decode_native(decode_error_input(body), txn));
    }
}

TEST_CASE("Native transaction pre-validation needs no signature and no fee", "[eez]") {
    Transaction txn;
    REQUIRE(decode_native(envelope(kBody, true), txn));
    const std::optional<intx::uint256> base_fee{7};
    CHECK(protocol::pre_validate_transaction(txn, EVMC_OSAKA, 6290, base_fee, std::nullopt, true) == ValidationResult::kOk);
    CHECK(protocol::pre_validate_transaction(txn, EVMC_OSAKA, 1, base_fee, std::nullopt, true) ==
          ValidationResult::kWrongChainId);

    CHECK(protocol::pre_validate_transaction(txn, EVMC_OSAKA, 6290, base_fee, std::nullopt) ==
          ValidationResult::kUnsupportedTransactionType);
    CHECK(protocol::pre_validate_transaction(txn, EVMC_OSAKA, 6290, base_fee, std::nullopt, false) ==
          ValidationResult::kUnsupportedTransactionType);

    Transaction tight{txn};
    tight.gas_limit = 20'999;
    CHECK(protocol::pre_validate_transaction(tight, EVMC_OSAKA, 6290, base_fee, std::nullopt, true) ==
          ValidationResult::kIntrinsicGas);
}

TEST_CASE("Native transaction is rejected in a block of a chain without the rules", "[eez]") {
    ChainConfig plain{kMainnetConfig};
    Block block;
    block.header.number = 1;
    block.header.timestamp = 1'800'000'000;
    block.transactions.emplace_back();
    REQUIRE(decode_native(envelope(kBody, true), block.transactions.back()));
    plain.chain_id = 6290;
    CHECK(protocol::pre_validate_transactions(block, plain) == ValidationResult::kUnsupportedTransactionType);
    plain.eez = EezRules{};
    CHECK(protocol::pre_validate_transactions(block, plain) == ValidationResult::kOk);
}

TEST_CASE("Receipt of a native transaction keeps type 0x45", "[eez]") {
    Receipt receipt;
    receipt.type = TransactionType::kEezSystem;
    receipt.success = true;
    receipt.cumulative_gas_used = 43'169;
    Bytes out;
    rlp::encode(out, receipt);
    REQUIRE(!out.empty());
    CHECK(out[0] == 0x45);
    CHECK(out[1] >= 0xc0);
}

TEST_CASE("Block requests hash must be the empty one from Prague", "[eez]") {
    Block block;
    block.header.requests_hash = protocol::eez::kEmptyRequestsHash;
    CHECK(protocol::eez::check_block(block, EVMC_PRAGUE) == ValidationResult::kOk);
    block.header.requests_hash = evmc::bytes32{};
    CHECK(protocol::eez::check_block(block, EVMC_PRAGUE) == ValidationResult::kRequestsRootMismatch);
    block.header.requests_hash = protocol::eez::kEmptyRequestsHash;
    block.header.requests_hash->bytes[31] ^= 1;
    CHECK(protocol::eez::check_block(block, EVMC_OSAKA) == ValidationResult::kRequestsRootMismatch);
    block.header.requests_hash.reset();
    CHECK(protocol::eez::check_block(block, EVMC_PRAGUE) == ValidationResult::kRequestsRootMismatch);
    CHECK(protocol::eez::check_block(block, EVMC_CANCUN) == ValidationResult::kOk);
}

TEST_CASE("Header fields the deriver fixes", "[eez]") {
    EezRules rules;
    rules.l2_block_time_secs = 2;
    rules.l2_gas_limit = 30'000'000;
    BlockHeader parent;
    parent.timestamp = 100;
    BlockHeader header;
    header.timestamp = 102;
    header.gas_limit = 30'000'000;
    CHECK(protocol::eez::check_header(header, parent, rules) == ValidationResult::kOk);
    header.timestamp = 103;
    CHECK(protocol::eez::check_header(header, parent, rules) == ValidationResult::kInvalidTimestamp);
    header.timestamp = 102;
    header.prev_randao.bytes[31] = 1;
    CHECK(protocol::eez::check_header(header, parent, rules) == ValidationResult::kEezPrevRandao);
    header.prev_randao = {};
    header.gas_limit = 30'000'001;
    CHECK(protocol::eez::check_header(header, parent, rules) == ValidationResult::kInvalidGasLimit);
    CHECK(protocol::eez::check_header(header, parent, EezRules{}) == ValidationResult::kOk);
}

}  // namespace silkworm

#endif
