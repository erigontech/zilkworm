// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Omitted system-call code must flag the witness incomplete.

#include <catch2/catch_test_macros.hpp>

#include <bit>
#include <span>
#include <utility>
#include <vector>

#include <evmone/evmone.h>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/protocol/gnosis_rule_set.hpp>
#include <zilk_core/core/state_zz/account_read_test_util.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>

namespace zilkworm {

TEST_CASE("a Gnosis system-call target's omitted code body sets witness_incomplete",
          "[state_zz][direct_state][code][gnosis]") {
    // PUSH1 7, PUSH1 0, SSTORE, STOP
    const Bytes body{0x60, 0x07, 0x60, 0x00, 0x55, 0x00};
    const auto code_hash = std::bit_cast<bytes32>(silkworm::keccak256(ByteView{body.data(), body.size()}));
    const auto& rules = *silkworm::kChiadoConfig.gnosis;
    silkworm::Block block;
    block.withdrawals = std::vector<silkworm::Withdrawal>{};
    const evmone::state::BlockInfo info{};
    struct NoHashes final : evmone::state::BlockHashes {
        evmc::bytes32 get_block_hash(int64_t) const noexcept override { return {}; }
    } hashes;
    evmc::VM vm{evmc_create_evmone()};

    struct Outcome {
        bool incomplete;
        silkworm::ValidationResult err;
        bool body_read;
        bool body_ran;
    };
    const auto run = [&](const evmc::address& target, bool with_body) {
        std::vector<DirectState::AccountInfo> accounts{
            test_util::make_contract(target, 1, intx::uint256{0}, code_hash,
                                     with_body ? static_cast<uint32_t>(body.size()) : 0)};
        std::vector<std::pair<bytes32, Bytes>> codes;
        if (with_body) codes.emplace_back(code_hash, body);
        auto blob = DirectState::build_blob_from_accounts(accounts, {}, test_util::build_code_store(codes));
        std::vector<uint8_t> nodestore;
        DirectState ds{std::span<uint8_t>{blob}, std::span<uint8_t>{nodestore}};
        REQUIRE(ds.sanitize());
        ds.reset_witness_incomplete();
        DirectStateView view{ds};
        evmone::state::StateDiff diff;
        Outcome o{};
        o.err = silkworm::protocol::gnosis_post_tx_calls(view, silkworm::kChiadoConfig, block, info, hashes,
                                                         EVMC_SHANGHAI, vm, diff);
        o.incomplete = ds.witness_incomplete();
        const auto served = view.get_account_code(target);
        o.body_read = Bytes{served.begin(), served.end()} == body;
        for (const auto& e : diff.modified_accounts)
            if (e.addr == target)
                for (const auto& [k, v] : e.modified_storage)
                    if (k == bytes32{} && v == bytes32{intx::be::store<bytes32>(intx::uint256{7})}) o.body_ran = true;
        return o;
    };

    for (const auto& target : {rules.block_reward_contract, rules.withdrawal_contract}) {
        const auto omitted = run(target, false);
        CHECK(omitted.incomplete);
        CHECK(omitted.err == silkworm::ValidationResult::kOk);
        CHECK_FALSE(omitted.body_ran);
        const auto present = run(target, true);
        CHECK_FALSE(present.incomplete);
        CHECK(present.err == silkworm::ValidationResult::kOk);
        CHECK(present.body_read);
        CHECK(present.body_ran);
    }
}

}  // namespace zilkworm
