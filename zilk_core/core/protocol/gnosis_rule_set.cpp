// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "gnosis_rule_set.hpp"

#include <cstring>

#include <evmone/test/state/state.hpp>
#include <evmone/test/state/system_contracts.hpp>

namespace silkworm::protocol {

namespace {

constexpr uint8_t kRewardSelector[4]{0xf9, 0x1c, 0x28, 0x98};       // reward(address[],uint16[])
constexpr uint8_t kWithdrawalsSelector[4]{0x79, 0xd0, 0xc0, 0xbc};  // executeSystemWithdrawals(uint256,uint64[],address[])

void put_word(Bytes& to, uint64_t v) {
    uint8_t w[32]{};
    for (int i = 0; i < 8; ++i) w[31 - i] = static_cast<uint8_t>(v >> (8 * i));
    to.append(w, 32);
}

void put_address(Bytes& to, const evmc::address& a) {
    uint8_t w[32]{};
    std::memcpy(w + 12, a.bytes, 20);
    to.append(w, 32);
}

bool word_as_size(const uint8_t* w, size_t& out) noexcept {
    for (int i = 0; i < 24; ++i) {
        if (w[i] != 0) return false;
    }
    uint64_t v{0};
    for (int i = 24; i < 32; ++i) v = (v << 8) | w[i];
    out = static_cast<size_t>(v);
    return true;
}

bool locate_array(ByteView out, size_t head, size_t& first, size_t& count) noexcept {
    size_t offset;
    if (head + 32 > out.size() || !word_as_size(out.data() + head, offset)) return false;
    if (offset > out.size() - 32) return false;
    size_t length;
    if (!word_as_size(out.data() + offset, length)) return false;
    first = offset + 32;
    if (length > (out.size() - first) / 32) return false;
    count = length;
    return true;
}

}  // namespace

ValidationResult GnosisRuleSet::validate_difficulty_and_seal(const BlockHeader& header, const BlockHeader& parent) {
    const ValidationResult res{MergeRuleSet::validate_difficulty_and_seal(header, parent)};
    if (res != ValidationResult::kOk) return res;
    const auto balancer{chain_config_.gnosis->balancer_time};
    if (balancer && parent.timestamp < *balancer && *balancer <= header.timestamp) [[unlikely]] {
        return ValidationResult::kGnosisBalancerRewrite;
    }
    return ValidationResult::kOk;
}

Bytes encode_reward_call(const evmc::address& benefactor) {
    Bytes data;
    data.append(kRewardSelector, 4);
    put_word(data, 0x40);  // benefactors
    put_word(data, 0x80);  // kinds
    put_word(data, 1);
    put_address(data, benefactor);
    put_word(data, 1);
    put_word(data, 0);  // RewardAuthor
    return data;
}

Bytes encode_withdrawals_call(const std::vector<Withdrawal>& withdrawals) {
    const uint64_t n{withdrawals.size()};
    Bytes data;
    data.append(kWithdrawalsSelector, 4);
    put_word(data, 4);
    put_word(data, 0x60);                // amounts
    put_word(data, 0x60 + 32 * (1 + n));  // addresses
    put_word(data, n);
    for (const Withdrawal& w : withdrawals) put_word(data, w.amount);
    put_word(data, n);
    for (const Withdrawal& w : withdrawals) put_address(data, w.address);
    return data;
}

bool decode_reward_answer(ByteView out, std::vector<RewardPair>& rewards) {
    rewards.clear();
    if (out.empty()) return true;
    if (out.size() % 32 != 0 || out.size() < 64) return false;
    size_t receivers_at, receivers_n, amounts_at, amounts_n;
    if (!locate_array(out, 0, receivers_at, receivers_n)) return false;
    if (!locate_array(out, 32, amounts_at, amounts_n)) return false;
    // extra receivers are ignored
    if (amounts_n > receivers_n) return false;
    rewards.reserve(amounts_n);
    for (size_t i = 0; i < amounts_n; ++i) {
        RewardPair p;
        std::memcpy(p.receiver.bytes, out.data() + receivers_at + 32 * i + 12, 20);
        p.amount = intx::be::unsafe::load<intx::uint256>(out.data() + amounts_at + 32 * i);
        rewards.push_back(p);
    }
    return true;
}

ValidationResult gnosis_post_tx_calls(const evmone::state::StateView& state_view, const ChainConfig& config,
                                      const Block& block, const evmone::state::BlockInfo& info,
                                      const evmone::state::BlockHashes& block_hashes, evmc_revision rev,
                                      evmc::VM& vm, evmone::state::StateDiff& diff) {
    const auto& rules{*config.gnosis};
    evmone::state::BlockInfo system_info{info};
    system_info.coinbase = evmone::state::SYSTEM_ADDRESS;
    evmone::state::State state{state_view};

    const Bytes reward_input{encode_reward_call(block.header.beneficiary)};
    const auto reward = evmone::state::system_call(state, system_info, block_hashes, rev, vm,
                                                    rules.block_reward_contract, reward_input);
    if (reward) {
        if (reward->status_code != EVMC_SUCCESS) return ValidationResult::kBlockRewardCallFailed;
        std::vector<RewardPair> rewards;
        if (!decode_reward_answer(ByteView{reward->output_data, reward->output_size}, rewards)) {
            return ValidationResult::kBlockRewardCallFailed;
        }
        for (const RewardPair& r : rewards) state.touch(r.receiver).balance += r.amount;
    }

    if (block.withdrawals) {
        const Bytes input{encode_withdrawals_call(*block.withdrawals)};
        const auto result = evmone::state::system_call(state, system_info, block_hashes, rev, vm,
                                                        rules.withdrawal_contract, input);
        if (result && result->status_code != EVMC_SUCCESS) return ValidationResult::kWithdrawalsCallFailed;
    }

    diff = state.build_diff(rev);
    return ValidationResult::kOk;
}

}  // namespace silkworm::protocol
