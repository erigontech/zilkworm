// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "config.hpp"

#include <algorithm>
#include <functional>
#include <set>
#include <string>

#include <zilk_core/core/common/overloaded.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>

namespace silkworm {

static constexpr std::string_view kTerminalTotalDifficulty{"terminalTotalDifficulty"};

static void member_to_json(nlohmann::json& json, const std::string& key, const std::optional<uint64_t>& source) {
    if (source) {
        json[key] = source.value();
    }
}

static void read_json_config_member(
    const nlohmann::json& json,
    const std::string& key,
    std::optional<uint64_t>& target) {
    if (json.contains(key)) {
        target = json[key].get<uint64_t>();
    }
}

nlohmann::json ChainConfig::to_json() const noexcept {
    nlohmann::json ret;

    ret["chainId"] = chain_id;

    nlohmann::json empty_object(nlohmann::json::value_t::object);
    std::visit(
        Overloaded{
            [&](const protocol::NoPreMergeConfig&) {},
            [&](const protocol::EthashConfig& x) { ret.emplace("ethash", x.to_json()); },
        },
        rule_set_config);

    member_to_json(ret, "homesteadBlock", homestead_block);
    member_to_json(ret, "daoForkBlock", dao_block);
    member_to_json(ret, "eip150Block", tangerine_whistle_block);
    member_to_json(ret, "eip155Block", spurious_dragon_block);
    member_to_json(ret, "byzantiumBlock", byzantium_block);
    member_to_json(ret, "constantinopleBlock", constantinople_block);
    member_to_json(ret, "petersburgBlock", petersburg_block);
    member_to_json(ret, "istanbulBlock", istanbul_block);
    member_to_json(ret, "muirGlacierBlock", muir_glacier_block);
    member_to_json(ret, "berlinBlock", berlin_block);
    member_to_json(ret, "londonBlock", london_block);

    if (!burnt_contract.empty()) {
        nlohmann::json burnt_contract_json = nlohmann::json::object();
        for (const auto& [from, contract] : burnt_contract) {
            burnt_contract_json[std::to_string(from)] = address_to_hex(contract);
        }
        ret["burntContract"] = burnt_contract_json;
    }

    member_to_json(ret, "arrowGlacierBlock", arrow_glacier_block);
    member_to_json(ret, "grayGlacierBlock", gray_glacier_block);

    if (terminal_total_difficulty) {
        // geth probably treats terminalTotalDifficulty as a JSON number
        ret[kTerminalTotalDifficulty] = to_string(*terminal_total_difficulty);
    }

    member_to_json(ret, "mergeNetsplitBlock", merge_netsplit_block);
    member_to_json(ret, "shanghaiTime", shanghai_time);
    member_to_json(ret, "cancunTime", cancun_time);
    member_to_json(ret, "pragueTime", prague_time);

#ifdef Z6M_EEZ
    if (eez) {
        ret["eez"] = true;
        if (eez->fee_collector) ret["feeCollector"] = address_to_hex(*eez->fee_collector);
        member_to_json(ret, "l2BlockTimeSecs", eez->l2_block_time_secs);
        member_to_json(ret, "l2GasLimit", eez->l2_gas_limit);
    }
#endif

    if (genesis_hash.has_value()) {
        ret["genesisBlockHash"] = to_hex(*genesis_hash, /*with_prefix=*/true);
    }

    return ret;
}

bool ChainConfig::valid_pre_merge_config() const noexcept {
    const bool has_pre_merge_config{!std::holds_alternative<protocol::NoPreMergeConfig>(rule_set_config)};
    const bool has_merge_at_genesis{!terminal_total_difficulty || terminal_total_difficulty == 0};
    return has_pre_merge_config || has_merge_at_genesis;
}

std::optional<ChainConfig> ChainConfig::from_json(const nlohmann::json& json) noexcept {
    if (json.is_discarded() || !json.contains("chainId") || !json["chainId"].is_number()) {
        return std::nullopt;
    }

    ChainConfig config{};
    config.chain_id = json["chainId"].get<uint64_t>();

    if (json.contains("ethash")) {
        std::optional<protocol::EthashConfig> ethash_config{protocol::EthashConfig::from_json(json["ethash"])};
        if (!ethash_config) {
            return std::nullopt;
        }
        config.rule_set_config = *ethash_config;
    } else {
        config.rule_set_config = protocol::NoPreMergeConfig{};
    }

    read_json_config_member(json, "homesteadBlock", config.homestead_block);
    read_json_config_member(json, "daoForkBlock", config.dao_block);
    read_json_config_member(json, "eip150Block", config.tangerine_whistle_block);
    read_json_config_member(json, "eip155Block", config.spurious_dragon_block);
    read_json_config_member(json, "byzantiumBlock", config.byzantium_block);
    read_json_config_member(json, "constantinopleBlock", config.constantinople_block);
    read_json_config_member(json, "petersburgBlock", config.petersburg_block);
    read_json_config_member(json, "istanbulBlock", config.istanbul_block);
    read_json_config_member(json, "muirGlacierBlock", config.muir_glacier_block);
    read_json_config_member(json, "berlinBlock", config.berlin_block);
    read_json_config_member(json, "londonBlock", config.london_block);

    if (json.contains("burntContract")) {
        const auto items = json["burntContract"].items();
        auto it = items.begin();
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
// GCC 15 false-positive on inlined std::sort inside SmallMap::emplace_back
#pragma GCC diagnostic ignored "-Warray-bounds"
#endif
        for (size_t i{0}; i < SmallMap<BlockNum, evmc::address>::max_size() && it != items.end(); ++i, ++it) {
            config.burnt_contract.emplace_back(std::stoull(it.key(), nullptr, 0), hex_to_address(it.value().get<std::string>()));
        }
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
    }

    read_json_config_member(json, "arrowGlacierBlock", config.arrow_glacier_block);
    read_json_config_member(json, "grayGlacierBlock", config.gray_glacier_block);

    if (json.contains(kTerminalTotalDifficulty)) {
        // We handle terminalTotalDifficulty serialized both as JSON string *and* as JSON number
        if (json[kTerminalTotalDifficulty].is_string()) {
            /* This is still present to maintain compatibility with previous Silkworm format */
            config.terminal_total_difficulty =
                intx::from_string<intx::uint256>(json[kTerminalTotalDifficulty].get<std::string>());
        } else if (json[kTerminalTotalDifficulty].is_number()) {
            /* This is for compatibility with Erigon that uses a JSON number */
            // nlohmann::json treats JSON numbers that overflow 64-bit unsigned integer as floating-point numbers and
            // intx::uint256 cannot currently be constructed from a floating-point number or string in scientific notation
            config.terminal_total_difficulty =
                from_string_sci<intx::uint256>(json[kTerminalTotalDifficulty].dump().c_str());
        }
    }

    read_json_config_member(json, "mergeNetsplitBlock", config.merge_netsplit_block);
    read_json_config_member(json, "shanghaiTime", config.shanghai_time);
    read_json_config_member(json, "cancunTime", config.cancun_time);
    read_json_config_member(json, "pragueTime", config.prague_time);
    // The forks past Prague ride the same naming (EIP fork name + "Time"):
    // without them a store initialised from a JSON chain spec that schedules
    // them never leaves Prague -- revision() cannot answer EVMC_AMSTERDAM (so
    // newPayloadV5 answers -38005 forever and the catch-up rebuilds every
    // block through V4's read) and blob_params falls back to Prague's
    // schedule.
    read_json_config_member(json, "osakaTime", config.osaka_time);
    read_json_config_member(json, "bpo1Time", config.bpo1_time);
    read_json_config_member(json, "bpo2Time", config.bpo2_time);
    read_json_config_member(json, "bpo3Time", config.bpo3_time);
    read_json_config_member(json, "bpo4Time", config.bpo4_time);
    read_json_config_member(json, "amsterdamTime", config.amsterdam_time);

#ifdef Z6M_EEZ
    {
        const bool selected{json.contains("eez") ? json["eez"].is_boolean() && json["eez"].get<bool>()
                                                  : config.chain_id == kEezDevChainId};
        if (selected) {
            // Receipt gas defines the native budgets, which EIP-8037 accounting would break
            if (config.amsterdam_time || json.contains("bogotaTime")) return std::nullopt;
            EezRules rules;
            if (json.contains("feeCollector")) {
                if (!json["feeCollector"].is_string()) return std::nullopt;
                const auto bytes{from_hex(json["feeCollector"].get<std::string>())};
                if (!bytes || bytes->size() != kAddressLength) return std::nullopt;
                rules.fee_collector = bytes_to_address(*bytes);
            }
            read_json_config_member(json, "l2BlockTimeSecs", rules.l2_block_time_secs);
            read_json_config_member(json, "l2GasLimit", rules.l2_gas_limit);
            config.eez = rules;
        } else if (json.contains("feeCollector")) {
            return std::nullopt;
        }
    }
#endif

    /* Note ! genesis_hash is purposely omitted. It must be loaded from db after the
     * effective genesis block has been persisted */

    if (!config.valid_pre_merge_config()) {
        return std::nullopt;
    }
    return config;
}

bool ChainConfig::withdrawals_activated(BlockTime block_time) const noexcept {
    return shanghai_time && block_time >= shanghai_time;
}
evmc_revision ChainConfig::revision(uint64_t block_num, uint64_t block_time) const noexcept {
    if (amsterdam_time && block_time >= amsterdam_time) return EVMC_AMSTERDAM;
    if (osaka_time && block_time >= osaka_time) return EVMC_OSAKA;
    if (prague_time && block_time >= prague_time) return EVMC_PRAGUE;
    if (cancun_time && block_time >= cancun_time) return EVMC_CANCUN;
    if (shanghai_time && block_time >= shanghai_time) return EVMC_SHANGHAI;

    if (london_block && block_num >= london_block) return EVMC_LONDON;
    if (berlin_block && block_num >= berlin_block) return EVMC_BERLIN;
    if (istanbul_block && block_num >= istanbul_block) return EVMC_ISTANBUL;
    if (petersburg_block && block_num >= petersburg_block) return EVMC_PETERSBURG;
    // EVMC dropped the Constantinople revision (never active on Mainnet);
    // Petersburg is its closest match (Constantinople minus EIP-1283).
    if (constantinople_block && block_num >= constantinople_block) return EVMC_PETERSBURG;
    if (byzantium_block && block_num >= byzantium_block) return EVMC_BYZANTIUM;
    if (spurious_dragon_block && block_num >= spurious_dragon_block) return EVMC_SPURIOUS_DRAGON;
    if (tangerine_whistle_block && block_num >= tangerine_whistle_block) return EVMC_TANGERINE_WHISTLE;
    if (homestead_block && block_num >= homestead_block) return EVMC_HOMESTEAD;

    return EVMC_FRONTIER;
}

BlobParams ChainConfig::blob_params(uint64_t block_time) const noexcept {
    BlobScheduleEntry e{};
    if (amsterdam_time && block_time >= amsterdam_time) {
        e = blob_schedule.amsterdam;
    } else if (bpo4_time && block_time >= bpo4_time) {
        e = blob_schedule.bpo4;
    } else if (bpo3_time && block_time >= bpo3_time) {
        e = blob_schedule.bpo3;
    } else if (bpo2_time && block_time >= bpo2_time) {
        e = blob_schedule.bpo2;
    } else if (bpo1_time && block_time >= bpo1_time) {
        e = blob_schedule.bpo1;
    } else if (osaka_time && block_time >= osaka_time) {
        e = blob_schedule.osaka;
    } else if (prague_time && block_time >= prague_time) {
        e = blob_schedule.prague;
    } else if (cancun_time && block_time >= cancun_time) {
        e = blob_schedule.cancun;
    }
    return {e.target, e.max, e.base_fee_update_fraction, min_blob_gas_price};
}

std::ostream& operator<<(std::ostream& out, const ChainConfig& obj) { return out << obj.to_json(); }

constinit const ChainConfig kMainnetConfig{
    .chain_id = 1,
    .homestead_block = 1'150'000,
    .dao_block = 1'920'000,
    .tangerine_whistle_block = 2'463'000,
    .spurious_dragon_block = 2'675'000,
    .byzantium_block = 4'370'000,
    .constantinople_block = 7'280'000,
    .petersburg_block = 7'280'000,
    .istanbul_block = 9'069'000,
    .muir_glacier_block = 9'200'000,
    .berlin_block = 12'244'000,
    .london_block = 12'965'000,
    .arrow_glacier_block = 13'773'000,
    .gray_glacier_block = 15'050'000,
    .terminal_total_difficulty = intx::from_string<intx::uint256>("58750000000000000000000"),
    .shanghai_time = 1681338455,
    .cancun_time = 1710338135,
    .prague_time = 1746612311,
    .osaka_time = 1764798551,
    .bpo1_time = 1765290071,
    .bpo2_time = 1767747671,
    .rule_set_config = protocol::EthashConfig{},
};

constinit const ChainConfig kHoleskyConfig{
    .chain_id = 17000,
    .homestead_block = 0,
    .tangerine_whistle_block = 0,
    .spurious_dragon_block = 0,
    .byzantium_block = 0,
    .constantinople_block = 0,
    .petersburg_block = 0,
    .istanbul_block = 0,
    .berlin_block = 0,
    .london_block = 0,
    .terminal_total_difficulty = 0,
    .shanghai_time = 1696000704,
    .cancun_time = 1707305664,
    .prague_time = 1740434112,
    .osaka_time = 1759308480,
    .bpo1_time = 1759800000,
    .bpo2_time = 1760389824,
    .rule_set_config = protocol::NoPreMergeConfig{},
};

//! Hoodi. Taken from Erigon's execution/chain/spec/chainspecs/hoodi.json, which
//! is the spec the node it will be paired with actually executes.
//!
//! No merge_netsplit_block: hoodi has terminal_total_difficulty 0 and every
//! pre-merge fork at block 0, so it is post-merge from genesis and there is no
//! netsplit block to name.
constinit const ChainConfig kHoodiConfig{
    .chain_id = 560048,
    .homestead_block = 0,
    .tangerine_whistle_block = 0,
    .spurious_dragon_block = 0,
    .byzantium_block = 0,
    .constantinople_block = 0,
    .petersburg_block = 0,
    .istanbul_block = 0,
    .muir_glacier_block = 0,
    .berlin_block = 0,
    .london_block = 0,
    .terminal_total_difficulty = 0,
    .shanghai_time = 0,
    .cancun_time = 0,
    .prague_time = 1742999832,
    .osaka_time = 1761677592,
    .bpo1_time = 1762365720,
    .bpo2_time = 1762955544,
    .rule_set_config = protocol::EthashConfig{},
};

constinit const ChainConfig kSepoliaConfig{
    .chain_id = 11155111,
    .homestead_block = 0,
    .tangerine_whistle_block = 0,
    .spurious_dragon_block = 0,
    .byzantium_block = 0,
    .constantinople_block = 0,
    .petersburg_block = 0,
    .istanbul_block = 0,
    .muir_glacier_block = 0,
    .berlin_block = 0,
    .london_block = 0,
    .terminal_total_difficulty = 17000000000000000,
    .merge_netsplit_block = 1'735'371,
    .shanghai_time = 1677557088,
    .cancun_time = 1706655072,
    .prague_time = 1741159776,
    .osaka_time = 1760427360,
    .bpo1_time = 1761017184,
    .bpo2_time = 1761607008,
    .amsterdam_time = 1791294816,
    .rule_set_config = protocol::EthashConfig{},
};


constinit const ChainConfig kChiadoConfig{
    .chain_id = 10200,
    .genesis_hash = 0xada44fd8d2ecab8b08f256af07ad3e777f17fb434f8f8e678b312f576212ba9a_bytes32,
    .homestead_block = 0,
    .tangerine_whistle_block = 0,
    .spurious_dragon_block = 0,
    .byzantium_block = 0,
    .constantinople_block = 0,
    .petersburg_block = 0,
    .istanbul_block = 0,
    .berlin_block = 0,
    .london_block = 0,
    .burnt_contract = {{0, 0x1559000000000000000000000000000000000000_address}},
    .shanghai_time = 1684934220,
    .cancun_time = 1706724940,
    .prague_time = 1741254220,
    .osaka_time = 1773653580,
    .blob_schedule =
        {
            .cancun = {1, 2, 1112826},
            .prague = {1, 2, 1112826},
            .osaka = {1, 2, 1112826},
        },
    .min_blob_gas_price = 1'000'000'000,
    .rule_set_config = protocol::NoPreMergeConfig{},
    .deposit_contract = 0xb97036A26259B7147018913bD58a774cf91acf25_address,
    .gnosis = GnosisRules{
        .block_reward_contract = 0x2000000000000000000000000000000000000001_address,
        .withdrawal_contract = 0xb97036A26259B7147018913bD58a774cf91acf25_address,
    },
};

constinit const ChainConfig kGnosisConfig{
    .chain_id = 100,
    .genesis_hash = 0x4f1dd23188aab3a76b463e4af801b52b1248ef073c648cbdc4c9333d3da79756_bytes32,
    .homestead_block = 0,
    .tangerine_whistle_block = 0,
    .spurious_dragon_block = 0,
    .byzantium_block = 0,
    .constantinople_block = 1'604'400,
    .petersburg_block = 2'508'800,
    .istanbul_block = 7'298'030,
    .berlin_block = 16'101'500,
    .london_block = 19'040'000,
    .burnt_contract = {{19'040'000, 0x6BBe78ee9e474842Dbd4AB4987b3CeFE88426A92_address}},
    .shanghai_time = 1690889660,
    .cancun_time = 1710181820,
    .prague_time = 1746021820,
    .osaka_time = 1776168380,
    .blob_schedule =
        {
            .cancun = {1, 2, 1112826},
            .prague = {1, 2, 1112826},
            .osaka = {1, 2, 1112826},
        },
    .min_blob_gas_price = 1'000'000'000,
    .rule_set_config = protocol::NoPreMergeConfig{},
    .deposit_contract = 0x0B98057eA310F4d31F2a452B414647007d1645d9_address,
    .gnosis = GnosisRules{
        .block_reward_contract = 0x481c034c6d9441db23ea48de68bcae812c5d39ba_address,
        .withdrawal_contract = 0x0B98057eA310F4d31F2a452B414647007d1645d9_address,
        .balancer_time = 1766419900,
    },
};

}  // namespace silkworm
