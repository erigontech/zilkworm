// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <evmc/evmc.h>
#include <evmc/evmc.hpp>
#include <intx/intx.hpp>
#include <nlohmann/json.hpp>
#include <zilk_core/core/common/base.hpp>
#include <zilk_core/core/common/small_map.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/protocol/ethash_config.hpp>
#include <zilk_core/core/protocol/param.hpp>

namespace silkworm {

namespace protocol {

    // Already merged at genesis
    struct NoPreMergeConfig {
        bool operator==(const NoPreMergeConfig&) const = default;
    };

    //! \see IRuleSet
    using PreMergeRuleSetConfig = std::variant<NoPreMergeConfig, EthashConfig>;

}  // namespace protocol

using ChainId = uint64_t;

struct BlobParams {
    uint16_t target{0};
    uint16_t max{0};
    uint32_t base_fee_update_fraction{0};
    uint64_t min_blob_gas_price{1};

    friend bool operator==(const BlobParams&, const BlobParams&) = default;
};

struct BlobScheduleEntry {
    uint16_t target{0};
    uint16_t max{0};
    uint32_t base_fee_update_fraction{0};

    friend bool operator==(const BlobScheduleEntry&, const BlobScheduleEntry&) = default;
};

//! \brief Blob parameters per fork; the defaults are Ethereum's
struct BlobSchedule {
    BlobScheduleEntry cancun{3, 6, 3338477};
    BlobScheduleEntry prague{6, 9, 5007716};
    BlobScheduleEntry osaka{6, 9, 5007716};
    BlobScheduleEntry bpo1{10, 15, 8346193};
    BlobScheduleEntry bpo2{14, 21, 11684671};
    BlobScheduleEntry bpo3{21, 32, 20609697};
    BlobScheduleEntry bpo4{14, 21, 13739630};
    BlobScheduleEntry amsterdam{14, 21, 11684671};

    friend bool operator==(const BlobSchedule&, const BlobSchedule&) = default;
};

//! \brief Contracts the Gnosis rules call
struct GnosisRules {
    evmc::address block_reward_contract;
    evmc::address withdrawal_contract;
    //! Erigon Balancer rewrite time; none on Chiado
    std::optional<BlockTime> balancer_time{std::nullopt};

    friend bool operator==(const GnosisRules&, const GnosisRules&) = default;
};

#ifdef Z6M_EEZ
//! \brief Rollup0 (EEZ) execution rules
struct EezRules {
    //! Receives the base fee of every ordinary transaction; none burns it
    std::optional<evmc::address> fee_collector{std::nullopt};
    //! Fixed block spacing in seconds; unset leaves the timestamp step unchecked
    std::optional<uint64_t> l2_block_time_secs{std::nullopt};
    //! Fixed block gas limit; unset leaves it unchecked
    std::optional<uint64_t> l2_gas_limit{std::nullopt};

    friend bool operator==(const EezRules&, const EezRules&) = default;
};

//! Chain id of the Rollup0 dev genesis: a config with it selects the Rollup0 rules unless it says "eez": false.
//! Any other id selects them with "eez": true
inline constexpr ChainId kEezDevChainId{6290};
#endif

struct ChainConfig {
    //! \brief Returns the chain identifier
    //! \see https://eips.ethereum.org/EIPS/eip-155
    ChainId chain_id{0};

    //! \brief Holds the hash of genesis block
    std::optional<evmc::bytes32> genesis_hash;

    // https://github.com/ethereum/execution-specs/tree/master/network-upgrades/mainnet-upgrades
    std::optional<BlockNum> homestead_block{std::nullopt};
    std::optional<BlockNum> dao_block{std::nullopt};
    std::optional<BlockNum> tangerine_whistle_block{std::nullopt};
    std::optional<BlockNum> spurious_dragon_block{std::nullopt};
    std::optional<BlockNum> byzantium_block{std::nullopt};
    std::optional<BlockNum> constantinople_block{std::nullopt};
    std::optional<BlockNum> petersburg_block{std::nullopt};
    std::optional<BlockNum> istanbul_block{std::nullopt};
    std::optional<BlockNum> muir_glacier_block{std::nullopt};
    std::optional<BlockNum> berlin_block{std::nullopt};
    std::optional<BlockNum> london_block{std::nullopt};

    // (Optional) contract where EIP-1559 fees will be sent to that otherwise would be burnt since the London fork
    SmallMap<BlockNum, evmc::address> burnt_contract{};

    std::optional<BlockNum> arrow_glacier_block{std::nullopt};
    std::optional<BlockNum> gray_glacier_block{std::nullopt};

    //! \brief PoW to PoS switch
    //! \see EIP-3675: Upgrade consensus to Proof-of-Stake
    std::optional<intx::uint256> terminal_total_difficulty{std::nullopt};
    std::optional<BlockNum> merge_netsplit_block{std::nullopt};  // FORK_NEXT_VALUE in EIP-3675

    // Starting from Shanghai, forks are triggered by block time rather than number
    std::optional<BlockTime> shanghai_time{std::nullopt};
    std::optional<BlockTime> cancun_time{std::nullopt};
    std::optional<BlockTime> prague_time{std::nullopt};
    std::optional<BlockTime> osaka_time{std::nullopt};
    std::optional<BlockTime> bpo1_time{std::nullopt};
    std::optional<BlockTime> bpo2_time{std::nullopt};
    std::optional<BlockTime> bpo3_time{std::nullopt};
    std::optional<BlockTime> bpo4_time{std::nullopt};
    std::optional<BlockTime> amsterdam_time{std::nullopt};

    BlobSchedule blob_schedule{};
    //! \brief Minimum blob gas price, the fake_exponential factor
    uint64_t min_blob_gas_price{1};

    //! \brief Returns the config of the (pre-Merge) protocol rule set
    protocol::PreMergeRuleSetConfig rule_set_config{protocol::NoPreMergeConfig{}};

    //! \brief EIP-6110 deposit contract
    evmc::address deposit_contract{protocol::kDepositContractAddress};

    std::optional<GnosisRules> gnosis{std::nullopt};

#ifdef Z6M_EEZ
    std::optional<EezRules> eez{std::nullopt};
#endif

    // The Shanghai hard fork has withdrawals, but Agra does not
    bool withdrawals_activated(BlockTime block_time) const noexcept;

    //! \brief Returns the revision level at given block number
    //! \details In other words, on behalf of Json chain config data
    //! returns whether specific HF have occurred
    evmc_revision revision(BlockNum block_num, uint64_t block_time) const noexcept;

    /// Returns the blob parameters for a given block time.
    BlobParams blob_params(uint64_t block_time) const noexcept;

    //! \brief Check invariant on pre-Merge config validity
    bool valid_pre_merge_config() const noexcept;

    //! \brief Return the JSON representation of this object
    nlohmann::json to_json() const noexcept;

    //! \brief Try parse a JSON object into strongly typed ChainConfig
    //! \remark Should this return std::nullopt the parsing has failed
    static std::optional<ChainConfig> from_json(const nlohmann::json& json) noexcept;

    friend bool operator==(const ChainConfig&, const ChainConfig&) = default;
};

std::ostream& operator<<(std::ostream& out, const ChainConfig& obj);

using namespace evmc::literals;

constinit extern const ChainConfig kMainnetConfig;

constinit extern const ChainConfig kHoleskyConfig;

constinit extern const ChainConfig kHoodiConfig;

constinit extern const ChainConfig kSepoliaConfig;

constinit extern const ChainConfig kChiadoConfig;

constinit extern const ChainConfig kGnosisConfig;

//! \brief Known chain names mapped to their respective chain IDs
inline constexpr SmallMap<std::string_view, ChainId> kKnownChainNameToId{
    {"chiado", 10200},
    {"gnosis", 100},
    {"holesky", 17000},
    {"hoodi", 560048},
    {"mainnet", 1},
    {"sepolia", 11155111},
};

//! \brief Known chain IDs mapped to their respective chain configs
inline constexpr SmallMap<ChainId, const ChainConfig*> kKnownChainConfigs{
    {*kKnownChainNameToId.find("mainnet"), &kMainnetConfig},
    {*kKnownChainNameToId.find("holesky"), &kHoleskyConfig},
    {*kKnownChainNameToId.find("sepolia"), &kSepoliaConfig},
    {*kKnownChainNameToId.find("hoodi"), &kHoodiConfig},
    {*kKnownChainNameToId.find("chiado"), &kChiadoConfig},
    {*kKnownChainNameToId.find("gnosis"), &kGnosisConfig},
};

}  // namespace silkworm
