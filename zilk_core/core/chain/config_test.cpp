// Copyright 2026 The Zilkworm Authors (modifications)
// SPDX-License-Identifier: Apache-2.0

#include "config.hpp"

#include <optional>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/test_util.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#ifdef Z6M_EEZ
#include <zilk_core/core/protocol/eez_rule_set.hpp>
#endif
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/types/block.hpp>

namespace silkworm {

using namespace evmc::literals;

// A store initialised from a JSON chain spec (genesis.cpp) takes its fork
// schedule from ChainConfig::from_json. The post-Prague members it used to
// drop -- osakaTime, the BPO times, amsterdamTime -- left that config stuck
// before Osaka: revision() never answered EVMC_AMSTERDAM, so newPayloadV5
// answered -38005 forever on an Amsterdam chain and the catch-up rebuilt every
// block through V4's read; and blob_params fell back to Prague's schedule.
TEST_CASE("ChainConfig::from_json reads the post-Prague fork times") {
    const auto json = nlohmann::json::parse(R"({
        "chainId": 1,
        "homesteadBlock": 0,
        "berlinBlock": 0,
        "londonBlock": 0,
        "terminalTotalDifficulty": "0",
        "mergeNetsplitBlock": 0,
        "shanghaiTime": 1000,
        "cancunTime": 2000,
        "pragueTime": 3000,
        "osakaTime": 4000,
        "bpo1Time": 5000,
        "bpo2Time": 6000,
        "bpo3Time": 7000,
        "bpo4Time": 8000,
        "amsterdamTime": 9000,
        "ethash": {}
    })");
    const std::optional<ChainConfig> config{ChainConfig::from_json(json)};
    REQUIRE(config.has_value());
    CHECK(config->shanghai_time == 1000);
    CHECK(config->cancun_time == 2000);
    CHECK(config->prague_time == 3000);
    CHECK(config->osaka_time == 4000);
    CHECK(config->bpo1_time == 5000);
    CHECK(config->bpo2_time == 6000);
    CHECK(config->bpo3_time == 7000);
    CHECK(config->bpo4_time == 8000);
    CHECK(config->amsterdam_time == 9000);

    // The consequence the drop had: the fork the config names is the one
    // revision() answers (the BPO times are gas-schedule forks and take no
    // revision of their own).
    CHECK(config->revision(1, 2999) == EVMC_CANCUN);
    CHECK(config->revision(1, 4000) == EVMC_OSAKA);
    CHECK(config->revision(1, 8500) == EVMC_OSAKA);
    CHECK(config->revision(1, 9000) == EVMC_AMSTERDAM);
    // ... and the blob schedule rides the BPO times it used to lose.
    CHECK(config->blob_params(4500).target == 6);  // Osaka's
    CHECK(config->blob_params(5500).target == 10);  // BPO1's
    CHECK(config->blob_params(9500).target == 14);  // Amsterdam's
}

// Absent members stay absent: a spec that schedules nothing past Prague
// (mainnet's, today) parses into a config that never leaves Prague -- nothing
// is invented.
TEST_CASE("ChainConfig::from_json leaves unscheduled forks absent") {
    const auto json = nlohmann::json::parse(R"({
        "chainId": 1,
        "homesteadBlock": 0,
        "berlinBlock": 0,
        "londonBlock": 0,
        "terminalTotalDifficulty": "0",
        "mergeNetsplitBlock": 0,
        "shanghaiTime": 1000,
        "cancunTime": 2000,
        "pragueTime": 3000,
        "ethash": {}
    })");
    const std::optional<ChainConfig> config{ChainConfig::from_json(json)};
    REQUIRE(config.has_value());
    CHECK_FALSE(config->osaka_time.has_value());
    CHECK_FALSE(config->amsterdam_time.has_value());
    CHECK(config->revision(1, 9000) == EVMC_PRAGUE);
}

namespace {

void check_blob_params(const BlobParams& got, uint16_t target, uint16_t max, uint32_t fraction) {
    CHECK(got.target == target);
    CHECK(got.max == max);
    CHECK(got.base_fee_update_fraction == fraction);
    CHECK(got.min_blob_gas_price == 1);
}

}  // namespace

TEST_CASE("the default blob schedule is Ethereum's at every mainnet fork boundary", "[blob_schedule]") {
    const ChainConfig& c{kMainnetConfig};
    check_blob_params(c.blob_params(0), 0, 0, 0);
    check_blob_params(c.blob_params(*c.cancun_time - 1), 0, 0, 0);
    check_blob_params(c.blob_params(*c.cancun_time), 3, 6, 3338477);
    check_blob_params(c.blob_params(*c.prague_time - 1), 3, 6, 3338477);
    check_blob_params(c.blob_params(*c.prague_time), 6, 9, 5007716);
    check_blob_params(c.blob_params(*c.osaka_time), 6, 9, 5007716);
    check_blob_params(c.blob_params(*c.bpo1_time - 1), 6, 9, 5007716);
    check_blob_params(c.blob_params(*c.bpo1_time), 10, 15, 8346193);
    check_blob_params(c.blob_params(*c.bpo2_time), 14, 21, 11684671);
}

TEST_CASE("the default blob schedule is Ethereum's at every BPO and Amsterdam boundary", "[blob_schedule]") {
    const auto& n{test::kNetworkConfig};
    check_blob_params(n.at("OsakaToBPO1AtTime15k").blob_params(14'999), 6, 9, 5007716);
    check_blob_params(n.at("OsakaToBPO1AtTime15k").blob_params(15'000), 10, 15, 8346193);
    check_blob_params(n.at("BPO1ToBPO2AtTime15k").blob_params(14'999), 10, 15, 8346193);
    check_blob_params(n.at("BPO1ToBPO2AtTime15k").blob_params(15'000), 14, 21, 11684671);
    check_blob_params(n.at("BPO2ToBPO3AtTime15k").blob_params(15'000), 21, 32, 20609697);
    check_blob_params(n.at("BPO3ToBPO4AtTime15k").blob_params(15'000), 14, 21, 13739630);
    check_blob_params(n.at("BPO2ToAmsterdamAtTime15k").blob_params(15'000), 14, 21, 11684671);
}

TEST_CASE("the blob gas price with a minimum of 1 is the plain fake exponential", "[blob_schedule]") {
    const BlobParams p{3, 6, 3338477};
    CHECK(calc_blob_gas_price(0, p) == 1);
    CHECK(calc_blob_gas_price(3338477, p) == 2);
    CHECK(calc_blob_gas_price(2 * 3338477, p) == 7);
    CHECK(calc_blob_gas_price(10 * 3338477, p) == 22026);

    ChainConfig scaled{kMainnetConfig};
    scaled.min_blob_gas_price = 1'000'000'000;
    CHECK(scaled.blob_params(*scaled.cancun_time).min_blob_gas_price == 1'000'000'000);
    CHECK(calc_blob_gas_price(0, scaled.blob_params(*scaled.cancun_time)) == 1'000'000'000);
}

TEST_CASE("Chiado is a known chain", "[chiado]") {
    CHECK(*kKnownChainNameToId.find("chiado") == 10200);
    REQUIRE(kKnownChainConfigs.find(10200) != nullptr);
    CHECK(*kKnownChainConfigs.find(10200) == &kChiadoConfig);
    CHECK(test::kNetworkConfig.at("chiado") == kChiadoConfig);
    CHECK(kChiadoConfig.chain_id == 10200);
    CHECK(kChiadoConfig.valid_pre_merge_config());
    CHECK(kChiadoConfig.genesis_hash ==
          0xada44fd8d2ecab8b08f256af07ad3e777f17fb434f8f8e678b312f576212ba9a_bytes32);
}

TEST_CASE("Chiado revisions at the fork boundaries", "[chiado]") {
    const ChainConfig& c{kChiadoConfig};
    CHECK(c.revision(0, 0) == EVMC_LONDON);
    CHECK(c.revision(1, 1684934219) == EVMC_LONDON);
    CHECK(c.revision(1, 1684934220) == EVMC_SHANGHAI);
    CHECK(c.revision(1, 1706724939) == EVMC_SHANGHAI);
    CHECK(c.revision(1, 1706724940) == EVMC_CANCUN);
    CHECK(c.revision(1, 1741254219) == EVMC_CANCUN);
    CHECK(c.revision(1, 1741254220) == EVMC_PRAGUE);
    CHECK(c.revision(1, 1773653579) == EVMC_PRAGUE);
    CHECK(c.revision(1, 1773653580) == EVMC_OSAKA);
    CHECK(c.revision(1, 4'000'000'000) == EVMC_OSAKA);
}

TEST_CASE("Chiado blob parameters and price", "[chiado]") {
    const ChainConfig& c{kChiadoConfig};
    for (const uint64_t t : {1706724940ULL, 1741254220ULL, 1773653580ULL, 4'000'000'000ULL}) {
        const BlobParams p{c.blob_params(t)};
        CHECK(p.target == 1);
        CHECK(p.max == 2);
        CHECK(p.base_fee_update_fraction == 1112826);
        CHECK(p.min_blob_gas_price == 1'000'000'000);
    }
    CHECK(calc_blob_gas_price(0, c.blob_params(1773653580)) == 1'000'000'000);
    // excess equals fraction: price is e gwei
    const auto e_gwei{calc_blob_gas_price(1112826, c.blob_params(1773653580))};
    CHECK(e_gwei > 2'718'000'000);
    CHECK(e_gwei < 2'719'000'000);
}

TEST_CASE("Chiado Gnosis data", "[chiado]") {
    const ChainConfig& c{kChiadoConfig};
    CHECK(c.deposit_contract == 0xb97036A26259B7147018913bD58a774cf91acf25_address);
    REQUIRE(c.gnosis.has_value());
    CHECK(c.gnosis->block_reward_contract == 0x2000000000000000000000000000000000000001_address);
    CHECK(c.gnosis->withdrawal_contract == 0xb97036A26259B7147018913bD58a774cf91acf25_address);
    REQUIRE(c.burnt_contract.size() == 1);
    CHECK(*c.burnt_contract.find(0) == 0x1559000000000000000000000000000000000000_address);
    CHECK_FALSE(kMainnetConfig.gnosis.has_value());
    CHECK(kMainnetConfig.deposit_contract == protocol::kDepositContractAddress);
}

// Erigon eip4844.go:66-76: base fee above 16 gwei
TEST_CASE("Chiado excess blob gas follows the EIP-7918 branch from Osaka", "[chiado]") {
    const ChainConfig& c{kChiadoConfig};
    constexpr uint64_t kOsaka{1773653580};
    constexpr uint64_t kPrague{1741254220};

    BlockHeader parent;
    parent.excess_blob_gas = 0;
    parent.blob_gas_used = 131072;  // one blob: exactly the target
    BlockHeader header;
    header.number = 100;

    header.timestamp = kOsaka;
    parent.base_fee_per_gas = 17'000'000'000;
    CHECK(protocol::calc_excess_blob_gas(header, parent, c) == 65536);
    parent.base_fee_per_gas = 16'000'000'000;  // equal, not greater: plain formula
    CHECK(protocol::calc_excess_blob_gas(header, parent, c) == 0);

    header.timestamp = kPrague;
    parent.base_fee_per_gas = 17'000'000'000;
    CHECK(protocol::calc_excess_blob_gas(header, parent, c) == 0);
}

// 1e9 * e^(65536/1112826), about 1.060661 gwei
TEST_CASE("Chiado header blob gas price", "[chiado]") {
    BlockHeader header;
    header.timestamp = 1773653580;
    header.excess_blob_gas = 0;
    CHECK(header.blob_gas_price(kChiadoConfig) == 1'000'000'000);
    header.excess_blob_gas = 65536;
    const auto price{*header.blob_gas_price(kChiadoConfig)};
    CHECK(price > 1'060'600'000);
    CHECK(price < 1'060'700'000);
}

TEST_CASE("Gnosis is a known chain", "[gnosis]") {
    CHECK(*kKnownChainNameToId.find("gnosis") == 100);
    REQUIRE(kKnownChainConfigs.find(100) != nullptr);
    CHECK(*kKnownChainConfigs.find(100) == &kGnosisConfig);
    CHECK(test::kNetworkConfig.at("gnosis") == kGnosisConfig);
    CHECK(kGnosisConfig.chain_id == 100);
    CHECK(kGnosisConfig.valid_pre_merge_config());
    CHECK(kGnosisConfig.genesis_hash ==
          0x4f1dd23188aab3a76b463e4af801b52b1248ef073c648cbdc4c9333d3da79756_bytes32);
    CHECK(kGnosisConfig != kChiadoConfig);
}

TEST_CASE("Gnosis revisions at the fork boundaries", "[gnosis]") {
    const ChainConfig& c{kGnosisConfig};
    CHECK(c.revision(1'604'399, 0) == EVMC_BYZANTIUM);
    CHECK(c.revision(1'604'400, 0) == EVMC_PETERSBURG);
    CHECK(c.revision(2'508'800, 0) == EVMC_PETERSBURG);
    CHECK(c.revision(7'298'029, 0) == EVMC_PETERSBURG);
    CHECK(c.revision(7'298'030, 0) == EVMC_ISTANBUL);
    CHECK(c.revision(16'101'499, 0) == EVMC_ISTANBUL);
    CHECK(c.revision(16'101'500, 0) == EVMC_BERLIN);
    CHECK(c.revision(19'039'999, 0) == EVMC_BERLIN);
    CHECK(c.revision(19'040'000, 0) == EVMC_LONDON);
    CHECK(c.revision(25'349'537, 1690889659) == EVMC_LONDON);
    CHECK(c.revision(25'349'537, 1690889660) == EVMC_SHANGHAI);
    CHECK(c.revision(25'349'537, 1710181819) == EVMC_SHANGHAI);
    CHECK(c.revision(25'349'537, 1710181820) == EVMC_CANCUN);
    CHECK(c.revision(25'349'537, 1746021819) == EVMC_CANCUN);
    CHECK(c.revision(25'349'537, 1746021820) == EVMC_PRAGUE);
    CHECK(c.revision(25'349'537, 1776168379) == EVMC_PRAGUE);
    CHECK(c.revision(25'349'537, 1776168380) == EVMC_OSAKA);
    CHECK(c.revision(25'349'537, 4'000'000'000) == EVMC_OSAKA);
}

TEST_CASE("Gnosis blob parameters and price", "[gnosis]") {
    const ChainConfig& c{kGnosisConfig};
    for (const uint64_t t : {1710181820ULL, 1746021820ULL, 1776168380ULL, 4'000'000'000ULL}) {
        const BlobParams p{c.blob_params(t)};
        CHECK(p.target == 1);
        CHECK(p.max == 2);
        CHECK(p.base_fee_update_fraction == 1112826);
        CHECK(p.min_blob_gas_price == 1'000'000'000);
    }
    CHECK(c.blob_params(1710181819).max == 0);
    CHECK(calc_blob_gas_price(0, c.blob_params(1776168380)) == 1'000'000'000);
    const auto e_gwei{calc_blob_gas_price(1112826, c.blob_params(1776168380))};
    CHECK(e_gwei > 2'718'000'000);
    CHECK(e_gwei < 2'719'000'000);
}

TEST_CASE("Gnosis mainnet contracts", "[gnosis]") {
    const ChainConfig& c{kGnosisConfig};
    CHECK(c.deposit_contract == 0x0B98057eA310F4d31F2a452B414647007d1645d9_address);
    REQUIRE(c.gnosis.has_value());
    CHECK(c.gnosis->block_reward_contract == 0x481c034c6d9441db23ea48de68bcae812c5d39ba_address);
    CHECK(c.gnosis->withdrawal_contract == 0x0B98057eA310F4d31F2a452B414647007d1645d9_address);
    REQUIRE(c.burnt_contract.size() == 1);
    CHECK(c.burnt_contract.find(0) == nullptr);
    CHECK(c.burnt_contract.find(19'039'999) == nullptr);
    REQUIRE(c.burnt_contract.find(19'040'000) != nullptr);
    CHECK(*c.burnt_contract.find(19'040'000) == 0x6BBe78ee9e474842Dbd4AB4987b3CeFE88426A92_address);
}

#ifdef Z6M_EEZ
namespace {
nlohmann::json eez_config_json() {
    return nlohmann::json::parse(R"({
        "chainId": 6290,
        "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "byzantiumBlock": 0,
        "constantinopleBlock": 0, "petersburgBlock": 0, "istanbulBlock": 0, "berlinBlock": 0,
        "londonBlock": 0, "mergeNetsplitBlock": 0, "terminalTotalDifficulty": 0,
        "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 0, "osakaTime": 0,
        "feeCollector": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
    })");
}
}  // namespace

TEST_CASE("Rollup0 config: dev chain id selects the rules and reads the fee collector", "[eez]") {
    const auto config{ChainConfig::from_json(eez_config_json())};
    REQUIRE(config.has_value());
    REQUIRE(config->eez.has_value());
    CHECK(config->eez->fee_collector == 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266_address);
    CHECK(config->revision(1, 1) == EVMC_OSAKA);
    CHECK_FALSE(config->gnosis.has_value());
    CHECK(dynamic_cast<protocol::EezRuleSet*>(protocol::rule_set_factory(*config).get()) != nullptr);
}

TEST_CASE("Rollup0 config: an absent fee collector burns the base fee", "[eez]") {
    auto json = eez_config_json();
    json.erase("feeCollector");
    const auto config{ChainConfig::from_json(json)};
    REQUIRE(config.has_value());
    REQUIRE(config->eez.has_value());
    CHECK_FALSE(config->eez->fee_collector.has_value());
}

TEST_CASE("Rollup0 config: other chain ids opt in with eez true", "[eez]") {
    auto json = eez_config_json();
    json["chainId"] = 777;
    json["eez"] = true;
    const auto config{ChainConfig::from_json(json)};
    REQUIRE(config.has_value());
    CHECK(config->eez.has_value());

    json.erase("eez");
    CHECK_FALSE(ChainConfig::from_json(json).has_value());  // feeCollector without the rules
    json.erase("feeCollector");
    const auto plain{ChainConfig::from_json(json)};
    REQUIRE(plain.has_value());
    CHECK_FALSE(plain->eez.has_value());

    json = eez_config_json();
    json["eez"] = false;
    json.erase("feeCollector");
    const auto off{ChainConfig::from_json(json)};
    REQUIRE(off.has_value());
    CHECK_FALSE(off->eez.has_value());
}

TEST_CASE("Rollup0 config: Amsterdam and later forks are rejected", "[eez]") {
    auto json = eez_config_json();
    json["amsterdamTime"] = 0;
    CHECK_FALSE(ChainConfig::from_json(json).has_value());
    json.erase("amsterdamTime");
    json["bogotaTime"] = 0;
    CHECK_FALSE(ChainConfig::from_json(json).has_value());
}

TEST_CASE("Rollup0 config: malformed fee collector is rejected", "[eez]") {
    auto json = eez_config_json();
    json["feeCollector"] = "0x1234";
    CHECK_FALSE(ChainConfig::from_json(json).has_value());
    json["feeCollector"] = 5;
    CHECK_FALSE(ChainConfig::from_json(json).has_value());
}

TEST_CASE("Rollup0 config: JSON round trip", "[eez]") {
    const auto config{ChainConfig::from_json(eez_config_json())};
    REQUIRE(config.has_value());
    const auto again{ChainConfig::from_json(config->to_json())};
    REQUIRE(again.has_value());
    CHECK(again->eez == config->eez);
}
#endif

}  // namespace silkworm
