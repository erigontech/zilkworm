// Copyright 2026 The Zilkworm Authors (modifications)
// SPDX-License-Identifier: Apache-2.0

#include "config.hpp"

#include <optional>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

namespace silkworm {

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

}  // namespace silkworm