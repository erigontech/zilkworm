// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Replays the Rollup0 golden execution fixtures (eez-association/provers, testing/evm-golden) through
// ExecutionProcessor and checks every block's state root, receipts root, logs bloom, gas used and validity.
// The behaviour comes from each scenario's chain config alone. Usage: eez_golden [<dir with execution.json> | <file>]
// (EEZ_GOLDEN_DIR is read when no argument is given). Exit 0 all match, 1 mismatch, 77 no fixtures.

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include <magic_enum/magic_enum.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/chain/genesis.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>

#ifndef Z6M_EEZ
int main() {
    std::cout << "built without Z6M_EEZ\n";
    return 77;
}
#else

using namespace silkworm;
using nlohmann::json;
using ::zilkworm::DirectState;

namespace {

constexpr int kSkip = 77;

// Fixtures whose invalid block must be rejected for a specific reason, not merely rejected.
const std::map<std::string, ValidationResult> kInvalidReasons{
    {"native_mint_overflow_rejects_block", ValidationResult::kEezMintOverflow},
};

evmc::bytes32 bytes32_of(const std::string& hex) { return to_bytes32(from_hex(hex).value()); }

std::string name_of(ValidationResult r) { return std::string{magic_enum::enum_name(r)}; }

struct Outcome {
    bool ok{true};
    std::string why;
};

Outcome run_scenario(const json& sc) {
    Outcome out;
    const std::string name = sc["name"];
    const auto cfg = ChainConfig::from_json(sc["genesis"]["config"]);
    if (!cfg) return {false, "config-parse"};
    if (!cfg->eez) return {false, "config-is-not-eez"};

    std::vector<uint8_t> blob = read_genesis_allocation(sc["genesis"]["alloc"]);
    DirectState direct{std::span<uint8_t>{blob.data(), blob.size()}};
    if (!direct.sanitize()) return {false, "sanitize"};
    BlockHeader genesis;
    genesis.number = 0;
    genesis.timestamp = std::stoull(sc["genesis"]["timestamp"].get<std::string>(), nullptr, 16);
    direct.insert_header(genesis);
    const auto rule_set = protocol::rule_set_factory(*cfg);

    for (size_t i = 0; i < sc["blocks"].size(); ++i) {
        const auto& expected = sc["expected"][i];
        const std::string tag = " block" + std::to_string(i + 1) + ":";
        const bool want_invalid = expected["invalid"];

        const auto raw = from_hex(sc["blocks"][i].get<std::string>()).value();
        ByteView view{raw};
        Block block;
        if (!rlp::decode(view, block) || !view.empty()) {
            out.ok = false;
            out.why += tag + "rlp-decode-failed";
            return out;
        }
        block.header.receipts_root = bytes32_of(expected["receiptsRoot"]);
        block.header.gas_used = expected["gasUsed"];
        const auto bloom = from_hex(expected["logsBloom"].get<std::string>()).value();
        std::memcpy(block.header.logs_bloom.data(), bloom.data(), bloom.size());

        const evmc_revision rev = cfg->revision(block.header.number, block.header.timestamp);
        ValidationResult err = ValidationResult::kOk;
        for (const auto& txn : block.transactions) {
            err = protocol::pre_validate_transaction(txn, rev, cfg->chain_id, block.header.base_fee_per_gas,
                                                     block.header.blob_gas_price(*cfg), true);
            if (err != ValidationResult::kOk) break;
        }
        std::vector<Receipt> receipts;
        if (err == ValidationResult::kOk) {
            ExecutionProcessor processor{block, *rule_set, direct, *cfg};
            err = processor.execute_block(receipts);
        }

        if (want_invalid) {
            if (err == ValidationResult::kOk) {
                out.ok = false;
                out.why += tag + "accepted-but-expected-invalid";
                return out;
            }
            out.why += tag + "invalid(" + name_of(err) + ")";
            if (const auto it = kInvalidReasons.find(name); it != kInvalidReasons.end() && it->second != err) {
                out.ok = false;
                out.why += "-expected-" + name_of(it->second);
            }
            return out;
        }

        if (err != ValidationResult::kOk) {
            out.ok = false;
            out.why += tag + name_of(err);
            if (err == ValidationResult::kWrongBlockGas) {
                out.why += " cumulative=[";
                for (const auto& r : receipts) out.why += std::to_string(r.cumulative_gas_used) + ",";
                out.why += "] expected=" + std::to_string(block.header.gas_used);
            }
            return out;
        }
        const auto root = direct.state_root_hash();
        const auto want_root = bytes32_of(expected["stateRoot"]);
        if (!root || *root != want_root) {
            out.ok = false;
            out.why += tag + "state-root " + (root ? to_hex(*root) : "none") + " != " + to_hex(want_root);
            return out;
        }
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    std::string where = argc > 1 ? argv[1] : "";
    if (where.empty()) {
        if (const char* env = std::getenv("EEZ_GOLDEN_DIR")) where = env;
    }
    if (where.empty()) {
        std::cout << "eez_golden: no fixtures given (pass the directory or set EEZ_GOLDEN_DIR), skipping\n";
        return kSkip;
    }
    std::filesystem::path path{where};
    if (std::filesystem::is_directory(path)) path /= "execution.json";
    std::ifstream in{path};
    if (!in) {
        std::cout << "eez_golden: cannot read " << path << ", skipping\n";
        return kSkip;
    }
    const json fixtures = json::parse(in);

    int pass = 0;
    int fail = 0;
    for (const auto& scenario : fixtures["scenarios"]) {
        const Outcome o = run_scenario(scenario);
        std::cout << scenario["name"].get<std::string>() << (o.ok ? " PASS" : " FAIL") << o.why << "\n";
        (o.ok ? pass : fail)++;
    }
    std::cout << "pass=" << pass << " fail=" << fail << "\n";
    return fail != 0 || pass == 0 ? 1 : 0;
}

#endif
