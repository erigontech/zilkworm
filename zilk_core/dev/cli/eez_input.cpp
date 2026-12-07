// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Builds an EEZ1 guest input from a signer window (docs/rollup/eez_guest.md).

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <utility>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>
#include <zilk_core/dev/witness_converter.hpp>
#include <rollup/driver/guest_input.hpp>

#ifndef Z6M_EEZ
int main() {
    std::cerr << "eez_input: built without Z6M_EEZ\n";
    return 1;
}
#else

namespace fs = std::filesystem;
using nlohmann::json;

namespace {

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool is_hex_text(const std::string& s) {
    if (s.empty()) return false;
    size_t i = s.rfind("0x", 0) == 0 ? 2 : 0;
    for (; i < s.size(); ++i) {
        if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
    }
    return true;
}

std::string trim(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

void put_u64(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>(v >> (8 * i)));
}

std::string rules_record(const silkworm::ChainConfig& cfg, uint64_t block_time, uint64_t gas_limit) {
    std::string r;
    put_u64(r, cfg.chain_id);
    put_u64(r, *cfg.shanghai_time);
    put_u64(r, *cfg.cancun_time);
    put_u64(r, *cfg.prague_time);
    put_u64(r, *cfg.osaka_time);
    const bool has_fee = cfg.eez->fee_collector.has_value();
    r.push_back(static_cast<char>(has_fee ? 1 : 0));
    const evmc::address fee = has_fee ? *cfg.eez->fee_collector : evmc::address{};
    r.append(reinterpret_cast<const char*>(fee.bytes), 20);
    const evmc::address sys = silkworm::protocol::eez::kSystemAddress;
    const evmc::address l2 = silkworm::protocol::eez::kL2Address;
    r.append(reinterpret_cast<const char*>(sys.bytes), 20);
    r.append(reinterpret_cast<const char*>(l2.bytes), 20);
    put_u64(r, block_time);
    put_u64(r, gas_limit);
    r.resize(zilkworm::eez::kRulesSize, '\0');
    return r;
}

int fail(const std::string& why) {
    std::cerr << "eez_input: " << why << "\n";
    return 1;
}

}  // namespace

int main(int argc, char** argv) {
    std::map<std::string, std::string> opt;
    std::vector<std::string> pairs;
    bool zisk_frame = false;
    bool force_eez = false;
    bool print_vkey = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--zisk-frame") zisk_frame = true;
        else if (a == "--print-vkey") print_vkey = true;
        else if (a == "--force-eez") force_eez = true;
        else if (a == "--pair" && i + 1 < argc) pairs.emplace_back(argv[++i]);
        else if (a.rfind("--", 0) == 0 && i + 1 < argc) opt[a.substr(2)] = argv[++i];
        else return fail("bad argument " + a);
    }
    for (const char* need : {"fixture", "rollup-id", "l1-chain-id", "registry"}) {
        if (!opt.count(need)) return fail(std::string{"missing --"} + need);
    }
    const fs::path dir = opt["fixture"];

    json cfg_json = json::parse(slurp(opt.count("chain-config") ? fs::path{opt["chain-config"]} : dir / "chain-config.json"),
                                nullptr, false);
    if (force_eez && cfg_json.is_object()) cfg_json["eez"] = true;
    const auto cfg = silkworm::ChainConfig::from_json(cfg_json);
    if (!cfg || !cfg->eez) return fail("chain-config.json is not an EEZ chain config");
    if (!cfg->shanghai_time || !cfg->cancun_time || !cfg->prague_time || !cfg->osaka_time)
        return fail("chain config lacks a fork time");
    uint64_t block_time = cfg->eez->l2_block_time_secs.value_or(0);
    uint64_t gas_limit = cfg->eez->l2_gas_limit.value_or(30'000'000);
    if (opt.count("l2-block-time")) block_time = std::stoull(opt["l2-block-time"]);
    if (opt.count("l2-gas-limit")) gas_limit = std::stoull(opt["l2-gas-limit"]);
    if (block_time == 0 || gas_limit == 0) return fail("block time unset: pass --l2-block-time or l2BlockTimeSecs in the chain config");
    const std::string record = rules_record(*cfg, block_time, gas_limit);
    const auto rules = zilkworm::eez::parse_rules(
        std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(record.data()), record.size()});
    if (!rules) return fail("rules record rejected");

    const auto registry_bytes = silkworm::from_hex(opt["registry"]);
    if (!registry_bytes || registry_bytes->size() != 20) return fail("registry is not an address");
    evmc::address registry;
    std::memcpy(registry.bytes, registry_bytes->data(), 20);
    const uint64_t rollup_id = std::stoull(opt["rollup-id"]);
    const uint64_t l1_chain_id = std::stoull(opt["l1-chain-id"]);

    const zilkworm::eez::Hash rules_hash = zilkworm::eez::keccak(
        std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(record.data()), record.size()});
    const zilkworm::eez::Hash vkey = zilkworm::eez::derive_vkey(l1_chain_id, registry, rules_hash);
    if (print_vkey) {
        std::cout << "rules_hash 0x" << silkworm::to_hex(silkworm::ByteView{rules_hash.bytes, 32}) << "\n"
                  << "vkey 0x" << silkworm::to_hex(silkworm::ByteView{vkey.bytes, 32}) << "\n";
        if (!opt.count("out")) return 0;
    }

    std::vector<std::pair<fs::path, fs::path>> sources;
    for (const std::string& pr : pairs) {
        const size_t colon = pr.find(':');
        if (colon == std::string::npos) return fail("--pair wants BLOCK:WITNESS");
        sources.emplace_back(pr.substr(0, colon), pr.substr(colon + 1));
    }
    if (pairs.empty()) {
        std::vector<uint64_t> numbers;
        if (opt.count("blocks")) {
            std::stringstream list{opt["blocks"]};
            for (std::string item; std::getline(list, item, ',');) numbers.push_back(std::stoull(item));
        } else {
            for (const auto& e : fs::directory_iterator(dir)) {
                const std::string name = e.path().filename().string();
                if (name.rfind("block-", 0) == 0 && name.size() > 14 && name.substr(name.size() - 8) == ".rlp.hex")
                    numbers.push_back(std::stoull(name.substr(6, name.size() - 14)));
            }
            std::sort(numbers.begin(), numbers.end());
        }
        const uint64_t from = opt.count("from") ? std::stoull(opt["from"]) : 0;
        const uint64_t to = opt.count("to") ? std::stoull(opt["to"]) : UINT64_MAX;
        for (const uint64_t n : numbers) {
            if (n < from || n > to) continue;
            sources.emplace_back(dir / ("block-" + std::to_string(n) + ".rlp.hex"),
                                 dir / ("witness-" + std::to_string(n) + ".json"));
        }
    }

    std::vector<std::string> files;
    evmc::bytes32 first_parent{}, last_hash{};
    zilkworm::eez::Window window;
    std::vector<std::string> raw_blocks;
    raw_blocks.reserve(sources.size());
    for (const auto& [block_path, witness_path] : sources) {
        std::string raw = slurp(block_path);
        if (is_hex_text(trim(raw))) {
            raw = trim(raw);
            if (raw.rfind("0x", 0) != 0) raw = "0x" + raw;
        } else {
            raw = "0x" + silkworm::to_hex(silkworm::ByteView{reinterpret_cast<const uint8_t*>(raw.data()), raw.size()});
        }
        if (opt.count("raw-vkey")) {
            const auto bytes = silkworm::from_hex(raw);
            if (!bytes) return fail("block is not hex");
            const std::string& kept = raw_blocks.emplace_back(reinterpret_cast<const char*>(bytes->data()), bytes->size());
            silkworm::ByteView view{reinterpret_cast<const uint8_t*>(kept.data()), kept.size()};
            silkworm::Block block;
            if (!silkworm::rlp::decode(view, block).has_value() || !view.empty()) return fail("block RLP rejected");
            if (!window.add_block(block, {})) return fail("block rejected by window");
            if (files.empty()) first_parent = block.header.parent_hash;
            last_hash = block.header.hash();
        }
        json w = json::parse(slurp(witness_path), nullptr, false);
        if (w.is_discarded()) return fail("witness " + witness_path.string() + " is not JSON");
        w["block"] = raw;
        w["fork"] = std::string{zilkworm::eez::kNetworkName};
        for (const char* k : {"headers", "state", "codes", "keys"}) {
            if (!w.contains(k)) w[k] = json::array();
        }
        const std::string text = w.dump();
        uint8_t* data = nullptr;
        size_t len = 0;
        char* err = nullptr;
        if (z6m_json_witness_to_mfbd(reinterpret_cast<const uint8_t*>(text.data()), text.size(), &data, &len, &err) != 0) {
            const std::string why = err != nullptr ? err : "unknown";
            z6m_mfbd_free(err);
            return fail(block_path.string() + ": " + why);
        }
        files.emplace_back(reinterpret_cast<const char*>(data), len);
        z6m_mfbd_free(data);
    }
    if (files.empty()) return fail("no block in range");
    const auto chain = zilk::rollup::frame_mfbd_chain(files);
    if (!chain) return fail(chain.error());

    std::string env = "EEZ1";
    env.append("\x01\0\0\0", 4);
    put_u64(env, rollup_id);
    put_u64(env, l1_chain_id);
    env.append(reinterpret_cast<const char*>(registry.bytes), 20);
    env.append("\x80\0\0\0", 4);
    env += record;
    env += *chain;
    if (zisk_frame) env = zilk::rollup::frame_zisk_input(env);

    if (opt.count("raw-vkey")) {
        // Native path of the conformance digest: raw vkey word, not the derived one.
        const auto word = silkworm::from_hex(opt["raw-vkey"]);
        if (!word || word->size() != 32) return fail("--raw-vkey wants 32 bytes");
        if (!window.terminal_empty()) return fail("terminal block is not empty");
        zilkworm::eez::Hash v{}, a{}, t{};
        std::memcpy(v.bytes, word->data(), 32);
        std::memcpy(a.bytes, first_parent.bytes, 32);
        std::memcpy(t.bytes, last_hash.bytes, 32);
        const zilkworm::eez::Buf da = window.call_data(rollup_id);
        const auto d = zilkworm::eez::public_inputs_raw_vkey(rollup_id, v, a, t, da);
        std::cout << "raw_digest 0x" << silkworm::to_hex(silkworm::ByteView{d.bytes, 32}) << "\n";
    }

    if (opt.count("out")) {
        std::ofstream out(opt["out"], std::ios::binary | std::ios::trunc);
        out.write(env.data(), static_cast<std::streamsize>(env.size()));
        if (!out) return fail("cannot write " + opt["out"]);
    }
    return 0;
}

#endif
