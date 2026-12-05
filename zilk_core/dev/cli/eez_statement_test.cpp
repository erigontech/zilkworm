// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ guest statement against captured windows and the Rust codec.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string_view>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/protocol/eez.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/dev/eez/eez_envelope.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>

#ifndef Z6M_EEZ
int main() { return 77; }
#else

using namespace zilkworm::eez;
using nlohmann::json;

namespace {

int g_fail = 0;
const std::string kDir = std::string{EEZ_TESTDATA_DIR};

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";       \
            ++g_fail;                                                      \
        }                                                                  \
    } while (0)

std::string slurp(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string trim(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

Buf hex(const std::string& s) {
    const auto b = silkworm::from_hex(s);
    return b ? Buf(b->begin(), b->end()) : Buf{};
}

Hash hash_hex(const std::string& s) {
    const Buf b = hex(s);
    Hash h{};
    if (b.size() == 32) std::memcpy(h.bytes, b.data(), 32);
    return h;
}

std::string hx(const Hash& h) { return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32}); }

bool contains(const Buf& hay, const Buf& needle) {
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

std::vector<uint8_t> window_rules_record(const json& cfg_json) {
    const auto cfg = silkworm::ChainConfig::from_json(cfg_json);
    std::vector<uint8_t> r(kRulesSize, 0);
    auto put = [&](size_t off, uint64_t v) {
        for (size_t i = 0; i < 8; ++i) r[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    put(0, cfg->chain_id);
    put(8, *cfg->shanghai_time);
    put(16, *cfg->cancun_time);
    put(24, *cfg->prague_time);
    put(32, *cfg->osaka_time);
    std::memcpy(r.data() + 61, silkworm::protocol::eez::kSystemAddress.bytes, 20);
    std::memcpy(r.data() + 81, silkworm::protocol::eez::kL2Address.bytes, 20);
    put(101, 2);
    put(109, 30'000'000);
    return r;
}

void test_conformance_and_da() {
    const json oracle = json::parse(slurp(kDir + "/window84/oracle.json"));
    const Hash a = hash_hex(oracle["window_pre_block_hash"]);
    const Hash t = hash_hex(oracle["window_post_block_hash"]);

    Window w;
    for (uint64_t n = 79; n <= 84; ++n) {
        const Buf raw = hex(trim(slurp(kDir + "/window84/block-" + std::to_string(n) + ".rlp.hex")));
        silkworm::ByteView view{raw.data(), raw.size()};
        silkworm::Block block;
        CHECK(silkworm::rlp::decode(view, block).has_value());
        CHECK(block.header.number == n);
        CHECK(w.add_block(block, {}));
        if (n == 79) CHECK(block.header.parent_hash == a);
        if (n == 84) CHECK(block.header.hash() == t);
    }
    CHECK(w.terminal_empty());
    const Buf da = w.call_data(1);
    CHECK(da == hex("0002010000000000000" "01f0006000000000000060000000000000000000000000000000000000000" "0600"));
    CHECK(da.size() == 42);

    const Buf postbatch = hex(trim(slurp(kDir + "/window84/postbatch.hex")));
    CHECK(!postbatch.empty());
    CHECK(contains(postbatch, da));
    const Buf entry = abi::encode(anchor_entry(1, a, t));
    CHECK(entry.size() == 544);
    CHECK(contains(postbatch, Buf(entry.begin() + 32, entry.end())));
    const Hash rolling = anchor_rolling_hash(1, a);
    CHECK(contains(postbatch, Buf(rolling.bytes, rolling.bytes + 32)));
    CHECK(hx(rolling).rfind("0x98e7c53d", 0) == 0);
    CHECK(hx(rolling).substr(hx(rolling).size() - 4) == "8c99");

    // The attester word is a raw vkey: the conformance digest is the statement with it.
    const Hash raw_vkey = hash_hex(oracle["proof_system_vkey"]);
    const Hash digest = public_inputs_raw_vkey(1, raw_vkey, a, t, da);
    CHECK(hx(digest) == oracle["public_inputs_hash"].get<std::string>());
    CHECK(hx(digest) == "0x2ee766ebdec75979f9e421fafb93f1da3fc3fa74e0a0a62fbebb20d1866541d9");

    const auto cfg_json = json::parse(slurp(kDir + "/window84/chain-config.json"));
    const auto record = window_rules_record(cfg_json);
    const Hash rules_hash = keccak(record);
    const evmc::address registry = [&] {
        const Buf b = hex(oracle["eez_address"]);
        evmc::address r{};
        std::memcpy(r.bytes, b.data(), 20);
        return r;
    }();
    const Hash vkey = derive_vkey(7331, registry, rules_hash);
    const Hash p = public_inputs(1, vkey, a, t, da);
    std::cout << "domain " << hx(domain_tag()) << "\nrules_hash " << hx(rules_hash) << "\nvkey " << hx(vkey)
              << "\nP_window84 " << hx(p) << "\n";
    CHECK(p != digest);

    const auto rules = parse_rules(record);
    CHECK(rules.has_value());
    auto expected_cfg = silkworm::ChainConfig::from_json(cfg_json).value();
    expected_cfg.eez->l2_block_time_secs = 2;
    expected_cfg.eez->l2_gas_limit = 30'000'000;
    CHECK(expected_cfg == chain_config(*rules));
}

void test_da_vectors() {
    std::istringstream in(slurp(kDir + "/da_vectors.txt"));
    std::string name, hexa;
    uint64_t rid;
    int seen = 0;
    const Buf big_tx(130, 9);
    const Buf tx200(200, 5);
    while (in >> name >> rid >> hexa) {
        Window w;
        auto bn = [](uint8_t b) {
            evmc::address a{};
            std::memset(a.bytes, b, 20);
            return a;
        };
        const evmc::address zero{};
        auto V = [](const Buf& b) { return silkworm::ByteView{b.data(), b.size()}; };
        const Buf t1{1, 2, 3}, t2{4}, t3{5, 5, 5};
        const Buf x{'x'}, xy{'x', 'y'}, e32(32, 7);
        if (name == "empty6" || name == "empty3") {
            for (int i = 0; i < (name == "empty6" ? 6 : 3); ++i) CHECK(w.add_da(zero, {}, {}));
        } else if (name == "txs") {
            const silkworm::ByteView b1[] = {V(t1), V(t2)};
            const silkworm::ByteView b3[] = {V(tx200)};
            CHECK(w.add_da(bn(0xaa), V(x), b1));
            CHECK(w.add_da(bn(0xaa), V(x), {}));
            CHECK(w.add_da(bn(0xbb), V(xy), b3));
            CHECK(w.add_da(bn(0xbb), {}, {}));
        } else if (name == "bigrun") {
            for (int i = 0; i < 130; ++i) {
                const silkworm::ByteView one[] = {V(big_tx)};
                CHECK(w.add_da(bn(1), V(e32), i == 5 ? std::span<const silkworm::ByteView>{one} : std::span<const silkworm::ByteView>{}));
            }
        } else {
            CHECK(false);
            continue;
        }
        const Buf got = w.call_data(rid);
        CHECK(silkworm::to_hex(silkworm::ByteView{got.data(), got.size()}) == hexa);
        ++seen;
    }
    CHECK(seen == 4);

    Window w;
    const Buf long_extra(33, 1);
    CHECK(!w.add_da(evmc::address{}, silkworm::ByteView{long_extra.data(), long_extra.size()}, {}));
}

void test_uvarint() {
    Buf o;
    put_uvarint(o, 0);
    put_uvarint(o, 127);
    put_uvarint(o, 128);
    put_uvarint(o, 300);
    put_uvarint(o, 0xffffffffu);
    CHECK(o == hex("007f8001ac02ffffffff0f"));
}

void test_real_transactions_and_checks() {
    Window w;
    std::vector<Buf> raws;  // the window's transactions are views into these and the blocks
    std::vector<silkworm::Block> blocks;
    raws.reserve(5);
    blocks.reserve(5);
    for (uint64_t n = 626; n <= 630; ++n) {
        const Buf& raw = raws.emplace_back(hex(trim(slurp(kDir + "/outbound630/block-" + std::to_string(n) + ".rlp.hex"))));
        silkworm::ByteView view{raw.data(), raw.size()};
        silkworm::Block& block = blocks.emplace_back();
        CHECK(silkworm::rlp::decode(view, block).has_value());
        CHECK(block.transactions.size() == (n == 630 ? 5u : 0u));
        CHECK(w.add_block(block, {}));
        CHECK(w.terminal_empty() == (n != 630));
    }
    const Buf da = w.call_data(1);
    const Buf want = hex(trim(slurp(kDir + "/outbound630/da_rust.hex")));
    CHECK(!want.empty() && da == want);

    const Buf raw13 = hex(trim(slurp(kDir + "/window84/block-84.rlp.hex")));
    silkworm::ByteView view{raw13.data(), raw13.size()};
    silkworm::Block empty;
    CHECK(silkworm::rlp::decode(view, empty).has_value());

    auto receipts_with = [](const evmc::address& emitter, const Hash& topic0) {
        silkworm::Receipt r;
        silkworm::Log log;
        log.address = emitter;
        log.topics.push_back(topic0);
        r.logs.push_back(log);
        return std::vector<silkworm::Receipt>{r};
    };
    auto text_hash = [](std::string_view t) {
        return keccak(std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(t.data()), t.size()});
    };
    const Hash outbound = text_hash("CrossChainCallExecuted(bytes32,address,address,bytes,uint256,uint64)");
    const Hash other = text_hash("Transfer(address)");
    const evmc::address l2 = silkworm::protocol::eez::kL2Address;
    const evmc::address elsewhere{};
    {
        Window x;
        CHECK(!x.add_block(empty, receipts_with(l2, outbound)));
    }
    {
        Window x;
        CHECK(x.add_block(empty, receipts_with(l2, other)));
    }
    {
        Window x;
        CHECK(x.add_block(empty, receipts_with(elsewhere, outbound)));
    }
    {
        silkworm::Block system = empty;
        silkworm::Transaction txn;
        txn.type = silkworm::TransactionType::kEezSystem;
        system.transactions.push_back(txn);
        Window x;
        CHECK(!x.add_block(system, {}));
    }
    {
        silkworm::Block long_extra = empty;
        long_extra.header.extra_data = silkworm::Bytes(33, 1);
        Window x;
        CHECK(!x.add_block(long_extra, {}));
    }
    std::cout << "outbound_topic " << hx(outbound) << "\n";
}

void test_envelope() {
    const auto cfg_json = json::parse(slurp(kDir + "/window84/chain-config.json"));
    const auto record = window_rules_record(cfg_json);
    CHECK(parse_rules(record).has_value());

    auto mutated = [&](size_t off, uint8_t v) {
        auto r = record;
        r[off] = v;
        return parse_rules(r).has_value();
    };
    CHECK(!mutated(40, 2));
    CHECK(!mutated(41, 1));  // fee collector bytes without the flag
    CHECK(!mutated(61, 0));  // system address
    CHECK(!mutated(81 + 19, 8));  // eezl2 address
    CHECK(!mutated(101, 0));  // block time
    CHECK(mutated(101, 1));
    CHECK(!mutated(117, 1));  // reserved
    CHECK(!mutated(127, 1));
    auto zero_gas = record;
    std::fill(zero_gas.begin() + 109, zero_gas.begin() + 117, 0);
    CHECK(!parse_rules(zero_gas).has_value());
    auto zero_chain = record;
    std::fill(zero_chain.begin(), zero_chain.begin() + 8, 0);
    CHECK(!parse_rules(zero_chain).has_value());
    CHECK(!parse_rules(std::span<const uint8_t>{record.data(), 127}).has_value());

    std::vector<uint8_t> env(kEnvelopeFixedSize + 16, 0);
    std::memcpy(env.data(), "EEZ1", 4);
    env[4] = 1;
    env[8] = 9;
    env[16] = 0x23;
    env[17] = 0x1c;
    env[24] = 0xab;
    env[44] = 128;
    std::memcpy(env.data() + kEnvelopeHeaderSize, record.data(), kRulesSize);
    const auto parsed = parse_envelope(env);
    CHECK(parsed.has_value());
    CHECK(parsed && parsed->rollup_id == 9 && parsed->l1_chain_id == 7203 && parsed->registry.bytes[0] == 0xab);
    CHECK(parsed && parsed->mfbd.size() == 16 && parsed->mfbd.data() == env.data() + kEnvelopeFixedSize);

    auto bad = [&](auto edit) {
        auto e = env;
        edit(e);
        return parse_envelope(e).has_value();
    };
    CHECK(!bad([](auto& e) { e[0] = 'X'; }));
    CHECK(!bad([](auto& e) { e[4] = 2; }));
    CHECK(!bad([](auto& e) { e[8] = 0; }));
    CHECK(!bad([](auto& e) { e[44] = 127; }));
    CHECK(!bad([](auto& e) { e.resize(kEnvelopeFixedSize - 1); }));
    CHECK(bad([](auto& e) { e.resize(kEnvelopeFixedSize); }));
}

void test_block_rules() {
    using silkworm::ValidationResult;
    namespace eez = silkworm::protocol::eez;
    silkworm::Block block;
    block.header.requests_hash = eez::kEmptyRequestsHash;
    CHECK(eez::check_block(block, EVMC_PRAGUE) == ValidationResult::kOk);
    block.header.requests_hash = evmc::bytes32{};
    CHECK(eez::check_block(block, EVMC_PRAGUE) == ValidationResult::kRequestsRootMismatch);
    block.header.requests_hash = eez::kEmptyRequestsHash;
    block.header.requests_hash->bytes[31] ^= 1;
    CHECK(eez::check_block(block, EVMC_OSAKA) == ValidationResult::kRequestsRootMismatch);
    block.header.requests_hash.reset();
    CHECK(eez::check_block(block, EVMC_PRAGUE) == ValidationResult::kRequestsRootMismatch);
    CHECK(eez::check_block(block, EVMC_CANCUN) == ValidationResult::kOk);

    silkworm::EezRules rules;
    rules.l2_block_time_secs = 2;
    rules.l2_gas_limit = 30'000'000;
    silkworm::BlockHeader parent;
    parent.timestamp = 100;
    silkworm::BlockHeader header;
    header.timestamp = 102;
    header.gas_limit = 30'000'000;
    CHECK(eez::check_header(header, parent, rules) == ValidationResult::kOk);
    header.timestamp = 103;
    CHECK(eez::check_header(header, parent, rules) == ValidationResult::kInvalidTimestamp);
    header.timestamp = 102;
    header.prev_randao.bytes[31] = 1;
    CHECK(eez::check_header(header, parent, rules) == ValidationResult::kEezPrevRandao);
    header.prev_randao = {};
    header.gas_limit = 30'000'001;
    CHECK(eez::check_header(header, parent, rules) == ValidationResult::kInvalidGasLimit);
    CHECK(eez::check_header(header, parent, silkworm::EezRules{}) == ValidationResult::kOk);
}

}  // namespace

int main() {
    test_block_rules();
    test_uvarint();
    test_da_vectors();
    test_conformance_and_da();
    test_real_transactions_and_checks();
    test_envelope();
    std::cout << (g_fail == 0 ? "PASS" : "FAIL") << " failures=" << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}

#endif
