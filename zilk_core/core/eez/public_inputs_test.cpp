// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ publicInputsHash against vectors generated from the pinned EEZ.sol (core-protocol f1535a3).

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/eez/public_inputs.hpp>

namespace zilkworm::eez {
namespace {

using Json = nlohmann::json;

uint8_t nibble(char c) {
    if (c >= 'a') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A') return static_cast<uint8_t>(c - 'A' + 10);
    return static_cast<uint8_t>(c - '0');
}

Buf hex_bytes(const Json& j) {
    const std::string& s = j.get_ref<const std::string&>();
    Buf out;
    for (size_t i = 2; i + 1 < s.size(); i += 2) out.push_back(static_cast<uint8_t>(nibble(s[i]) << 4 | nibble(s[i + 1])));
    return out;
}

Hash hash_of(const Json& j) {
    const Buf b = hex_bytes(j);
    REQUIRE(b.size() == 32);
    Hash h;
    std::memcpy(h.bytes, b.data(), 32);
    return h;
}

evmc::address address_of(const Json& j) {
    const Buf b = hex_bytes(j);
    REQUIRE(b.size() == 20);
    evmc::address a;
    std::memcpy(a.bytes, b.data(), 20);
    return a;
}

uint64_t u64_of(const Json& j) { return std::stoull(j.get<std::string>()); }

intx::uint256 u256_of(const Json& j) { return intx::from_string<intx::uint256>(j.get<std::string>()); }

intx::uint256 i256_of(const Json& j) {
    const std::string s = j.get<std::string>();
    if (s[0] != '-') return intx::from_string<intx::uint256>(s);
    return intx::uint256{0} - intx::from_string<intx::uint256>(s.substr(1));
}

std::vector<Hash> hashes_of(const Json& j) {
    std::vector<Hash> v;
    for (const Json& x : j) v.push_back(hash_of(x));
    return v;
}

L2ToL1Call call_of(const Json& j) {
    return L2ToL1Call{
        static_cast<uint16_t>(u64_of(j["revert_next_n_calls"])), j["is_static"].get<bool>(), u64_of(j["gas"]),
        address_of(j["source_address"]), u64_of(j["source_rollup_id"]), address_of(j["target_address"]),
        u256_of(j["value"]), hex_bytes(j["data"])};
}

std::vector<L2ToL1Call> calls_of(const Json& j) {
    std::vector<L2ToL1Call> v;
    for (const Json& x : j) v.push_back(call_of(x));
    return v;
}

ExecutionEntry entry_of(const Json& j) {
    ExecutionEntry e{};
    for (const Json& u : j["rollup_updates"]) {
        e.rollup_updates.push_back(RollupUpdate{u64_of(u["rollup_id"]), i256_of(u["ether_delta"]),
                                                hash_of(u["current_root"]), hash_of(u["new_root"])});
    }
    e.proxy_entry_hash = hash_of(j["proxy_entry_hash"]);
    e.l2_to_l1_calls = calls_of(j["l2_to_l1_calls"]);
    for (const Json& x : j["expected_l1_to_l2_calls"]) {
        e.expected_l1_to_l2_calls.push_back(ExpectedL1ToL2Call{hash_of(x["expected_l1_to_l2_hash"]),
                                                               calls_of(x["l2_to_l1_calls"]),
                                                               hash_of(x["reverted_or_static_rolling_hash"]),
                                                               x["success"].get<bool>(), hex_bytes(x["return_data"])});
    }
    e.rolling_hash = hash_of(j["rolling_hash"]);
    e.destination_rollup_id = u64_of(j["destination_rollup_id"]);
    e.success = j["success"].get<bool>();
    e.return_data = hex_bytes(j["return_data"]);
    return e;
}

StaticExecutionEntry static_entry_of(const Json& j) {
    StaticExecutionEntry e{};
    for (const Json& r : j["expected_roots"]) {
        e.expected_roots.push_back(ExpectedRootPerRollup{u64_of(r["rollup_id"]), hash_of(r["root"])});
    }
    e.proxy_entry_hash = hash_of(j["proxy_entry_hash"]);
    e.l2_to_l1_calls = calls_of(j["l2_to_l1_calls"]);
    e.rolling_hash = hash_of(j["rolling_hash"]);
    e.destination_rollup_id = u64_of(j["destination_rollup_id"]);
    e.success = j["success"].get<bool>();
    e.return_data = hex_bytes(j["return_data"]);
    return e;
}

}  // namespace

TEST_CASE("EEZ publicInputsHash matches the Solidity vectors", "[eez][public_inputs]") {
    std::ifstream f(EEZ_PI_VECTORS_FILE);
    REQUIRE(f.good());
    const Json vectors = Json::parse(f);
    REQUIRE(vectors.size() >= 14);

    size_t pi_hashes = 0;
    for (const Json& v : vectors) {
        INFO(v["name"].get<std::string>());
        const Json& exp = v["expected"];

        std::vector<Hash> entry_hashes;
        for (const Json& e : v["entries"]) entry_hashes.push_back(entry_hash(entry_of(e)));
        CHECK(entry_hashes == hashes_of(exp["entry_hashes"]));

        std::vector<Hash> static_hashes;
        for (const Json& e : v["static_entries"]) static_hashes.push_back(static_entry_hash(static_entry_of(e)));
        CHECK(static_hashes == hashes_of(exp["static_entry_hashes"]));

        std::vector<Hash> custom_hashes;
        for (const Json& r : v["rollups"]) {
            custom_hashes.push_back(custom_data_hash(u64_of(r["rollup_id"]), hex_bytes(r["custom_data"])));
        }
        CHECK(custom_hashes == hashes_of(exp["custom_data_hashes"]));

        const std::vector<Hash> blob_hashes = hashes_of(v["blob_hashes"]);
        const Hash shared = shared_public_input(entry_hashes, static_hashes, blob_hashes, hex_bytes(v["call_data"]),
                                                custom_hashes, address_of(v["bound_sender"]));
        CHECK(shared == hash_of(exp["shared_public_input"]));

        const size_t num_ps = u64_of(v["num_proof_systems"]);
        REQUIRE(exp["public_inputs_hashes"].size() == num_ps);
        for (size_t k = 0; k < num_ps; ++k) {
            std::vector<RollupVkey> sel;
            for (const Json& r : v["rollups"]) {
                for (const Json& p : r["proof_systems"]) {
                    if (u64_of(p["ps_index"]) == k) sel.push_back(RollupVkey{u64_of(r["rollup_id"]), hash_of(p["vkey"])});
                }
            }
            const Hash acc = vkey_accumulator(sel);
            CHECK(public_inputs_hash(shared, acc) == hash_of(exp["public_inputs_hashes"][k]));
            ++pi_hashes;
        }
    }
    CHECK(pi_hashes >= 14);
}

TEST_CASE("EEZ ABI encoding of an empty entry has the expected size", "[eez][abi]") {
    ExecutionEntry e{};
    // offset, 8 head words, 3 empty arrays (1 word each), empty bytes (1 word)
    CHECK(abi::encode(e).size() == 32 * (1 + 8 + 3 + 1));
    StaticExecutionEntry s{};
    CHECK(abi::encode(s).size() == 32 * (1 + 7 + 2 + 1));
}

}  // namespace zilkworm::eez
