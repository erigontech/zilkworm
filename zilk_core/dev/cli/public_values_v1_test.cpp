// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

#include <nlohmann/json.hpp>

#include "../public_values_v1.hpp"
#ifdef Z6M_ROLLUP
#include <zilk_core/core/common/test_util.hpp>
#endif

using namespace silkworm::cmd::state_transition;

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
    if (ok) return;
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
}

bool hex_to_bytes(const std::string& hex, uint8_t* out, size_t n) {
    const size_t off = hex.rfind("0x", 0) == 0 ? 2 : 0;
    if (hex.size() != off + 2 * n) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned v = 0;
        if (std::sscanf(hex.c_str() + off + 2 * i, "%2x", &v) != 1) return false;
        out[i] = static_cast<uint8_t>(v);
    }
    return true;
}

void fill_hash(evmc::bytes32& dst, const std::string& hex) {
    check(hex_to_bytes(hex, dst.bytes, 32), "32-byte field parses");
}

void check_vectors(const char* path, [[maybe_unused]] const char* network, uint64_t chain_id) {
    std::ifstream f(path);
    check(f.good(), "vector file opens");
    const auto doc = nlohmann::json::parse(f, nullptr, false);
    check(!doc.is_discarded(), "vector file parses");
    if (g_failures) return;

    uint8_t got[public_values_v1::kSize];
    for (const auto& block_proof : doc["block_proofs"]) {
        const auto& fl = block_proof["fields"];
        uint8_t want[public_values_v1::kSize];
        check(hex_to_bytes(block_proof["stream_hex"], want, sizeof(want)), "stream_hex is 256 bytes");

        StateTransition::Result r;
        r.success = true;
        check(std::stoull(fl["schema"].get<std::string>()) == public_values_v1::kSchema, "schema constant");
        r.chain_id = std::stoull(fl["chain_id"].get<std::string>());
        r.parent_number = std::stoull(fl["anchor_number"].get<std::string>());
        fill_hash(r.parent_hash, fl["anchor_hash"]);
        fill_hash(r.pre_state_root, fl["anchor_state_root"]);
        r.block_number = std::stoull(fl["terminal_number"].get<std::string>());
        fill_hash(r.block_hash, fl["terminal_hash"]);
        fill_hash(r.post_state_root, fl["terminal_state_root"]);
        r.gas_used = 123456;

        std::memset(got, 0xAA, sizeof(got));
        public_values_v1::pack(r, got);
        check(std::memcmp(got, want, sizeof(got)) == 0, "block stream equals the vector");
        bool le = r.chain_id == chain_id;
        for (size_t i = 0; i < 8; ++i) le = le && got[4 + i] == ((chain_id >> (8 * i)) & 0xFF);
        check(le, "chainId of the vector set in the stream");
#ifdef Z6M_ROLLUP
        check(rollup_chain_config(network) != nullptr && rollup_chain_config(network)->chain_id == chain_id,
              "vector chain is the rollup config of its network");
#endif
    }
}

}  // namespace

int main() {
    check_vectors(Z6M_PUBLIC_VALUES_VECTOR, "chiado", 10200);
    check_vectors(Z6M_PUBLIC_VALUES_VECTOR_GNOSIS, "gnosis", 100);

    uint8_t got[public_values_v1::kSize];
    StateTransition::Result r;
    std::memset(got, 0xAA, sizeof(got));
    public_values_v1::pack(r, got);
    uint8_t zero[public_values_v1::kSize] = {};
    check(std::memcmp(got, zero, sizeof(got)) == 0, "failed result packs to zeros");

#ifdef Z6M_ROLLUP
    StateTransition::Result e;
    e.success = true;
    e.eez = true;
    e.chain_id = 6290;
    e.block_number = 84;
    for (size_t i = 0; i < 32; ++i) e.public_inputs_hash.bytes[i] = static_cast<uint8_t>(i + 1);
    std::memset(got, 0xAA, sizeof(got));
    public_values_v1::pack(e, got);
    uint8_t want[public_values_v1::kSize] = {0x31, 0x56, 0x5A, 0x45};
    std::memcpy(want + public_values_v1::kEezHashOffset, e.public_inputs_hash.bytes, 32);
    check(std::memcmp(got, want, sizeof(got)) == 0, "EEZ frame: schema, hash in slots 39..46, rest zero");
    e.success = false;
    public_values_v1::pack(e, got);
    check(std::memcmp(got, zero, sizeof(got)) == 0, "failed EEZ result packs to zeros");
#endif

    return g_failures;
}
