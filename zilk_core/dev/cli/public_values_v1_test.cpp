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

}  // namespace

int main() {
    std::ifstream f(Z6M_PUBLIC_VALUES_VECTOR);
    check(f.good(), "vector file opens");
    const auto doc = nlohmann::json::parse(f, nullptr, false);
    check(!doc.is_discarded(), "vector file parses");
    if (g_failures) return g_failures;

    uint8_t got[public_values_v1::kSize];
    for (const auto& leaf : doc["leaves"]) {
        const auto& fl = leaf["fields"];
        uint8_t want[public_values_v1::kSize];
        check(hex_to_bytes(leaf["stream_hex"], want, sizeof(want)), "stream_hex is 256 bytes");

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
        check(std::memcmp(got, want, sizeof(got)) == 0, "leaf stream equals the vector");
#ifdef Z6M_ROLLUP
        const uint64_t baked = silkworm::test::kNetworkConfig.at(Z6M_CHAIN).chain_id;
        check(baked == 10200 && r.chain_id == baked && got[4] == 0xD8 && got[5] == 0x27, "baked chainId 10200 in the stream");
#endif
    }

    StateTransition::Result r;
    std::memset(got, 0xAA, sizeof(got));
    public_values_v1::pack(r, got);
    uint8_t zero[public_values_v1::kSize] = {};
    check(std::memcmp(got, zero, sizeof(got)) == 0, "failed result packs to zeros");

    return g_failures;
}
