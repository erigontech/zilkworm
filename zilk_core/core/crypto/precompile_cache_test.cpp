// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <evmone/test/state/precompiles.hpp>
#include <zilk_core/core/crypto/precompile_cache.hpp>

namespace pcache = silkworm::precompile_cache;

namespace {

struct Call {
    evmc_status_code status;
    int64_t gas_left;
    std::vector<uint8_t> out;
};

// EIP-152 input: rounds (BE), h, m, t zero, final flag f.
std::array<uint8_t, 213> blake_input(uint32_t rounds, uint8_t f, uint8_t h0 = 0) {
    std::array<uint8_t, 213> in{};
    in[0] = static_cast<uint8_t>(rounds >> 24);
    in[1] = static_cast<uint8_t>(rounds >> 16);
    in[2] = static_cast<uint8_t>(rounds >> 8);
    in[3] = static_cast<uint8_t>(rounds);
    in[4] = h0;
    in[212] = f;
    return in;
}

Call call(uint16_t id, const uint8_t* in, size_t n, int64_t gas, evmc_revision rev = EVMC_PRAGUE) {
    evmc_message msg{};
    msg.kind = EVMC_CALL;
    msg.gas = gas;
    msg.depth = 1;
    msg.code_address.bytes[18] = static_cast<uint8_t>(id >> 8);
    msg.code_address.bytes[19] = static_cast<uint8_t>(id);
    msg.recipient = msg.code_address;
    msg.input_data = in;
    msg.input_size = n;
    const auto r = evmone::state::call_precompile(rev, msg);
    return {r.status_code, r.gas_left, std::vector<uint8_t>(r.output_data, r.output_data + r.output_size)};
}

bool same(const Call& a, const Call& b) { return a.status == b.status && a.gas_left == b.gas_left && a.out == b.out; }

}  // namespace

TEST_CASE("precompile cache: hits are byte-identical to execution", "[precompile_cache]") {
    pcache::clear();
    pcache::set_min_gas(0);
    const auto in = blake_input(100'000, 1);
    const auto ref = call(9, in.data(), in.size(), 200'000);
    REQUIRE(ref.status == EVMC_SUCCESS);
    const auto s0 = pcache::stats();
    CHECK(same(call(9, in.data(), in.size(), 200'000), ref));
    CHECK(pcache::stats().stores == s0.stores);  // off: no store

    pcache::set_min_gas(50'000);
    CHECK(same(call(9, in.data(), in.size(), 200'000), ref));  // miss, stored
    CHECK(pcache::stats().stores == s0.stores + 1);
    CHECK(pcache::stats().hits == s0.hits);
    CHECK(same(call(9, in.data(), in.size(), 150'000), Call{ref.status, 50'000, ref.out}));  // hit
    CHECK(pcache::stats().hits == s0.hits + 1);
    CHECK(pcache::stats().hit_gas == s0.hit_gas + 100'000);

    // Below the floor: neither looked up nor stored.
    const auto cheap = blake_input(12, 1);
    const auto st = pcache::stats();
    const auto c1 = call(9, cheap.data(), cheap.size(), 100);
    CHECK(same(call(9, cheap.data(), cheap.size(), 100), c1));
    CHECK(pcache::stats().stores == st.stores);
    CHECK(pcache::stats().hits == st.hits);

    // Another input (one byte of h) and another revision are misses.
    const auto in2 = blake_input(100'000, 1, 7);
    const auto r2 = call(9, in2.data(), in2.size(), 200'000);
    CHECK(r2.out != ref.out);
    CHECK(pcache::stats().hits == st.hits);
    CHECK(same(call(9, in.data(), in.size(), 200'000, EVMC_CANCUN), ref));
    CHECK(pcache::stats().hits == st.hits);
    CHECK(pcache::stats().stores == st.stores + 2);

    // A failure (final flag 2) replays as the same failure.
    const auto bad = blake_input(100'000, 2);
    const auto b1 = call(9, bad.data(), bad.size(), 200'000);
    CHECK(b1.status == EVMC_PRECOMPILE_FAILURE);
    const auto h = pcache::stats().hits;
    CHECK(same(call(9, bad.data(), bad.size(), 200'000), b1));
    CHECK(pcache::stats().hits == h + 1);

    // Out of gas is decided before the cache.
    CHECK(call(9, in.data(), in.size(), 99'999).status == EVMC_OUT_OF_GAS);
    pcache::set_min_gas(0);
    pcache::clear();
}

TEST_CASE("precompile cache: FIFO bound", "[precompile_cache]") {
    pcache::clear();
    std::array<uint8_t, 8> in{};
    const uint8_t out[4] = {1, 2, 3, 4};
    // 4x the capacity, so every shard overflows whatever shard a key lands in.
    const uint32_t last = 4 * static_cast<uint32_t>(pcache::kMaxEntries);
    size_t found = 0;
    uint8_t got[64];
    size_t n = 0;
    int status = -1;
    for (uint32_t i = 0; i <= last; ++i) {
        std::memcpy(in.data(), &i, 4);
        pcache::store(9, 0, 64, in.data(), in.size(), out, 4, 0);
    }
    for (uint32_t i = 0; i <= last; ++i) {
        std::memcpy(in.data(), &i, 4);
        found += pcache::lookup(9, 0, 64, in.data(), in.size(), 1, got, &n, &status);
    }
    CHECK(found <= pcache::kMaxEntries);                 // a hard total bound, split over the shards
    CHECK(found > pcache::kMaxEntries / 2);              // and still close to full
    const uint32_t first = 0;
    std::memcpy(in.data(), &first, 4);
    CHECK_FALSE(pcache::lookup(9, 0, 64, in.data(), in.size(), 1, got, &n, &status));  // the first key: evicted
    std::memcpy(in.data(), &last, 4);
    REQUIRE(pcache::lookup(9, 0, 64, in.data(), in.size(), 1, got, &n, &status));  // the newest stays
    CHECK(n == 4);
    CHECK(std::memcmp(got, out, 4) == 0);
    CHECK(status == 0);
    CHECK_FALSE(pcache::lookup(9, 0, 32, in.data(), in.size(), 1, got, &n, &status));  // max_out is in the key
    std::array<uint8_t, pcache::kMaxInput + 1> big{};
    pcache::store(9, 0, 64, big.data(), big.size(), out, 4, 0);
    CHECK_FALSE(pcache::lookup(9, 0, 64, big.data(), big.size(), 1, got, &n, &status));
    pcache::clear();
}

TEST_CASE("precompile cache: concurrent callers agree", "[precompile_cache]") {
    pcache::clear();
    pcache::set_min_gas(0);
    std::vector<std::array<uint8_t, 213>> ins;
    std::vector<Call> refs;
    for (uint8_t k = 0; k < 4; ++k) {
        ins.push_back(blake_input(60'000, 1, k));
        refs.push_back(call(9, ins.back().data(), ins.back().size(), 100'000));
    }
    pcache::set_min_gas(50'000);
    std::atomic<unsigned> bad{0};
    std::vector<std::thread> ts;
    for (unsigned t = 0; t < 8; ++t) {
        ts.emplace_back([&, t] {
            for (unsigned i = 0; i < 40; ++i) {
                const auto k = (t + i) % ins.size();
                if (!same(call(9, ins[k].data(), ins[k].size(), 100'000), refs[k])) bad.fetch_add(1);
            }
        });
    }
    for (auto& th : ts) th.join();
    CHECK(bad.load() == 0);
    CHECK(pcache::stats().hits > 0);
    pcache::set_min_gas(0);
    pcache::clear();
}

TEST_CASE("precompile cache: concurrent stores of one key keep one entry", "[precompile_cache]") {
    pcache::clear();
    std::array<uint8_t, 8> in{};
    const uint8_t out[4] = {1, 2, 3, 4};
    const auto s0 = pcache::stats().stores;
    std::vector<std::thread> ts;
    for (unsigned t = 0; t < 8; ++t) {
        ts.emplace_back([&] {
            for (unsigned i = 0; i < 200; ++i) pcache::store(9, 0, 64, in.data(), in.size(), out, 4, 0);
        });
    }
    for (auto& th : ts) th.join();
    CHECK(pcache::stats().stores == s0 + 1);
    uint8_t got[64];
    size_t n = 0;
    int status = -1;
    CHECK(pcache::lookup(9, 0, 64, in.data(), in.size(), 1, got, &n, &status));
    CHECK(n == 4);
    CHECK(status == 0);
    pcache::clear();
}
