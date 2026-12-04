// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <set>
#include <unordered_map>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <evmc/evmc.hpp>
#include <evmc/keyed_hash.hpp>

namespace {

constexpr size_t kN = size_t{1} << 17;
// Random chains are about 8.
constexpr size_t kMaxChain = 32;
constexpr size_t kMaxPairsPerKey = 4;
constexpr unsigned kSeeds = 8;

struct Keys {
    uint64_t m[evmc::keyed_hash::key_words];
    explicit Keys(uint64_t seed) {
        std::mt19937_64 rng{seed * 0x9E3779B97F4A7C15ull + 1};
        for (auto& w : m) w = rng();
    }
};

struct KeyedAddr {
    const uint64_t* m;
    size_t operator()(const evmc::address& a) const noexcept { return evmc::keyed_hash::hash_address(a.bytes, m); }
};
struct KeyedB32 {
    const uint64_t* m;
    size_t operator()(const evmc::bytes32& b) const noexcept { return evmc::keyed_hash::hash_bytes32(b.bytes, m); }
};
// Previous ZISK guest hashes.
struct OldAddr {
    size_t operator()(const evmc::address& a) const noexcept { uint32_t w; std::memcpy(&w, &a.bytes[16], 4); return w; }
};
struct OldB32 {
    size_t operator()(const evmc::bytes32& b) const noexcept { uint64_t w; std::memcpy(&w, &b.bytes[24], 8); return w; }
};

struct Chains {
    size_t max = 0;
    uint64_t pairs = 0;
};

template <class K, class H>
Chains measure(const std::vector<K>& keys, H h) {
    std::unordered_map<K, uint32_t, H> map{0, h};
    for (const auto& k : keys) map.emplace(k, 0);
    REQUIRE(map.size() == keys.size());
    Chains c;
    for (size_t b = 0; b < map.bucket_count(); ++b) {
        const size_t n = map.bucket_size(b);
        c.max = std::max(c.max, n);
        c.pairs += static_cast<uint64_t>(n) * (n - 1) / 2;
    }
    return c;
}

// Insertion would be quadratic.
template <class K, class H>
Chains measure_counted(const std::vector<K>& keys, H h) {
    static const size_t p = [] {
        std::unordered_map<uint32_t, uint32_t> t;
        for (uint32_t i = 0; i < kN; ++i) t.emplace(i, 0);
        return t.bucket_count();
    }();
    std::vector<uint32_t> count(p, 0);
    for (const auto& k : keys) ++count[h(k) % p];
    Chains c;
    for (const uint32_t n : count) {
        c.max = std::max<size_t>(c.max, n);
        c.pairs += static_cast<uint64_t>(n) * (n - 1) / 2;
    }
    return c;
}

template <class K>
std::vector<K> distinct(std::vector<K> v) {
    std::sort(v.begin(), v.end(), [](const K& a, const K& b) { return std::memcmp(a.bytes, b.bytes, sizeof a.bytes) < 0; });
    v.erase(std::unique(v.begin(), v.end(), [](const K& a, const K& b) { return std::memcmp(a.bytes, b.bytes, sizeof a.bytes) == 0; }), v.end());
    return v;
}

template <class K, size_t W>
using Gen = void (*)(uint64_t* words, size_t i, std::mt19937_64& rng);

template <class K, size_t W>
std::vector<K> build(Gen<K, W> gen, uint64_t seed, size_t count) {
    constexpr size_t kWords = sizeof(K) / W;
    static_assert(sizeof(K) % W == 0);
    std::mt19937_64 rng{seed};
    std::vector<K> out;
    size_t i = 0;
    while (out.size() < count) {
        for (size_t n = out.size(); n < count; ++n) {
            uint64_t words[kWords];
            gen(words, i++, rng);
            K k{};
            for (size_t j = 0; j < kWords; ++j) {
                if constexpr (W == 8) {
                    std::memcpy(k.bytes + 8 * j, &words[j], 8);
                } else {
                    const uint32_t w = static_cast<uint32_t>(words[j]);
                    std::memcpy(k.bytes + 4 * j, &w, 4);
                }
            }
            out.push_back(k);
        }
        out = distinct(std::move(out));
    }
    return out;
}

struct Pattern {
    const char* name;
    Gen<evmc::bytes32, 8> gen;
    bool old_must_fail;
};

constexpr uint64_t kTop5 = uint64_t{31} << 59;

const Pattern kB32[] = {
    {"top5_each_limb", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 4; ++j) w[j] = (r() & 31) << 59; }, true},
    {"low5_each_limb", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 4; ++j) w[j] = r() & 31; }, false},
    {"low17_limb0", [](uint64_t* w, size_t i, std::mt19937_64&) { w[0] = i & 0x1ffff; w[1] = w[2] = w[3] = 0; }, false},
    {"limb_swaps_pool24", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 4; ++j) w[j] = 0x1111111111111111ull * (1 + r() % 24); }, true},
    {"one_limb0_only", [](uint64_t* w, size_t, std::mt19937_64& r) { w[0] = r(); w[1] = w[2] = w[3] = 0x5555; }, true},
    {"one_limb1_only", [](uint64_t* w, size_t, std::mt19937_64& r) { w[1] = r(); w[0] = w[2] = w[3] = 0x5555; }, true},
    {"one_limb2_only", [](uint64_t* w, size_t, std::mt19937_64& r) { w[2] = r(); w[0] = w[1] = w[3] = 0x5555; }, true},
    {"one_limb3_only", [](uint64_t* w, size_t, std::mt19937_64& r) { w[3] = r(); w[0] = w[1] = w[2] = 0x5555; }, false},
    {"sequential_limb0", [](uint64_t* w, size_t i, std::mt19937_64&) { w[0] = i; w[1] = w[2] = w[3] = 0; }, true},
    {"sequential_limb3", [](uint64_t* w, size_t i, std::mt19937_64&) { w[3] = i; w[0] = w[1] = w[2] = 0; }, false},
    {"equal_last8_bytes", [](uint64_t* w, size_t, std::mt19937_64& r) { w[0] = r(); w[1] = r(); w[2] = r(); w[3] = 0xdeadbeefcafef00dull; }, true},
};

const struct {
    const char* name;
    Gen<evmc::address, 4> gen;
    bool old_must_fail;
} kAddr[] = {
    {"top5_each_word", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 5; ++j) w[j] = (r() & 31) << 27; }, true},
    {"low4_each_word", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 5; ++j) w[j] = r() & 15; }, false},
    {"equal_last4_bytes", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 4; ++j) w[j] = r(); w[4] = 0xcafef00du; }, true},
    {"word_swaps_pool12", [](uint64_t* w, size_t, std::mt19937_64& r) { for (int j = 0; j < 5; ++j) w[j] = 0x11111111u * (1 + r() % 12); }, true},
    {"one_word0_only", [](uint64_t* w, size_t, std::mt19937_64& r) { w[0] = r(); for (int j = 1; j < 5; ++j) w[j] = 7; }, true},
    {"one_word4_only", [](uint64_t* w, size_t, std::mt19937_64& r) { w[4] = r(); for (int j = 0; j < 4; ++j) w[j] = 7; }, false},
    {"sequential_word0", [](uint64_t* w, size_t i, std::mt19937_64&) { w[0] = i; for (int j = 1; j < 5; ++j) w[j] = 0; }, true},
    {"sequential_word4", [](uint64_t* w, size_t i, std::mt19937_64&) { w[4] = i; for (int j = 0; j < 4; ++j) w[j] = 0; }, false},
};

// Unsound plain multilinear.
uint64_t weak_multilinear(const evmc::bytes32& k, const uint64_t* a) {
    uint64_t acc = 0;
    for (int j = 0; j < 4; ++j) { uint64_t x; std::memcpy(&x, k.bytes + 8 * j, 8); acc += (a[j] | 1) * x; }
    return acc;
}

}  // namespace

TEST_CASE("keyed hash keeps chains short on adversarial bytes32 keys", "[keyed_hash]") {
    for (const auto& p : kB32) {
        const auto keys = build<evmc::bytes32, 8>(p.gen, 11, kN);
        const auto old = measure_counted(keys, OldB32{});
        std::printf("bytes32 %-20s old: max chain %zu pairs %llu\n", p.name, old.max, static_cast<unsigned long long>(old.pairs));
        if (p.old_must_fail) REQUIRE(old.max > kMaxChain * 4);
        size_t worst = 0;
        uint64_t worst_pairs = 0;
        for (unsigned s = 0; s < kSeeds; ++s) {
            const Keys k{s};
            const auto c = measure(keys, KeyedB32{k.m});
            worst = std::max(worst, c.max);
            worst_pairs = std::max(worst_pairs, c.pairs);
        }
        std::printf("bytes32 %-20s keyed: worst max chain %zu worst pairs %llu over %u seeds\n", p.name, worst,
                    static_cast<unsigned long long>(worst_pairs), kSeeds);
        CAPTURE(p.name);
        REQUIRE(worst <= kMaxChain);
        REQUIRE(worst_pairs <= kMaxPairsPerKey * kN);
    }
}

TEST_CASE("keyed hash keeps chains short on adversarial address keys", "[keyed_hash]") {
    for (const auto& p : kAddr) {
        const auto keys = build<evmc::address, 4>(p.gen, 13, kN);
        const auto old = measure_counted(keys, OldAddr{});
        std::printf("address %-20s old: max chain %zu pairs %llu\n", p.name, old.max, static_cast<unsigned long long>(old.pairs));
        if (p.old_must_fail) REQUIRE(old.max > kMaxChain * 4);
        size_t worst = 0;
        uint64_t worst_pairs = 0;
        for (unsigned s = 0; s < kSeeds; ++s) {
            const Keys k{s};
            const auto c = measure(keys, KeyedAddr{k.m});
            worst = std::max(worst, c.max);
            worst_pairs = std::max(worst_pairs, c.pairs);
        }
        std::printf("address %-20s keyed: worst max chain %zu worst pairs %llu over %u seeds\n", p.name, worst,
                    static_cast<unsigned long long>(worst_pairs), kSeeds);
        CAPTURE(p.name);
        REQUIRE(worst <= kMaxChain);
        REQUIRE(worst_pairs <= kMaxPairsPerKey * kN);
    }
}

TEST_CASE("a plain mod 2^64 multilinear collapses on top-bit keys whatever the key", "[keyed_hash]") {
    const auto keys = build<evmc::bytes32, 8>(kB32[0].gen, 11, kN);
    for (unsigned s = 0; s < kSeeds; ++s) {
        const Keys k{s};
        std::set<uint64_t> values;
        for (const auto& key : keys) values.insert(weak_multilinear(key, k.m));
        REQUIRE(values.size() <= 32);
    }
}

TEST_CASE("keyed hash is the multilinear definition and depends on the key", "[keyed_hash]") {
    const Keys a{1}, b{2};
    evmc::bytes32 x{};
    for (size_t i = 0; i < 32; ++i) x.bytes[i] = static_cast<uint8_t>(i * 7 + 1);
    uint64_t acc = a.m[0];
    for (size_t i = 0; i < 8; ++i) {
        uint32_t c;
        std::memcpy(&c, x.bytes + 4 * i, 4);
        acc += a.m[i + 1] * c;
    }
    REQUIRE(evmc::keyed_hash::hash_bytes32(x.bytes, a.m) == static_cast<uint32_t>(acc >> 32));
    REQUIRE(evmc::keyed_hash::hash_bytes32(x.bytes, a.m) != evmc::keyed_hash::hash_bytes32(x.bytes, b.m));
}
