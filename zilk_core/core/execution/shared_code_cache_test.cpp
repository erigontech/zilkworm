// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// evmone::SharedCodeCache (--shared-code-cache), docs/host-exec/speed-loop.md row 25: the cache is
// process-wide and outlives blocks and re-runs, so it must never hold the analysis of code that is
// not the code its hash names, and it must stay within a byte budget.

#include <cstring>
#include <map>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <evmone/baseline.hpp>
#include <evmone/vm.hpp>

#include <zilk_core/core/common/util.hpp>

namespace {

using evmone::SharedCodeCache;

evmc::bytes32 hash_of(const std::vector<uint8_t>& code) {
    const auto h = silkworm::keccak256({code.data(), code.size()});
    evmc::bytes32 out;
    std::memcpy(out.bytes, h.bytes, 32);
    return out;
}

// Distinct codes of `size` bytes (PUSH1 i JUMPDEST ...).
std::vector<uint8_t> code_n(uint32_t i, size_t size = 64) {
    std::vector<uint8_t> c(size, 0x5b);
    c[0] = 0x63;  // PUSH4 i
    std::memcpy(&c[1], &i, 4);
    return c;
}

evmone::bytes_view view(const std::vector<uint8_t>& c) { return {c.data(), c.size()}; }

// `n` codes whose hashes fall in one shard.
std::vector<std::vector<uint8_t>> same_shard(size_t n, size_t size = 64) {
    std::map<uint8_t, std::vector<std::vector<uint8_t>>> by;
    for (uint32_t i = 0;; ++i) {
        auto c = code_n(i, size);
        auto& v = by[hash_of(c).bytes[31] % SharedCodeCache::SHARDS];
        v.push_back(std::move(c));
        if (v.size() == n) return v;
    }
}

}  // namespace

TEST_CASE("SharedCodeCache stores only code that hashes to its key", "[evmone][code_cache]") {
    SharedCodeCache cache;
    const auto good = code_n(1);
    const auto h = hash_of(good);

    SECTION("empty code under a non-empty hash is analyzed but not stored") {
        const auto a = cache.put(h, {});
        REQUIRE(a != nullptr);
        CHECK(a->code().empty());
        CHECK(cache.get(h) == nullptr);
        CHECK(cache.rejected() == 1);
        CHECK(cache.bytes() == 0);
    }
    SECTION("other code under the hash is not stored, and the right code then is") {
        const auto wrong = code_n(2);
        CHECK(cache.put(h, view(wrong))->code().size() == wrong.size());
        CHECK(cache.get(h) == nullptr);
        CHECK(cache.rejected() == 1);
        cache.put(h, view(good));
        const auto hit = cache.get(h);
        REQUIRE(hit != nullptr);
        CHECK(std::memcmp(hit->code().data(), good.data(), good.size()) == 0);
        CHECK(cache.hits() == 1);
    }
    SECTION("a second put of stored code returns the first copy") {
        const auto a = cache.put(h, view(good));
        CHECK(cache.put(h, view(good)) == a);
        CHECK(cache.bytes() == SharedCodeCache::cost(good.size()));
    }
}

TEST_CASE("SharedCodeCache is bounded by bytes and evicts the least recently used", "[evmone][code_cache]") {
    const auto codes = same_shard(3);
    const auto cost = SharedCodeCache::cost(codes[0].size());
    SharedCodeCache cache{SharedCodeCache::SHARDS * (2 * cost + cost / 2)};  // two entries per shard

    const auto ha = hash_of(codes[0]), hb = hash_of(codes[1]), hc = hash_of(codes[2]);
    cache.put(ha, view(codes[0]));
    cache.put(hb, view(codes[1]));
    REQUIRE(cache.get(ha) != nullptr);  // A is now more recent than B
    cache.put(hc, view(codes[2]));
    CHECK(cache.get(hb) == nullptr);
    CHECK(cache.get(ha) != nullptr);
    CHECK(cache.get(hc) != nullptr);
    CHECK(cache.bytes() == 2 * cost);

    SECTION("a budget below one entry keeps the newest entry per shard; zero is not a crash") {
        SharedCodeCache tiny{0};
        tiny.put(ha, view(codes[0]));
        tiny.put(hb, view(codes[1]));
        CHECK(tiny.get(ha) == nullptr);
        CHECK(tiny.get(hb) != nullptr);
    }
}

TEST_CASE("SharedCodeCache under concurrent use stays within budget", "[evmone][code_cache]") {
    constexpr size_t kCodes = 2000, kThreads = 8;
    std::vector<std::vector<uint8_t>> codes;
    std::vector<evmc::bytes32> hashes;
    for (uint32_t i = 0; i < kCodes; ++i) {
        codes.push_back(code_n(i, 32 + (i % 7) * 100));
        hashes.push_back(hash_of(codes.back()));
    }
    const size_t budget = size_t{64} << 10;
    SharedCodeCache cache{budget};
    std::vector<std::thread> ts;
    for (size_t t = 0; t < kThreads; ++t) {
        ts.emplace_back([&, t] {
            for (size_t k = 0; k < 4 * kCodes; ++k) {
                const size_t i = (k * 7919 + t * 104729) % kCodes;
                auto a = cache.get(hashes[i]);
                if (a == nullptr) a = cache.put(hashes[i], view(codes[i]));
                if (a->code().size() != codes[i].size() ||
                    std::memcmp(a->code().data(), codes[i].data(), codes[i].size()) != 0)
                    throw std::runtime_error("wrong analysis");
            }
        });
    }
    for (auto& t : ts) t.join();
    // Each shard may exceed its share by less than one entry (it keeps its newest).
    CHECK(cache.bytes() <= budget + SharedCodeCache::SHARDS * SharedCodeCache::cost(32 + 6 * 100));
    CHECK(cache.hits() + cache.misses() >= kThreads * 4 * kCodes);
    CHECK(cache.rejected() == 0);
}
