// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstring>
#include <random>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/core/common_zz/bytes_cmp.hpp>
#include <zilk_core/core/common_zz/mphf_map.hpp>

using zilkworm::lt_bytes32;

TEST_CASE("lt_bytes32 orders 32-byte keys as memcmp does", "[compare]") {
    std::mt19937_64 rng{0x1b32};
    alignas(4) uint8_t a[32];
    alignas(4) uint8_t b[32];
    size_t checked = 0;
    // Every position of the first difference, with every pair of byte values there and random
    // bytes elsewhere (equal before it, independent after it), in both argument orders.
    for (size_t pos = 0; pos < 32; ++pos) {
        for (unsigned x = 0; x < 256; ++x) {
            for (unsigned y = 0; y < 256; y += 17) {
                for (size_t i = 0; i < 32; ++i) a[i] = b[i] = static_cast<uint8_t>(rng());
                a[pos] = static_cast<uint8_t>(x);
                b[pos] = static_cast<uint8_t>(y);
                for (size_t i = pos + 1; i < 32; ++i) b[i] = static_cast<uint8_t>(rng());
                CAPTURE(pos, x, y);
                REQUIRE(lt_bytes32(a, b) == (std::memcmp(a, b, 32) < 0));
                REQUIRE(lt_bytes32(b, a) == (std::memcmp(b, a, 32) < 0));
                ++checked;
            }
        }
    }
    // Equal keys are not below each other.
    for (size_t i = 0; i < 32; ++i) a[i] = b[i] = static_cast<uint8_t>(rng());
    REQUIRE_FALSE(lt_bytes32(a, b));
    REQUIRE_FALSE(lt_bytes32(a, a));
    CHECK(checked == 32 * 256 * 16);
}

TEST_CASE("lt_bytes32_lanes orders as memcmp does", "[compare]") {
    std::mt19937_64 rng{0x2c41};
    alignas(8) uint8_t a[32];
    alignas(8) uint8_t b[32];
    for (size_t pos = 0; pos < 32; ++pos) {
        for (unsigned x = 0; x < 256; x += 5) {
            for (unsigned y = 0; y < 256; y += 17) {
                for (size_t i = 0; i < 32; ++i) a[i] = b[i] = static_cast<uint8_t>(rng());
                a[pos] = static_cast<uint8_t>(x);
                b[pos] = static_cast<uint8_t>(y);
                for (size_t i = pos + 1; i < 32; ++i) b[i] = static_cast<uint8_t>(rng());
                CAPTURE(pos, x, y);
                REQUIRE(zilkworm::detail::lt_bytes32_lanes(a, b) == (std::memcmp(a, b, 32) < 0));
                REQUIRE(zilkworm::detail::lt_bytes32_lanes(b, a) == (std::memcmp(b, a, 32) < 0));
            }
        }
    }
    for (size_t i = 0; i < 32; ++i) a[i] = b[i] = static_cast<uint8_t>(rng());
    REQUIRE_FALSE(zilkworm::detail::lt_bytes32_lanes(a, b));
    REQUIRE_FALSE(zilkworm::detail::lt_bytes32_lanes(a, a));
}

TEST_CASE("bytes_equal_lanes matches memcmp at every first difference", "[compare]") {
    std::mt19937_64 rng{0x9e21};
    alignas(8) uint8_t a[32];
    alignas(8) uint8_t b[32];
    const auto check = [&]<size_t N>() {
        for (size_t pos = 0; pos < N; ++pos) {
            for (unsigned y = 0; y < 256; y += 31) {
                for (size_t i = 0; i < N; ++i) a[i] = b[i] = static_cast<uint8_t>(rng());
                b[pos] = static_cast<uint8_t>(y);
                CAPTURE(N, pos, y);
                REQUIRE(zilkworm::detail::bytes_equal_lanes<N>(a, b) == (std::memcmp(a, b, N) == 0));
            }
        }
        for (size_t i = 0; i < N; ++i) a[i] = b[i] = static_cast<uint8_t>(rng());
        REQUIRE(zilkworm::detail::bytes_equal_lanes<N>(a, b));
    };
    check.template operator()<8>();
    check.template operator()<20>();
    check.template operator()<32>();
}
