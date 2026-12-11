// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Differential test: the AVX2 and SSE4.1 BLAKE2b F kernels must give evmone's compression for any
// rounds/h/m/t/f, and the BLAKE2F precompile evmone's status/output. Default: kShortN cases;
// "[blake2f-fuzz-long]": 1M plus rounds 2^32-1. Z6M_BLAKE2F_FUZZ_N / _THREADS override.

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#include <evmone_precompiles/blake2b.hpp>
#include <zilk_core/core/crypto/blake2f_simd.hpp>

namespace {

using Bytes = std::vector<uint8_t>;
using Rng = std::mt19937_64;
namespace b2 = silkworm::blake2f_simd;

constexpr size_t kShortN = 20'000;
constexpr size_t kLongN = 1'000'000;

size_t env_size(const char* name, size_t dflt) {
    const char* v = std::getenv(name);
    return v && *v ? static_cast<size_t>(std::strtoull(v, nullptr, 10)) : dflt;
}

uint32_t pick_rounds(Rng& rng, uint32_t cap) {
    static constexpr uint32_t kRounds[] = {0, 1, 2, 9, 10, 11, 12, 13, 19, 20, 21, 24, 100, 1000};
    const auto r = rng() % 8;
    const auto n = static_cast<uint32_t>(r < 3 ? kRounds[rng() % std::size(kRounds)] : r < 7 ? rng() % 41 : rng() % 5000);
    return std::min(n, cap);
}

// The precompile input: rounds (BE32) | h (64) | m (128) | t (16) | f.
Bytes gen_input(Rng& rng, uint32_t cap) {
    Bytes d(213);
    for (auto& x : d) x = static_cast<uint8_t>(rng());
    const uint32_t rounds = pick_rounds(rng, cap);
    for (size_t i = 0; i < 4; ++i) d[i] = static_cast<uint8_t>(rounds >> (24 - 8 * i));
    if (rng() % 4 == 0) std::fill(d.begin() + 4, d.begin() + 212, static_cast<uint8_t>(rng() % 2 ? 0x00 : 0xff));
    const auto f = rng() % 16;
    d[212] = static_cast<uint8_t>(f < 7 ? 0 : f < 14 ? 1 : 2 + rng() % 254);  // bad f byte 1/8
    return d;
}

// evmone's precompile with its own compression (the code the host build replaces).
evmone::state::ExecutionResult ref_execute(const uint8_t* in, uint8_t* out) {
    const uint32_t rounds = uint32_t{in[0]} << 24 | uint32_t{in[1]} << 16 | uint32_t{in[2]} << 8 | uint32_t{in[3]};
    uint64_t h[8], m[16], t[2];
    std::memcpy(h, in + 4, 64);
    std::memcpy(m, in + 68, 128);
    std::memcpy(t, in + 196, 16);
    const uint8_t f = in[212];
    if (f > 1) return {EVMC_PRECOMPILE_FAILURE, 0};
    evmone::crypto::blake2b_compress(rounds, h, m, t, f != 0);
    std::memcpy(out, h, 64);
    return {EVMC_SUCCESS, 64};
}

struct Stats {
    std::atomic<size_t> cases{0}, mismatches{0}, ok{0}, fail{0}, avx2{0}, sse41{0};
    std::string first_bad;
    std::atomic<bool> have_bad{false};
};

std::string hex(const Bytes& d) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    for (const auto b : d) {
        s += kHex[b >> 4];
        s += kHex[b & 15];
    }
    return s;
}

bool same_kernel(b2::Compress fn, const Bytes& d) {
    const uint32_t rounds = uint32_t{d[0]} << 24 | uint32_t{d[1]} << 16 | uint32_t{d[2]} << 8 | uint32_t{d[3]};
    uint64_t h[8], h2[8], m[16], t[2];
    std::memcpy(h, d.data() + 4, 64);
    std::memcpy(m, d.data() + 68, 128);
    std::memcpy(t, d.data() + 196, 16);
    std::memcpy(h2, h, 64);
    const bool last = d[212] & 1;
    fn(rounds, h, m, t, last);
    evmone::crypto::blake2b_compress(rounds, h2, m, t, last);
    return std::memcmp(h, h2, 64) == 0;
}

void compare(const Bytes& d, Stats& st) {
    std::array<uint8_t, 64> oa{}, ob{};
    oa.fill(0xa5);
    ob.fill(0x5a);
    const auto ra = evmone::state::blake2bf_execute(d.data(), d.size(), oa.data(), oa.size());
    const auto rb = ref_execute(d.data(), ob.data());
    bool same = ra.status_code == rb.status_code && ra.output_size == rb.output_size &&
                std::equal(oa.begin(), oa.begin() + static_cast<ptrdiff_t>(ra.output_size), ob.begin());
    if (b2::cpu_has_avx2()) {
        same = same && same_kernel(b2::compress_avx2, d);
        st.avx2.fetch_add(1, std::memory_order_relaxed);
    }
    if (b2::cpu_has_sse41()) {
        same = same && same_kernel(b2::compress_sse41, d);
        st.sse41.fetch_add(1, std::memory_order_relaxed);
    }
    st.cases.fetch_add(1, std::memory_order_relaxed);
    (rb.status_code == EVMC_SUCCESS ? st.ok : st.fail).fetch_add(1, std::memory_order_relaxed);
    if (!same) {
        st.mismatches.fetch_add(1, std::memory_order_relaxed);
        if (!st.have_bad.exchange(true)) st.first_bad = hex(d);
    }
}

void diff_all(size_t n) {
    REQUIRE(b2::init());
    std::cout << "blake2f path " << b2::path() << " avx2 " << b2::cpu_has_avx2() << " sse41 " << b2::cpu_has_sse41()
              << "\n";
    Stats st;
    const size_t hw = std::max(1u, std::thread::hardware_concurrency());
    const size_t threads = env_size("Z6M_BLAKE2F_FUZZ_THREADS", std::min<size_t>(hw, 64));
    std::vector<std::thread> pool;
    for (size_t t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            Rng rng(0xb2f0'0000ULL + 977 * t);
            for (size_t i = t; i < n; i += threads) compare(gen_input(rng, ~0u), st);
        });
    }
    for (auto& th : pool) th.join();
    std::cout << "blake2f diff: cases " << st.cases << " mismatches " << st.mismatches << " ok " << st.ok << " fail "
              << st.fail << " avx2 " << st.avx2 << " sse41 " << st.sse41 << " threads " << threads << "\n";
    INFO("first mismatch input: " << st.first_bad);
    REQUIRE(st.cases == n);
    REQUIRE(st.mismatches == 0);
    CHECK(st.ok > n / 2);
    CHECK(st.fail > n / 20);
    CHECK(st.sse41 == n);  // every x86-64 host this build targets has SSE4.1
}

}  // namespace

TEST_CASE("blake2f simd: EIP-152 known answers, dispatch, bad length", "[crypto][blake2f]") {
    REQUIRE(b2::init());
    REQUIRE(b2::kernel() != nullptr);
    CHECK(std::string(b2::path()) == (b2::cpu_has_avx2() ? "avx2" : "sse41"));
    // Lengths other than 213 never reach execute: the analysis prices them out.
    for (const size_t len : {size_t{0}, size_t{1}, size_t{212}, size_t{214}, size_t{300}}) {
        const Bytes d(len, 0);
        CHECK(evmone::state::blake2bf_analyze({d.data(), d.size()}, EVMC_OSAKA).gas_cost ==
              std::numeric_limits<int64_t>::max());
    }
    // Rounds 0..25 against evmone on one input per kernel, f 0 and 1.
    Rng rng(152);
    Bytes d(213);
    for (auto& x : d) x = static_cast<uint8_t>(rng());
    for (uint32_t r = 0; r <= 25; ++r) {
        for (const bool f : {false, true}) {
            d[0] = d[1] = d[2] = 0;
            d[3] = static_cast<uint8_t>(r);
            d[212] = f ? 1 : 0;
            if (b2::cpu_has_avx2()) CHECK(same_kernel(b2::compress_avx2, d));
            CHECK(same_kernel(b2::compress_sse41, d));
        }
    }
}

TEST_CASE("blake2f simd: z6m_node refuses to start when BLAKE2F init fails", "[crypto][blake2f]") {
    REQUIRE(std::filesystem::exists(Z6M_NODE_BIN));
    const auto dir = std::filesystem::temp_directory_path() / ("blake2f-refuse-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    { std::ofstream(dir / "jwt.hex") << std::string(64, 'a'); }
    const auto db = dir / "store" / "state.mdbx";
    const auto err = dir / "err.txt";
    const std::string cmd = "Z6M_BLAKE2F_FAIL_INIT=1 '" Z6M_NODE_BIN "' --db '" + db.string() + "' --jwt-secret '" +
                            (dir / "jwt.hex").string() + "' >/dev/null 2>'" + err.string() + "'";
    const int status = std::system(cmd.c_str());
    std::ifstream in(err);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("stderr: " << text);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 1);
    CHECK(text.find("BLAKE2F backend failed to initialize; refusing to start") != std::string::npos);
    CHECK_FALSE(std::filesystem::exists(dir / "store"));
    std::filesystem::remove_all(dir);
}

TEST_CASE("blake2f simd: same results as evmone (random + edge inputs)", "[crypto][blake2f]") {
    diff_all(env_size("Z6M_BLAKE2F_FUZZ_N", kShortN));
}

TEST_CASE("blake2f simd: same results as evmone, 1M + rounds 2^32-1", "[.][blake2f-fuzz-long]") {
    diff_all(env_size("Z6M_BLAKE2F_FUZZ_N", kLongN));
    // Max rounds: kernels vs evmone, one input, threads in parallel (~1 min each).
    Rng rng(0xffff'ffff);
    Bytes d(213);
    for (auto& x : d) x = static_cast<uint8_t>(rng());
    d[0] = d[1] = d[2] = d[3] = 0xff;
    d[212] = 1;
    uint64_t h[3][8], m[16], t[2];
    for (auto& hh : h) std::memcpy(hh, d.data() + 4, 64);
    std::memcpy(m, d.data() + 68, 128);
    std::memcpy(t, d.data() + 196, 16);
    std::thread a([&] { evmone::crypto::blake2b_compress(~0u, h[0], m, t, true); });
    std::thread b([&] { b2::compress_sse41(~0u, h[1], m, t, true); });
    if (b2::cpu_has_avx2()) b2::compress_avx2(~0u, h[2], m, t, true);
    a.join();
    b.join();
    CHECK(std::memcmp(h[0], h[1], 64) == 0);
    if (b2::cpu_has_avx2()) CHECK(std::memcmp(h[0], h[2], 64) == 0);
    std::cout << "blake2f rounds 2^32-1: " << (b2::cpu_has_avx2() ? "avx2+" : "") << "sse41 == evmone\n";
}
