// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Differential test: the host's MODEXP (evmone parsing + GMP mpz_powm; routed: GMP above 32-byte
// moduli) must give evmone's status, output size and output bytes for every input. Default: kShortN cases; "[modexp-fuzz-long]": 1M.
// Z6M_MODEXP_FUZZ_N / Z6M_MODEXP_FUZZ_THREADS override the count and the thread count.

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <evmone/test/state/precompiles_gmp.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#include <zilk_core/core/crypto/modexp_gmp.hpp>

namespace {

using Bytes = std::vector<uint8_t>;
using Rng = std::mt19937_64;

constexpr size_t kShortN = 20'000;
constexpr size_t kLongN = 1'000'000;

// Classes the generator must reach (floors below).
enum Cls : size_t { kModZero, kModOne, kEven, kOdd, kPadded, kExpEmpty, kExpZero, kBaseGeMod, kBig, kLongExp, kShort, kNCls };
constexpr const char* kClsName[kNCls] = {"mod0", "mod1", "even", "odd", "padded", "exp-empty",
                                         "exp0", "base>=mod", "big", "long-exp", "short"};

struct Stats {
    std::atomic<size_t> cases{0}, mismatches{0};
    std::atomic<size_t> cls[kNCls]{};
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

size_t env_size(const char* name, size_t dflt) {
    const char* v = std::getenv(name);
    return v && *v ? static_cast<size_t>(std::strtoull(v, nullptr, 10)) : dflt;
}

size_t pick_len(Rng& rng, size_t cap) {
    static constexpr size_t kSizes[] = {0, 1, 2, 8, 31, 32, 33, 48, 63, 64, 65, 96, 128, 255, 256, 384, 512, 1024};
    const auto r = rng() % 16;
    size_t n = r < 6 ? kSizes[rng() % std::size(kSizes)] : r < 14 ? rng() % 65 : rng() % 1025;
    return std::min(n, cap);
}

void fill(Rng& rng, uint8_t* p, size_t n) {
    const auto mode = rng() % 8;
    for (size_t i = 0; i < n; ++i) {
        const auto x = static_cast<uint8_t>(rng());
        p[i] = static_cast<uint8_t>(mode == 0 ? 0 : mode == 1 ? 0xff : mode == 2 ? (rng() % 4 == 0 ? x : 0) : x);
    }
    if (n && mode == 3) p[0] = 0;  // leading zero byte
}

struct Case {
    Bytes in;
    size_t mod_len;
    unsigned cls_bits;
};

bool ge(const uint8_t* a, size_t an, const uint8_t* b, size_t bn) {  // big-endian a >= b
    while (an > bn) { if (*a) return true; ++a; --an; }
    while (bn > an) { if (*b) return false; ++b; --bn; }
    for (size_t i = 0; i < an; ++i) if (a[i] != b[i]) return a[i] > b[i];
    return true;
}

Case gen(Rng& rng) {
    // Big operands rarely: evmone's own code is the slow side of the comparison.
    const bool big = rng() % 64 == 0;
    const bool long_exp = !big && rng() % 16 == 0;  // 65..1024-byte exponent, modulus <= 64 bytes
    const size_t mod_len = big ? pick_len(rng, 1024) : pick_len(rng, long_exp ? 64 : 96);
    const size_t base_len = big ? pick_len(rng, 1024) : pick_len(rng, 96);
    size_t exp_len = long_exp ? 65 + rng() % 960 : pick_len(rng, 64);
    uint64_t exp_len_hdr = exp_len;
    if (rng() % 200 == 0) exp_len_hdr = 0xffffffffULL - (rng() % 3);  // huge exponent, truncated input

    Bytes in(96, 0);
    const uint64_t lens[3] = {base_len, exp_len_hdr, mod_len};
    for (size_t k = 0; k < 3; ++k)
        for (size_t i = 0; i < 8; ++i) in[32 * k + 31 - i] = static_cast<uint8_t>(lens[k] >> (8 * i));
    if (exp_len_hdr != exp_len) exp_len = std::min<size_t>(exp_len, 40);

    Bytes b(base_len), e(exp_len), m(mod_len);
    fill(rng, b.data(), b.size());
    fill(rng, e.data(), e.size());
    fill(rng, m.data(), m.size());
    const auto mm = rng() % 10;
    if (mod_len && mm == 0) { std::fill(m.begin(), m.end(), 0); m.back() = 1; }   // modulus 1
    if (mod_len && mm == 1) m.back() &= 0xfe;                                       // even
    if (mod_len && mm == 2) m.back() |= 1;                                          // odd
    if (mod_len && mm == 3) { std::fill(m.begin(), m.end(), 0); m[rng() % mod_len] = uint8_t(1u << (rng() % 8)); }
    if (mm == 4 && base_len >= mod_len) std::copy(m.begin(), m.end(), b.end() - static_cast<ptrdiff_t>(mod_len));
    if (exp_len && rng() % 10 == 0) std::fill(e.begin(), e.end(), 0);
    if (exp_len && rng() % 10 == 1) { std::fill(e.begin(), e.end(), 0); e.back() = 1; }

    in.insert(in.end(), b.begin(), b.end());
    in.insert(in.end(), e.begin(), e.end());
    in.insert(in.end(), m.begin(), m.end());
    if (rng() % 8 == 0) in.resize(in.size() + rng() % 40, static_cast<uint8_t>(rng()));  // trailing bytes
    bool short_in = false;
    if (rng() % 8 == 0 && in.size() > 0) {
        in.resize(rng() % (in.size() + 1));  // truncated: implicit zero bytes
        short_in = true;
    }

    unsigned c = 0;
    const size_t mod_off = 96 + base_len + static_cast<size_t>(std::min<uint64_t>(exp_len_hdr, 1u << 20));
    const size_t avail = in.size() > mod_off ? std::min(in.size() - mod_off, mod_len) : 0;
    Bytes me(mod_len, 0);
    if (avail) std::copy_n(in.begin() + static_cast<ptrdiff_t>(mod_off), avail, me.begin());
    const bool mzero = std::all_of(me.begin(), me.end(), [](uint8_t x) { return x == 0; });
    if (mzero) c |= 1u << kModZero;
    else {
        const bool one = std::all_of(me.begin(), me.end() - 1, [](uint8_t x) { return x == 0; }) && me.back() == 1;
        if (one) c |= 1u << kModOne;
        c |= 1u << ((me.back() & 1) ? kOdd : kEven);
        if (avail < mod_len) c |= 1u << kPadded;
        if (exp_len_hdr == 0) c |= 1u << kExpEmpty;
        else if (std::all_of(e.begin(), e.end(), [](uint8_t x) { return x == 0; })) c |= 1u << kExpZero;
        if (ge(b.data(), b.size(), me.data(), me.size())) c |= 1u << kBaseGeMod;
        if (mod_len >= 256) c |= 1u << kBig;
        if (exp_len_hdr > 64 && exp_len_hdr <= 1024) c |= 1u << kLongExp;
    }
    if (short_in) c |= 1u << kShort;
    return {std::move(in), mod_len, c};
}

void compare(const Case& k, Stats& st) {
    using namespace evmone::state;
    // GMP itself on every input, and the routed precompile (GMP above 32-byte moduli).
    Bytes oa(k.mod_len, 0xa5), ob(k.mod_len, 0x5a), oc(k.mod_len, 0x3c);
    const auto ra = expmod_execute_gmp(k.in.data(), k.in.size(), oa.data(), oa.size());
    const auto rb = expmod_execute_evmone(k.in.data(), k.in.size(), ob.data(), ob.size());
    const auto rc = expmod_execute(k.in.data(), k.in.size(), oc.data(), oc.size());
    const bool same = ra.status_code == rb.status_code && ra.output_size == rb.output_size && oa == ob &&
                      rc.status_code == rb.status_code && rc.output_size == rb.output_size && oc == ob;
    st.cases.fetch_add(1, std::memory_order_relaxed);
    for (size_t i = 0; i < kNCls; ++i)
        if (k.cls_bits & (1u << i)) st.cls[i].fetch_add(1, std::memory_order_relaxed);
    if (!same) {
        st.mismatches.fetch_add(1, std::memory_order_relaxed);
        if (!st.have_bad.exchange(true)) st.first_bad = hex(k.in);
    }
}

void diff_all(size_t n) {
    REQUIRE(silkworm::modexp_gmp::init());
    std::cout << "modexp gmp " << silkworm::modexp_gmp::version() << "\n";
    Stats st;
    const size_t hw = std::max(1u, std::thread::hardware_concurrency());
    const size_t threads = env_size("Z6M_MODEXP_FUZZ_THREADS", std::min<size_t>(hw, 64));
    std::vector<std::thread> pool;
    for (size_t t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            Rng rng(0x6d0d'0000ULL + 977 * t);
            for (size_t i = t; i < n; i += threads) compare(gen(rng), st);
        });
    }
    for (auto& th : pool) th.join();
    std::cout << "modexp diff: cases " << st.cases << " mismatches " << st.mismatches << " threads " << threads;
    for (size_t i = 0; i < kNCls; ++i) std::cout << " " << kClsName[i] << " " << st.cls[i];
    std::cout << "\n";
    INFO("first mismatch input: " << st.first_bad);
    REQUIRE(st.cases == n);
    REQUIRE(st.mismatches == 0);
    for (size_t i = 0; i < kNCls; ++i) {
        INFO("class " << kClsName[i]);
        CHECK(st.cls[i] > n / 1000);
    }
}

}  // namespace

TEST_CASE("modexp gmp: known answers and edge inputs", "[crypto][modexp]") {
    REQUIRE(silkworm::modexp_gmp::init());
    CHECK(std::string(silkworm::modexp_gmp::version()) == "6.3.0");
    using namespace evmone::state;
    // Header only, mod_len 3: zero output of mod_len.
    Bytes in(96, 0);
    in[95] = 3;
    Bytes out(3, 0xa5);
    auto r = expmod_execute_gmp(in.data(), in.size(), out.data(), out.size());
    CHECK(r.status_code == EVMC_SUCCESS);
    CHECK(r.output_size == 3);
    CHECK(out == Bytes(3, 0));
    // mod_len 0: empty output.
    Bytes in0(96, 0);
    r = expmod_execute_gmp(in0.data(), in0.size(), nullptr, 0);
    CHECK(r.status_code == EVMC_SUCCESS);
    CHECK(r.output_size == 0);
    // base 0, exp 0, mod 7: 0^0 = 1.
    Bytes z(96, 0);
    z[31] = 1;
    z[63] = 1;
    z[95] = 1;
    z.insert(z.end(), {0, 0, 7});
    Bytes o1(1, 0xa5);
    expmod_execute_gmp(z.data(), z.size(), o1.data(), 1);
    CHECK(o1[0] == 1);
}

TEST_CASE("modexp gmp: z6m_node refuses to start when GMP init fails", "[crypto][modexp]") {
    REQUIRE(std::filesystem::exists(Z6M_NODE_BIN));
    const auto dir = std::filesystem::temp_directory_path() / ("modexp-gmp-refuse-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    { std::ofstream(dir / "jwt.hex") << std::string(64, 'a'); }
    const auto db = dir / "store" / "state.mdbx";
    const auto err = dir / "err.txt";
    const std::string cmd = "Z6M_MODEXP_GMP_FAIL_INIT=1 '" Z6M_NODE_BIN "' --db '" + db.string() +
                            "' --jwt-secret '" + (dir / "jwt.hex").string() + "' >/dev/null 2>'" + err.string() + "'";
    const int status = std::system(cmd.c_str());
    std::ifstream in(err);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("stderr: " << text);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 1);
    CHECK(text.find("MODEXP backend (GMP) failed to initialize; refusing to start") != std::string::npos);
    CHECK_FALSE(std::filesystem::exists(dir / "store"));
    std::filesystem::remove_all(dir);
}

TEST_CASE("modexp gmp: same results as evmone (random + edge inputs)", "[crypto][modexp]") {
    diff_all(env_size("Z6M_MODEXP_FUZZ_N", kShortN));
}

TEST_CASE("modexp gmp: same results as evmone, 1M", "[.][modexp-fuzz-long]") {
    diff_all(env_size("Z6M_MODEXP_FUZZ_N", kLongN));
}
