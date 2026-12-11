// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Differential test: the host's ecMul/ecPairing (evmone parsing + herumi/mcl arithmetic) must
// give evmone's status, output size and output bytes for every input.
// Default run: kShortN cases per precompile. Long run: "[bn254-fuzz-long]" (1M per precompile),
// Z6M_BN254_FUZZ_N / Z6M_BN254_FUZZ_THREADS override the count and the thread count; MCL_CPU=noadx forces
// mcl's portable Fp code (default: the BMI2/ADX JIT where the CPU has it).

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#include <evmone_precompiles/bn254.hpp>
#include <evmone_precompiles/pairing/bn254/utils.hpp>
#include <mcl/bn.hpp>
#include <zilk_core/core/crypto/bn254_mcl.hpp>

namespace {

using evmone::state::ExecutionResult;
using Exec = ExecutionResult (*)(const uint8_t*, size_t, uint8_t*, size_t) noexcept;
using Bytes = std::vector<uint8_t>;
using Rng = std::mt19937_64;

constexpr size_t kShortN = 20'000;
constexpr size_t kLongN = 1'000'000;

constexpr std::array<uint8_t, 32> kP{0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45,
                                     0xb6, 0x81, 0x81, 0x58, 0x5d, 0x97, 0x81, 0x6a, 0x91, 0x68, 0x71,
                                     0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47};
constexpr std::array<uint8_t, 32> kR{0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45,
                                     0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9,
                                     0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01};

void put_fp(uint8_t* be, const mcl::Fp& f) {
    mcl::fp::Block b;
    f.getBlock(b);
    for (size_t w = 0; w < 4; ++w) {
        const uint64_t u = w < b.n ? static_cast<uint64_t>(b.p[w]) : 0;
        for (size_t k = 0; k < 8; ++k) be[31 - 8 * w - k] = static_cast<uint8_t>(u >> (8 * k));
    }
}

void put_g1(uint8_t* out, mcl::G1 p) {
    if (p.isZero()) {
        std::memset(out, 0, 64);
        return;
    }
    p.normalize();
    put_fp(out, p.x);
    put_fp(out + 32, p.y);
}

// EVM order per Fp2: imaginary, real.
void put_g2(uint8_t* out, mcl::G2 q) {
    if (q.isZero()) {
        std::memset(out, 0, 128);
        return;
    }
    q.normalize();
    put_fp(out, q.x.b);
    put_fp(out + 32, q.x.a);
    put_fp(out + 64, q.y.b);
    put_fp(out + 96, q.y.a);
}

void rand_bytes(Rng& rng, uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(rng());
}

mcl::Fr rand_fr(Rng& rng) {
    uint8_t b[32];
    rand_bytes(rng, b, 32);
    mcl::Fr k;
    bool ok = false;
    k.setBigEndianMod(&ok, b, 32);
    return k;
}

mcl::G1 g1_gen() {
    mcl::G1 g;
    g.x = 1;
    g.y = 2;
    g.z = 1;
    return g;
}

mcl::G1 rand_g1(Rng& rng) {
    mcl::G1 p;
    mcl::G1::mul(p, g1_gen(), rand_fr(rng));
    return p;
}

// In G2: mapToG2 clears the cofactor.
mcl::G2 rand_g2(Rng& rng) {
    uint8_t b[32];
    rand_bytes(rng, b, 32);
    mcl::G2 q;
    mcl::hashAndMapToG2(q, b, sizeof(b));
    return q;
}

// On the twist, (almost surely) outside G2.
mcl::G2 rand_twist(Rng& rng) {
    for (;;) {
        uint8_t b[64];
        rand_bytes(rng, b, 64);
        mcl::Fp2 x, rhs, y;
        bool ok = false;
        x.a.setBigEndianMod(&ok, b, 32);
        x.b.setBigEndianMod(&ok, b + 32, 32);
        mcl::Fp2::sqr(rhs, x);
        rhs *= x;
        rhs += mcl::G2::b_;
        if (!mcl::Fp2::squareRoot(y, rhs)) continue;
        mcl::G2 q;
        q.x = x;
        q.y = y;
        q.z = 1;
        return q;
    }
}

// A 32-byte word of edge values: p, p + k, p - 1, 2^256 - 1, 0, random.
void edge_word(Rng& rng, uint8_t* w) {
    switch (rng() % 6) {
        case 0: std::copy(kP.begin(), kP.end(), w); break;
        case 1:
            std::copy(kP.begin(), kP.end(), w);
            w[31] = static_cast<uint8_t>(w[31] + 1 + rng() % 8);
            break;
        case 2:
            std::copy(kP.begin(), kP.end(), w);
            w[31] -= 1;
            break;
        case 3: std::memset(w, 0xff, 32); break;
        case 4: std::memset(w, 0, 32); break;
        default: rand_bytes(rng, w, 32); break;
    }
}

void mutate(Rng& rng, Bytes& d) {
    if (d.empty()) return;
    if (rng() % 2) {
        d[rng() % d.size()] ^= static_cast<uint8_t>(1u << (rng() % 8));
    } else if (d.size() >= 32) {
        edge_word(rng, d.data() + 32 * (rng() % (d.size() / 32)));
    }
}

// Sometimes truncate or extend (zeros or random bytes).
void tweak_length(Rng& rng, Bytes& d, unsigned one_in) {
    if (rng() % one_in) return;
    const size_t n = rng() % (d.size() + 65);
    const size_t old = d.size();
    d.resize(n);
    if (n > old && rng() % 2) rand_bytes(rng, d.data() + old, n - old);
}

Bytes ecmul_case(Rng& rng) {
    Bytes d(96);
    switch (rng() % 8) {
        case 0: break;  // (0,0)
        case 1: put_g1(d.data(), g1_gen()); break;
        default: put_g1(d.data(), rand_g1(rng)); break;
    }
    uint8_t* s = d.data() + 64;
    switch (rng() % 10) {
        case 0: break;
        case 1: s[31] = static_cast<uint8_t>(rng() % 4); break;
        case 2: std::copy(kR.begin(), kR.end(), s); s[31] = static_cast<uint8_t>(s[31] - 1 + rng() % 3); break;
        case 3: std::copy(kR.begin(), kR.end(), s); s[0] = static_cast<uint8_t>(s[0] + 0x30 * (1 + rng() % 4)); break;
        case 4: std::memset(s, 0xff, 32); break;
        case 5: rand_bytes(rng, s + 24, 8); break;
        case 6: std::copy(kP.begin(), kP.end(), s); break;
        default: rand_bytes(rng, s, 32); break;
    }
    if (rng() % 4 == 0) mutate(rng, d);
    tweak_length(rng, d, 16);
    return d;
}

// The class of the case this thread made last: kTwist = valid pairs but one G2 on the twist outside G2
// (must fail), kOne = a clean product-1 input of G2 subgroup points (must give 1).
enum CaseClass { kOther, kTwist, kOne };
thread_local CaseClass tl_class = kOther;

Bytes ecpairing_case(Rng& rng) {
    tl_class = kOther;
    const size_t n = rng() % 8 == 0 ? 0 : 1 + rng() % 4;
    Bytes d(192 * n);
    if (n && rng() % 8 == 0) {
        const size_t bad = rng() % n;
        for (size_t i = 0; i < n; ++i) {
            put_g1(d.data() + 192 * i, rand_g1(rng));
            put_g2(d.data() + 192 * i + 64, i == bad ? rand_twist(rng) : rand_g2(rng));
        }
        tl_class = kTwist;
        return d;
    }
    bool one = false;
    if (n >= 2 && rng() % 2) {
        one = true;
        // A product that is 1: e(a_i G, b_i Q) for i < n-1, then e(-(sum a_i b_i) G, Q).
        const mcl::G2 q = rand_g2(rng);
        mcl::Fr sum = 0;
        for (size_t i = 0; i + 1 < n; ++i) {
            const mcl::Fr a = rand_fr(rng), b = rand_fr(rng);
            sum += a * b;
            mcl::G1 p;
            mcl::G2 bq;
            mcl::G1::mul(p, g1_gen(), a);
            mcl::G2::mul(bq, q, b);
            put_g1(d.data() + 192 * i, p);
            put_g2(d.data() + 192 * i + 64, bq);
        }
        mcl::Fr neg;
        mcl::Fr::neg(neg, sum);
        mcl::G1 p;
        mcl::G1::mul(p, g1_gen(), neg);
        put_g1(d.data() + 192 * (n - 1), p);
        put_g2(d.data() + 192 * (n - 1) + 64, q);
    } else {
        for (size_t i = 0; i < n; ++i) {
            uint8_t* pair = d.data() + 192 * i;
            switch (rng() % 20) {
                case 0: case 1: break;  // zero G1
                case 2: {               // x = 0: (0, +-sqrt(3)) if 3 is a square, else off the curve
                    mcl::Fp y;
                    if (mcl::Fp::squareRoot(y, mcl::Fp(3))) {
                        if (rng() % 2) mcl::Fp::neg(y, y);
                        put_fp(pair + 32, y);
                    } else {
                        rand_bytes(rng, pair + 32, 32);
                    }
                    break;
                }
                default: put_g1(pair, rand_g1(rng)); break;
            }
            switch (rng() % 20) {
                case 0: case 1: break;  // zero G2
                case 2: case 3: put_g2(pair + 64, rand_twist(rng)); break;
                case 4: rand_bytes(rng, pair + 64, 128); break;
                case 5: put_g2(pair + 64, rand_g2(rng)); std::memset(pair + 64 + 64 * (rng() % 2), 0, 64); break;
                default: put_g2(pair + 64, rand_g2(rng)); break;
            }
        }
    }
    bool mutated = false;
    if (n && rng() % 5 == 0) mutate(rng, d), mutated = true;
    const size_t size = d.size();
    tweak_length(rng, d, 32);
    if (one && !mutated && d.size() == size) tl_class = kOne;
    return d;
}

struct Stats {
    std::atomic<size_t> cases{0}, mismatches{0}, ok{0}, fail{0}, ones{0};
    std::atomic<size_t> twist{0}, twist_fail{0}, one{0}, one_ok{0};  // ecpairing classes, by evmone's verdict
    std::string first_bad;  // hex input of the first mismatch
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

void compare(Exec ours, Exec ref, const Bytes& d, Stats& st) {
    std::array<uint8_t, 64> oa{}, ob{};
    oa.fill(0xa5);
    ob.fill(0x5a);
    const auto ra = ours(d.data(), d.size(), oa.data(), oa.size());
    const auto rb = ref(d.data(), d.size(), ob.data(), ob.size());
    const bool same = ra.status_code == rb.status_code && ra.output_size == rb.output_size &&
                      std::equal(oa.begin(), oa.begin() + static_cast<ptrdiff_t>(ra.output_size), ob.begin());
    st.cases.fetch_add(1, std::memory_order_relaxed);
    (rb.status_code == EVMC_SUCCESS ? st.ok : st.fail).fetch_add(1, std::memory_order_relaxed);
    if (rb.status_code == EVMC_SUCCESS && rb.output_size == 32 && ob[31] == 1)
        st.ones.fetch_add(1, std::memory_order_relaxed);
    const bool ref_one = rb.status_code == EVMC_SUCCESS && rb.output_size == 32 && ob[31] == 1;
    if (tl_class == kTwist) {
        st.twist.fetch_add(1, std::memory_order_relaxed);
        if (rb.status_code != EVMC_SUCCESS) st.twist_fail.fetch_add(1, std::memory_order_relaxed);
    } else if (tl_class == kOne) {
        st.one.fetch_add(1, std::memory_order_relaxed);
        if (ref_one) st.one_ok.fetch_add(1, std::memory_order_relaxed);
    }
    if (!same) {
        st.mismatches.fetch_add(1, std::memory_order_relaxed);
        if (!st.have_bad.exchange(true)) st.first_bad = hex(d);
    }
}

size_t env_size(const char* name, size_t dflt) {
    const char* v = std::getenv(name);
    return v && *v ? static_cast<size_t>(std::strtoull(v, nullptr, 10)) : dflt;
}

template <class Gen>
void run(const char* name, Exec ours, Exec ref, Gen gen, size_t n, Stats& st) {
    const size_t hw = std::max(1u, std::thread::hardware_concurrency());
    const size_t threads = env_size("Z6M_BN254_FUZZ_THREADS", std::min<size_t>(hw, 64));
    std::vector<std::thread> pool;
    for (size_t t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            Rng rng(0xb254'0000ULL + 977 * t + std::hash<std::string>{}(name));
            for (size_t i = t; i < n; i += threads) {
                tl_class = kOther;
                const Bytes d = gen(rng);
                compare(ours, ref, d, st);
            }
        });
    }
    for (auto& th : pool) th.join();
    std::cout << "bn254 diff " << name << ": cases " << st.cases << " mismatches " << st.mismatches
              << " ok " << st.ok << " fail " << st.fail << " ones " << st.ones << " threads " << threads
              << " | twist-not-G2 cases " << st.twist << " rejected " << st.twist_fail << ", G2 product-1 cases " << st.one
              << " gave 1 " << st.one_ok << "\n";
}

void diff_all(size_t n) {
    REQUIRE(silkworm::bn254_mcl::init());
    std::cout << "bn254 mcl fp path " << silkworm::bn254_mcl::fp_path() << " cpu type " << mcl::bint::getCpuType()
              << " MCL_CPU=" << (std::getenv("MCL_CPU") ? std::getenv("MCL_CPU") : "") << "\n";
    using namespace evmone::state;
    {
        Stats st;
        run("ecmul", ecmul_execute, ecmul_execute_evmone, ecmul_case, n, st);
        INFO("first mismatch input: " << st.first_bad);
        REQUIRE(st.cases == n);
        REQUIRE(st.mismatches == 0);
        CHECK(st.ok > n / 2);
        CHECK(st.fail > n / 50);
    }
    {
        Stats st;
        run("ecpairing", ecpairing_execute, ecpairing_execute_evmone, ecpairing_case, n, st);
        INFO("first mismatch input: " << st.first_bad);
        REQUIRE(st.cases == n);
        REQUIRE(st.mismatches == 0);
        CHECK(st.ones > n / 5);
        CHECK(st.twist > n / 20);
        CHECK(st.twist_fail == st.twist);
        CHECK(st.one > n / 10);
        CHECK(st.one_ok == st.one);
        CHECK(st.ok - st.ones > n / 10);
        CHECK(st.fail > n / 20);
    }
}

Bytes from_hex(const char* s) {
    Bytes d;
    for (; s[0] && s[1]; s += 2) d.push_back(static_cast<uint8_t>(std::stoi(std::string(s, 2), nullptr, 16)));
    return d;
}

}  // namespace

// First in the file: the first use may race with the lazy init.
TEST_CASE("bn254 mcl: concurrent first use", "[crypto][bn254]") {
    Bytes d(96);
    d[31] = 1;
    d[63] = 2;
    d[95] = 3;
    std::vector<std::thread> pool;
    std::atomic<int> bad{0};
    for (int t = 0; t < 8; ++t) {
        pool.emplace_back([&] {
            std::array<uint8_t, 64> a{}, b{};
            const auto ra = evmone::state::ecmul_execute(d.data(), d.size(), a.data(), a.size());
            const auto rb = evmone::state::ecmul_execute_evmone(d.data(), d.size(), b.data(), b.size());
            if (ra.status_code != EVMC_SUCCESS || ra.output_size != 64 || rb.output_size != 64 || a != b) ++bad;
        });
    }
    for (auto& th : pool) th.join();
    REQUIRE(bad == 0);
    REQUIRE(silkworm::bn254_mcl::init());
}

TEST_CASE("bn254 mcl: EIP-196/197 vectors", "[crypto][bn254]") {
    using namespace evmone::state;
    std::array<uint8_t, 64> out{};
    // [2](1,2)
    auto d = from_hex(
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000000000000000000000000000000000000000000002"
        "0000000000000000000000000000000000000000000000000000000000000002");
    auto r = ecmul_execute(d.data(), d.size(), out.data(), out.size());
    REQUIRE(r.status_code == EVMC_SUCCESS);
    REQUIRE(Bytes(out.begin(), out.end()) ==
            from_hex("030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3"
                     "15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4"));
    // e(G1, G2) * e(-G1, G2) == 1 (EIP-197 G2 generator)
    d = from_hex(
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000000000000000000000000000000000000000000002"
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
        "0000000000000000000000000000000000000000000000000000000000000001"
        "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45"
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa");
    std::array<uint8_t, 32> one{};
    r = ecpairing_execute(d.data(), d.size(), one.data(), one.size());
    REQUIRE(r.status_code == EVMC_SUCCESS);
    REQUIRE(r.output_size == 32);
    REQUIRE(one[31] == 1);
    // a single e(G1, G2) != 1
    d.resize(192);
    r = ecpairing_execute(d.data(), d.size(), one.data(), one.size());
    REQUIRE(r.status_code == EVMC_SUCCESS);
    REQUIRE(one[31] == 0);
}

#ifndef Z6M_NODE_BIN
#define Z6M_NODE_BIN ""
#endif

TEST_CASE("bn254 mcl: z6m_node refuses to start when mcl init fails", "[crypto][bn254]") {
    REQUIRE(std::filesystem::exists(Z6M_NODE_BIN));
    const auto dir = std::filesystem::temp_directory_path() / ("bn254-mcl-refuse-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    { std::ofstream(dir / "jwt.hex") << std::string(64, 'a'); }
    const auto db = dir / "store" / "state.mdbx";
    const auto err = dir / "err.txt";
    const std::string cmd = "Z6M_BN254_MCL_FAIL_INIT=1 '" Z6M_NODE_BIN "' --db '" + db.string() + "' --jwt-secret '" +
                            (dir / "jwt.hex").string() + "' >/dev/null 2>'" + err.string() + "'";
    const int status = std::system(cmd.c_str());
    std::ifstream in(err);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("stderr: " << text);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 1);
    CHECK(text.find("BN254 backend (herumi/mcl) failed to initialize; refusing to start") != std::string::npos);
    CHECK_FALSE(std::filesystem::exists(dir / "store"));  // refused before the store is opened
    std::filesystem::remove_all(dir);
}

// Points of the twist's small cofactor orders (h = 2p - r = 10069 * 5864401 * ...): T = [r*h/l]R, then
// [k]T and Q + [k]T (Q in G2). None is in G2; evmone (incomplete projective add in its subgroup check)
// and mcl (complete add) must refuse each one identically.
TEST_CASE("bn254 mcl: G2 cofactor-torsion points, mcl vs evmone", "[crypto][bn254]") {
    REQUIRE(silkworm::bn254_mcl::init());
    const mpz_class& p = mcl::Fp::getOp().mp;
    const mpz_class& r = mcl::Fr::getOp().mp;
    const mpz_class n = r * (p * 2 - r);  // #E'(Fp2)
    Rng rng(254);
    Stats st;
    size_t pts = 0;
    for (const uint64_t l : {uint64_t{10069}, uint64_t{5864401}, uint64_t{10069} * 5864401}) {
        mcl::G2 t;
        do mcl::G2::mul(t, rand_twist(rng), n / mcl::Unit{l});
        while (t.isZero());
        mcl::G2 lt;
        mcl::G2::mul(lt, t, static_cast<int64_t>(l));
        REQUIRE(lt.isZero());  // T has order l
        for (int64_t k = 1; k <= 16; ++k) {
            mcl::G2 kt;
            mcl::G2::mul(kt, t, k);
            for (int variant = 0; variant < 4; ++variant) {
                mcl::G2 q = kt;
                if (variant >= 1) q += rand_g2(rng);  // Q + [k]T
                Bytes d(variant == 3 ? 384 : 192);
                if (variant != 2) put_g1(d.data(), rand_g1(rng));  // variant 2: G1 at infinity
                put_g2(d.data() + 64, q);
                if (variant == 3) {  // a valid pair first
                    put_g1(d.data() + 192, rand_g1(rng));
                    put_g2(d.data() + 256, rand_g2(rng));
                    std::swap_ranges(d.begin(), d.begin() + 192, d.begin() + 192);
                }
                compare(evmone::state::ecpairing_execute, evmone::state::ecpairing_execute_evmone, d, st);
                ++pts;
            }
        }
    }
    std::cout << "bn254 torsion: cases " << st.cases << " mismatches " << st.mismatches << " evmone refused " << st.fail
              << "\n";
    INFO("first mismatch input: " << st.first_bad);
    REQUIRE(st.cases == pts);
    REQUIRE(st.mismatches == 0);
    REQUIRE(st.fail == pts);
}

TEST_CASE("bn254 mcl: same results as evmone (random + edge inputs)", "[crypto][bn254]") {
    diff_all(env_size("Z6M_BN254_FUZZ_N", kShortN));
}

TEST_CASE("bn254 mcl: same results as evmone, 1M per precompile", "[.][bn254-fuzz-long]") {
    diff_all(env_size("Z6M_BN254_FUZZ_N", kLongN));
}

// Where a 2-pair ecPairing spends its time: evmone's decode/validation vs mcl's math.
TEST_CASE("bn254 mcl: 2-pair ecPairing cost split", "[.][bn254-bench]") {
    namespace bn = evmone::crypto::bn254;
    REQUIRE(silkworm::bn254_mcl::init());
    Rng rng(7);
    constexpr int kInputs = 64, kReps = 20;
    std::vector<Bytes> ins;
    while (ins.size() < kInputs) {
        Bytes d(384);
        for (size_t i = 0; i < 2; ++i) {
            put_g1(d.data() + 192 * i, rand_g1(rng));
            put_g2(d.data() + 192 * i + 64, rand_g2(rng));
        }
        ins.push_back(d);
    }
    using Clock = std::chrono::steady_clock;
    auto time_us = [&](auto&& f) {
        std::vector<double> v;
        for (int r = 0; r < kReps; ++r) {
            const auto t0 = Clock::now();
            for (const auto& d : ins) f(d);
            v.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / kInputs);
        }
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    };
    std::atomic<int> sink{0};
    auto parse = [](const Bytes& d, size_t i, bn::AffinePoint& p, bn::ExtPoint& q) {
        const uint8_t* b = d.data() + 192 * i;
        p = *bn::AffinePoint::from_bytes(std::span<const uint8_t, 64>{b, 64});
        q = bn::ExtPoint{bn::Fq2({*bn::Fq::from_bytes(std::span<const uint8_t, 32>{b + 96, 32}),
                                  *bn::Fq::from_bytes(std::span<const uint8_t, 32>{b + 64, 32})}),
                         bn::Fq2({*bn::Fq::from_bytes(std::span<const uint8_t, 32>{b + 160, 32}),
                                  *bn::Fq::from_bytes(std::span<const uint8_t, 32>{b + 128, 32})})};
    };
    const double total = time_us([&](const Bytes& d) {
        std::array<uint8_t, 32> o{};
        sink += evmone::state::ecpairing_execute(d.data(), d.size(), o.data(), o.size()).output_size > 0;
    });
    const double decode = time_us([&](const Bytes& d) {
        bn::AffinePoint p;
        bn::ExtPoint q;
        for (size_t i = 0; i < 2; ++i) parse(d, i, p, q), sink += p.x == 0;
    });
    const double g1 = time_us([&](const Bytes& d) {
        bn::AffinePoint p;
        bn::ExtPoint q;
        for (size_t i = 0; i < 2; ++i) parse(d, i, p, q), sink += bn::validate(p);
    }) - decode;
    const double twist = time_us([&](const Bytes& d) {
        bn::AffinePoint p;
        bn::ExtPoint q;
        for (size_t i = 0; i < 2; ++i) parse(d, i, p, q), sink += bn::is_on_twisted_curve(q);
    }) - decode;
    const double sub = time_us([&](const Bytes& d) {
        bn::AffinePoint p;
        bn::ExtPoint q;
        for (size_t i = 0; i < 2; ++i) parse(d, i, p, q), sink += bn::g2_subgroup_check(q);
    }) - decode;
    const double mcl_full = time_us([&](const Bytes& d) {
        sink += silkworm::bn254_mcl::pairing_check(d.data(), 2).value_or(false);
    });
    const double mcl_order = time_us([&](const Bytes& d) {
        for (size_t i = 0; i < 2; ++i) {
            mcl::G2 q;
            const uint8_t* b = d.data() + 192 * i + 64;
            bool ok = false;
            q.x.b.setBigEndianMod(&ok, b, 32);
            q.x.a.setBigEndianMod(&ok, b + 32, 32);
            q.y.b.setBigEndianMod(&ok, b + 64, 32);
            q.y.a.setBigEndianMod(&ok, b + 96, 32);
            q.z = 1;
            sink += q.isValidOrder();
        }
    });
    std::cout << "bn254 2-pair us: total " << total << " decode " << decode << " g1_validate " << g1 << " twist " << twist
              << " g2_subgroup(evmone) " << sub << " mcl_full(decode+checks+math) " << mcl_full << " | mcl generic order check x2 " << mcl_order
              << " (sink " << sink << ")\n";
}
