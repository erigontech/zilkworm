// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Differential test: evmone's MODEXP on each x86 kernel the CPU has (portable intx, MULX/ADX,
// AVX-512 IFMA; each forced for every modulus size) and the node's routing must give the same
// status, output size and bytes. Reference: the portable kernel; independent reference: Python pow()
// on a fixed corpus (tools/modexp_ref_corpus.py).

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <tuple>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#include <evmone_precompiles/modexp_x86.hpp>
#include <evmone_precompiles/sha256.hpp>
#include <zilk_core/core/crypto/modexp_fuzz.hpp>
#include <zilk_core/core/crypto/modexp_native.hpp>

namespace {

using namespace modexp_fuzz;
namespace x86 = evmone::crypto::x86;
using Exec = evmone::state::ExecutionResult (*)(const uint8_t*, size_t, uint8_t*, size_t) noexcept;
using Out = std::tuple<evmc_status_code, size_t, Bytes>;

constexpr x86::Override kPortable{x86::Kernel::portable, {1, 1}};
constexpr x86::Override kForced[] = {
    {x86::Kernel::adx, {1, 1, SIZE_MAX}},  // schoolbook REDC only
    {x86::Kernel::adx, {1, 1, 1}},         // mont_large at every size
    {x86::Kernel::ifma, {1, 1}},
};

Out exec(const x86::Override* o, Exec fn, const Bytes& in, size_t mod_len) {
    x86::set_thread_override(o);
    Bytes out(mod_len, 0xa5);
    const auto r = fn(in.data(), in.size(), out.data(), out.size());
    x86::set_thread_override(nullptr);
    return {r.status_code, r.output_size, std::move(out)};
}

bool same(const Bytes& in, size_t mod_len) {
    using namespace evmone::state;
    const auto ref = exec(&kPortable, expmod_execute_evmone, in, mod_len);
    bool ok = exec(nullptr, expmod_execute, in, mod_len) == ref;
    for (const auto& o : kForced)
        if (o.cap <= x86::detected() && exec(&o, expmod_execute_evmone, in, mod_len) != ref) {
            ok = false;
            static std::atomic<int> shown{0};
            if (shown++ < 8)
                std::cout << "modexp x86 mismatch: kernel " << x86::name(o.cap) << " large_min "
                          << o.policy.large_min_words << " mod_len " << mod_len << "\n";
        }
    return ok;
}

Bytes encode(const Bytes& b, const Bytes& e, const Bytes& m) {
    Bytes in(96);
    for (size_t k = 0; k < 3; ++k) {
        const size_t len = k == 0 ? b.size() : k == 1 ? e.size() : m.size();
        for (size_t i = 0; i < 8; ++i) in[32 * k + 31 - i] = static_cast<uint8_t>(len >> (8 * i));
    }
    in.insert(in.end(), b.begin(), b.end());
    in.insert(in.end(), e.begin(), e.end());
    in.insert(in.end(), m.begin(), m.end());
    return in;
}

// Every modulus length 1..1024 (step), odd and even, exponents of 1 and 32 bytes.
size_t sweep(size_t step) {
    std::mt19937_64 rng{0x5eed};
    size_t bad = 0, n = 0;
    for (size_t len = 1; len <= 1024; len += step) {
        for (const size_t elen : {size_t{1}, size_t{32}}) {
            for (const bool odd : {true, false}) {
                Bytes b(len), e(elen), m(len);
                for (auto* v : {&b, &e, &m})
                    for (auto& x : *v) x = static_cast<uint8_t>(rng());
                m[0] |= 0x80;
                m[len - 1] = static_cast<uint8_t>(odd ? m[len - 1] | 1 : m[len - 1] & 0xfe);
                bad += !same(encode(b, e, m), len);
                ++n;
            }
        }
    }
    std::cout << "modexp x86 sweep: cases " << n << " mismatches " << bad << "\n";
    return bad;
}

void diff_all(size_t n) {
    REQUIRE(silkworm::modexp_native::init() != nullptr);
    std::cout << "modexp x86: cpu " << x86::name(x86::detected()) << ", node " << x86::name(x86::kernel()) << "\n";
    run("modexp x86 diff", n, [](const Case& k) { return same(k.in, k.mod_len); });
}

// Python pow() reference (tools/modexp_ref_corpus.py): recipes rebuilt here from splitmix64.
struct RefCase {
    uint64_t seed;
    uint16_t blen, elen, mlen, lzb, lze, lzm;
    uint8_t mkind, ekind;  // mod: 0 drawn, 1 odd, 2 even, 3 zero, 4 one; exp: 0 drawn, 1 zero
    uint64_t digest;       // sha256(output)[:8], big-endian
};
constexpr RefCase kRef[] = {
#include <zilk_core/core/crypto/modexp_ref_corpus.inc>
};

Bytes ref_input(const RefCase& c) {
    uint64_t st = c.seed;
    const auto next = [&st] {
        st += 0x9E3779B97F4A7C15ULL;
        uint64_t z = st;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    Bytes f[3];
    const size_t lens[3] = {c.blen, c.elen, c.mlen}, lz[3] = {c.lzb, c.lze, c.lzm};
    for (size_t k = 0; k < 3; ++k) {
        f[k].resize(lens[k]);
        for (auto& x : f[k]) x = static_cast<uint8_t>(next() >> 56);
        std::fill_n(f[k].begin(), std::min(lz[k], lens[k]), uint8_t{0});
    }
    if (c.ekind == 1) std::ranges::fill(f[1], uint8_t{0});
    if (auto& m = f[2]; !m.empty()) {
        if (c.mkind == 1) m.back() |= 1;
        if (c.mkind == 2) m.back() &= 0xfe;
        if (c.mkind == 3 || c.mkind == 4) std::ranges::fill(m, uint8_t{0});
        if (c.mkind == 4) m.back() = 1;
    }
    return encode(f[0], f[1], f[2]);
}

uint64_t digest8(const Bytes& out) {
    std::byte h[32];
    evmone::crypto::sha256(h, reinterpret_cast<const std::byte*>(out.data()), out.size());
    uint64_t d = 0;
    for (size_t i = 0; i < 8; ++i) d = d << 8 | std::to_integer<uint64_t>(h[i]);
    return d;
}

}  // namespace

TEST_CASE("modexp x86: every kernel matches Python pow on the reference corpus", "[crypto][modexp]") {
    using namespace evmone::state;
    struct Cfg {
        const char* name;
        x86::Override o;
    };
    const Cfg cfgs[] = {
        {"portable", {x86::Kernel::portable, {1, 1}}},
        {"adx schoolbook", {x86::Kernel::adx, {1, 1, SIZE_MAX}}},
        {"adx mont_large", {x86::Kernel::adx, {1, 1, 1}}},
        {"adx default", {x86::Kernel::adx, {1, 1}}},
        {"ifma", {x86::Kernel::ifma, {1, 1}}},
    };
    size_t checks = 0, bad = 0;
    for (size_t i = 0; i < std::size(kRef); ++i) {
        const auto& c = kRef[i];
        const Bytes in = ref_input(c);
        const auto judge = [&](const char* name, const Out& r) {
            ++checks;
            if (std::get<0>(r) == EVMC_SUCCESS && std::get<1>(r) == c.mlen && digest8(std::get<2>(r)) == c.digest) return;
            if (bad++ < 8) std::cout << "modexp ref mismatch: case " << i << " (" << name << ") mod_len " << c.mlen << "\n";
        };
        for (const auto& cfg : cfgs)
            if (cfg.o.cap <= x86::detected()) judge(cfg.name, exec(&cfg.o, expmod_execute_evmone, in, c.mlen));
        judge("node", exec(nullptr, expmod_execute, in, c.mlen));
    }
    std::cout << "modexp ref corpus (python pow): cases " << std::size(kRef) << " checks " << checks << " mismatches " << bad
              << "\n";
    CHECK(bad == 0);
}

TEST_CASE("modexp x86: startup check passes and keeps the CPU's best kernel", "[crypto][modexp]") {
    REQUIRE(silkworm::modexp_native::init() != nullptr);
    CHECK(x86::kernel() == x86::detected());
}

TEST_CASE("modexp x86: kernels agree on every modulus length (step 7)", "[crypto][modexp]") {
    CHECK(sweep(7) == 0);
}

TEST_CASE("modexp x86: kernels agree on every modulus length 1..1024", "[.][modexp-fuzz-long]") {
    CHECK(sweep(1) == 0);
}

TEST_CASE("modexp x86: kernels agree (random + edge inputs)", "[crypto][modexp]") {
    diff_all(env_size("Z6M_MODEXP_FUZZ_N", kShortN));
}

TEST_CASE("modexp x86: kernels agree, 1M", "[.][modexp-fuzz-long]") {
    diff_all(env_size("Z6M_MODEXP_FUZZ_N", kLongN));
}

TEST_CASE("modexp x86: a kernel failing its known answers is capped off", "[crypto][modexp]") {
    if (x86::detected() == x86::Kernel::portable) SKIP("no x86 kernel on this CPU");
    REQUIRE(std::filesystem::exists(Z6M_NODE_BIN));
    const auto dir = std::filesystem::temp_directory_path() / ("modexp-x86-kat-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    { std::ofstream(dir / "jwt.hex") << std::string(64, 'a'); }
    const auto err = dir / "err.txt";
    // The store path lies under a file: the node stops at the open, after the startup checks.
    const std::string cmd = std::string("EVMONE_MODEXP_SELFTEST_FAIL=") + x86::name(x86::detected()) + " '" Z6M_NODE_BIN
                            "' --db '" + (dir / "jwt.hex" / "state.mdbx").string() + "' --jwt-secret '" +
                            (dir / "jwt.hex").string() + "' >/dev/null 2>'" + err.string() + "'";
    [[maybe_unused]] const int status = std::system(cmd.c_str());  // Exit 1: the store does not open.
    std::ifstream in(err);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("stderr: " << text);
    const auto below = x86::name(static_cast<x86::Kernel>(static_cast<int>(x86::detected()) - 1));
    CHECK(text.find(std::string("MODEXP x86 kernel ") + below) != std::string::npos);
    std::filesystem::remove_all(dir);
}

TEST_CASE("modexp x86: ZILK_MODEXP_IFMA=0 caps the default to ADX", "[crypto][modexp]") {
    if (x86::detected() != x86::Kernel::ifma) SKIP("no IFMA CPU");
    REQUIRE(std::filesystem::exists(Z6M_NODE_BIN));
    const auto dir = std::filesystem::temp_directory_path() / ("modexp-x86-off-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    { std::ofstream(dir / "jwt.hex") << std::string(64, 'a'); }
    const auto err = dir / "err.txt";
    // The store path lies under a file: the node stops at the open, after the startup checks.
    const std::string cmd = "ZILK_MODEXP_IFMA=0 '" Z6M_NODE_BIN "' --db '" + (dir / "jwt.hex" / "state.mdbx").string() +
                            "' --jwt-secret '" + (dir / "jwt.hex").string() + "' >/dev/null 2>'" + err.string() + "'";
    [[maybe_unused]] const int status = std::system(cmd.c_str());  // Exit 1: the store does not open.
    std::ifstream in(err);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("stderr: " << text);
    CHECK(text.find("MODEXP x86 kernel adx (cpu best adx)") != std::string::npos);
    std::filesystem::remove_all(dir);
}
