// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Differential test: evmone's MODEXP on each x86 kernel the CPU has (portable intx, MULX/ADX,
// AVX-512 IFMA; each forced for every modulus size and core type), the node's routing, and GMP when
// built, must give the same status, output size and bytes. Reference: the portable kernel.

#include <atomic>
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
#include <zilk_core/core/crypto/modexp_fuzz.hpp>
#include <zilk_core/core/crypto/modexp_native.hpp>
#ifdef EVMONE_PRECOMPILES_GMP
#include <evmone/test/state/precompiles_gmp.hpp>
#endif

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
#ifdef EVMONE_PRECOMPILES_GMP
    ok = ok && exec(nullptr, expmod_execute_gmp, in, mod_len) == ref;
#endif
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

}  // namespace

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
    const std::string cmd = std::string("Z6M_MODEXP_KAT_FAIL=") + x86::name(x86::detected()) + " '" Z6M_NODE_BIN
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
