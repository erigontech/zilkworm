// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Microbenchmark of the node's crypto primitives with realistic mainnet inputs:
// keccak-256 (scalar + the shipped 4-way AVX2 batch, ethash::keccak256_x4 from
// evmone_precompiles/keccak4.cpp), secp256k1 ecrecover, sha256, ripemd160,
// blake2f, modexp.
//
//   crypto_bench [iters]
//   crypto_bench --pcalls <file> [reps]   file lines: <precompile addr dec> <input hex> <output hex>
//   crypto_bench --ecrecover [sigs] [reps]  us/recovery: libsecp256k1, evmmax, ECRECOVER (median of reps)
//   crypto_bench --modexp-corpus <file> [reps]  file lines: <block> <input hex> <output hex>
//   crypto_bench --modexp-sizes [reps]      us/call per MODEXP backend by modulus size
//
// Prints ns/call for each primitive and a per-block estimate from a mainnet
// count table (~300 txs, ~30 Mgas).

#include <evmone_precompiles/blake2b.hpp>
#include <evmone_precompiles/keccak.hpp>
#include <evmone_precompiles/keccak4.hpp>
#include <evmone_precompiles/modexp.hpp>
#include <evmone_precompiles/modexp_x86.hpp>
#include <evmone_precompiles/ripemd160.hpp>
#include <evmone_precompiles/sha256.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/crypto/ecdsa.h>
#include <zilk_core/core/crypto/ecdsa_backends.hpp>
#include <zilk_core/core/execution/precompile.hpp>
#include <evmone/test/state/precompiles.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#ifdef EVMONE_PRECOMPILES_GMP
#include <evmone/test/state/precompiles_gmp.hpp>
#endif
#ifdef ZILK_BLAKE2F_FAST
#include <zilk_core/core/crypto/blake2f_simd.hpp>
#endif
#include <fstream>
#include <map>
#include <string>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

#ifdef __x86_64__
#include <cpuid.h>
#include <immintrin.h>
#endif

using namespace silkworm;
using namespace std::chrono;
using Clock = steady_clock;

namespace {


double ns_per(Clock::time_point t0, Clock::time_point t1, uint64_t n) noexcept {
    return double(duration_cast<nanoseconds>(t1 - t0).count()) / double(n);
}


// Differential check: x4 vs scalar, random sizes and offsets.
bool check_keccak_x4() {
    std::mt19937_64 rng{0xC0FFEE};
    std::vector<std::vector<uint8_t>> pool(4);
    size_t sizes[4];
    std::vector<uint8_t> buf[4];
    for (unsigned round = 0; round < 2000; ++round) {
        for (unsigned l = 0; l < 4; ++l) {
            sizes[l] = rng() % 600;  // covers empty .. multi-block
            buf[l].resize(sizes[l] + 16);
            for (auto& b : buf[l]) b = uint8_t(rng());
            pool[l] = buf[l];
        }
        // unaligned pointers on purpose
        const uint8_t* dp[4];
        size_t sp[4];
        ethash::hash256 got[4], want[4];
        for (unsigned l = 0; l < 4; ++l) {
            dp[l] = pool[l].data() + (rng() % 8);
            sp[l] = sizes[l];
            want[l] = ethash::keccak256(dp[l], sp[l]);
        }
        ethash::keccak256_x4(dp, sp, got);
        for (unsigned l = 0; l < 4; ++l) {
            if (std::memcmp(got[l].bytes, want[l].bytes, 32) != 0) {
                std::printf("keccak_x4 MISMATCH round %u lane %u size %zu\n", round, l, sp[l]);
                return false;
            }
        }
    }
    // Known-answer: keccak256("")
    ethash::hash256 empty_want = ethash::keccak256(nullptr, 0);
    const uint8_t* dp[4] = {nullptr, nullptr, nullptr, nullptr};
    size_t sp[4] = {0, 0, 0, 0};
    ethash::hash256 got[4];
    ethash::keccak256_x4(dp, sp, got);
    for (unsigned l = 0; l < 4; ++l) {
        if (std::memcmp(got[l].bytes, empty_want.bytes, 32) != 0) {
            std::printf("keccak_x4 KAT(empty) MISMATCH lane %u\n", l);
            return false;
        }
    }
    return true;
}

uint64_t iters = 200000;

struct Input {
    std::vector<uint8_t> bytes;
};

std::vector<Input> make_inputs(size_t size, unsigned count) {
    std::mt19937_64 rng{0x5eed + size};
    std::vector<Input> v(count);
    for (auto& in : v) {
        in.bytes.resize(size);
        for (auto& b : in.bytes) b = uint8_t(rng());
        if (size == 20) {
            // realistic-ish: keep it random, fine
        }
    }
    return v;
}

void bench_keccak_scalar(size_t size) {
    auto in = make_inputs(size, 512);
    uint64_t n = 0;
    ethash::hash256 sink{};
    auto t0 = Clock::now();
    while (n < iters) {
        for (auto& i : in) {
            sink = ethash::keccak256(i.bytes.data(), i.bytes.size());
            ++n;
        }
    }
    auto t1 = Clock::now();
    volatile auto keep = sink.bytes[0];
    (void)keep;
    std::printf("keccak256 scalar  size %5zu : %8.1f ns/call\n", size, ns_per(t0, t1, n));
}

void bench_keccak_x4(size_t size) {
    auto in = make_inputs(size, 512);
    uint64_t n = 0;
    const uint8_t* dp[4];
    size_t sp[4];
    ethash::hash256 out[4];
    // 512 inputs, 4 lanes each round
    const uint64_t rounds = (iters + 3) / 4;
    auto t0 = Clock::now();
    for (uint64_t r = 0; r < rounds; ++r) {
        for (unsigned l = 0; l < 4; ++l) {
            const auto& i = in[(r * 4 + l) % in.size()];
            dp[l] = i.bytes.data();
            sp[l] = i.bytes.size();
        }
        ethash::keccak256_x4(dp, sp, out);
        n += 4;
    }
    auto t1 = Clock::now();
    volatile auto keep = out[0].bytes[0];
    (void)keep;
    std::printf("keccak256 x4 avx2  size %5zu : %8.1f ns/call\n", size, ns_per(t0, t1, n));
}

// Realistic mix of trie node encodings (from a fold: short ext/leaf, branch,
// large 16-child branch). Per-block estimate uses the count table below.
void bench_ecrecover() {
    // Real mainnet signature (from precompile_benchmark.cpp input).
    const auto input{*from_hex(
        "18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c0000000000000000000000000000"
        "00000000000000000000000000000000001c73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9a"
        "a6a5a75feeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549")};
    const auto r{precompile::ecrec_run(input)};
    if (!r || r->empty()) {
        std::printf("ecrecover FAILED to recover\n");
        return;
    }
    uint64_t n = 0;
    auto t0 = Clock::now();
    while (n < std::max<uint64_t>(iters / 100, 2000)) {  // ~50 us/call
        (void)precompile::ecrec_run(input);
        ++n;
    }
    auto t1 = Clock::now();
    std::printf("ecrecover libsecp256k1  : %9.2f us/call\n", ns_per(t0, t1, n) / 1000.0);
}

void bench_sha256(size_t size) {
    auto in = make_inputs(size, 512);
    uint64_t n = 0;
    std::array<std::byte, 32> sink{};
    auto t0 = Clock::now();
    while (n < iters) {
        for (auto& i : in) {
            evmone::crypto::sha256(sink.data(), reinterpret_cast<const std::byte*>(i.bytes.data()), size);
            ++n;
        }
    }
    auto t1 = Clock::now();
    std::printf("sha256 (SHA-NI)   size %5zu : %8.1f ns/call\n", size, ns_per(t0, t1, n));
}

void bench_ripemd160(size_t size) {
    auto in = make_inputs(size, 512);
    uint64_t n = 0;
    std::array<std::byte, 20> sink{};
    auto t0 = Clock::now();
    while (n < iters) {
        for (auto& i : in) {
            evmone::crypto::ripemd160(reinterpret_cast<std::byte*>(sink.data()),
                                      reinterpret_cast<const std::byte*>(i.bytes.data()), size);
            ++n;
        }
    }
    auto t1 = Clock::now();
    std::printf("ripemd160         size %5zu : %8.1f ns/call\n", size, ns_per(t0, t1, n));
}

void bench_blake2f() {
    // rounds=12, one compress (the common call shape).
    uint64_t h[8], m[16], t[2] = {0, 0};
    std::mt19937_64 rng{1};
    for (auto& x : h) x = rng();
    for (auto& x : m) x = rng();
    uint64_t n = 0;
    auto t0 = Clock::now();
    while (n < iters) {
        evmone::crypto::blake2b_compress(12, h, m, t, false);
        ++n;
    }
    auto t1 = Clock::now();
    std::printf("blake2f r=12              : %8.1f ns/call\n", ns_per(t0, t1, n));
}

void bench_modexp(size_t base_len, size_t exp_len, size_t mod_len) {
    std::mt19937_64 rng{2};
    std::vector<uint8_t> base(base_len), exp(exp_len), mod(mod_len);
    for (auto& b : base) b = uint8_t(rng());
    for (auto& b : exp) b = uint8_t(rng());
    for (auto& b : mod) b = uint8_t(rng());
    mod[0] |= 0x80;  // keep the modulus in the top size class
    std::vector<uint8_t> out(mod_len);
    uint64_t n = 0;
    const uint64_t it = std::max<uint64_t>(iters / 50, 500);
    auto t0 = Clock::now();
    while (n < it) {
        evmone::crypto::modexp(base, exp, mod, out.data());
        ++n;
    }
    auto t1 = Clock::now();
    std::printf("modexp %zu/%zu/%zu        : %9.2f us/call\n", base_len, exp_len, mod_len,
                ns_per(t0, t1, n) / 1000.0);
}

// Host backends vs evmone's code, same inputs.
#ifdef ZILK_BLAKE2F_FAST
void bench_blake2f_kernel(const char* name, silkworm::blake2f_simd::Compress fn) {
    uint64_t h[8], m[16], t[2] = {0, 0};
    std::mt19937_64 rng{1};
    for (auto& x : h) x = rng();
    for (auto& x : m) x = rng();
    uint64_t n = 0;
    auto t0 = Clock::now();
    while (n < iters) {
        fn(12, h, m, t, false);
        ++n;
    }
    auto t1 = Clock::now();
    std::printf("blake2f r=12 %-12s : %8.1f ns/call (h0 %016llx)\n", name, ns_per(t0, t1, n),
                static_cast<unsigned long long>(h[0]));
}
#endif

void bench_blake2f_precompile() {
    std::vector<uint8_t> in(213), out(64);
    std::mt19937_64 rng{3};
    for (auto& b : in) b = uint8_t(rng());
    in[0] = in[1] = in[2] = 0;
    in[3] = 12;
    in[212] = 1;
    uint64_t n = 0;
    auto t0 = Clock::now();
    while (n < iters) {
        evmone::state::blake2bf_execute(in.data(), in.size(), out.data(), out.size());
        in[100] ^= out[0];
        ++n;
    }
    auto t1 = Clock::now();
    std::printf("blake2f precompile r=12   : %8.1f ns/call\n", ns_per(t0, t1, n));
}

void bench_modexp_precompile(size_t base_len, size_t exp_len, size_t mod_len) {
    std::mt19937_64 rng{4};
    std::vector<uint8_t> in(96 + base_len + exp_len + mod_len);
    in[31] = uint8_t(base_len), in[30] = uint8_t(base_len >> 8);
    in[63] = uint8_t(exp_len), in[62] = uint8_t(exp_len >> 8);
    in[95] = uint8_t(mod_len), in[94] = uint8_t(mod_len >> 8);
    for (size_t i = 96; i < in.size(); ++i) in[i] = uint8_t(rng());
    if (exp_len == 3) in[96 + base_len] = 1, in[97 + base_len] = 0, in[98 + base_len] = 1;  // 65537
    in[96 + base_len + exp_len] |= 0x80;
    in.back() |= 1;  // odd modulus (RSA, field primes)
    std::vector<uint8_t> oa(mod_len), ob(mod_len);
    using Exec = evmone::state::ExecutionResult (*)(const uint8_t*, size_t, uint8_t*, size_t) noexcept;
    auto time = [&](Exec fn, std::vector<uint8_t>& out) {
        const uint64_t it = std::max<uint64_t>(iters / (mod_len * exp_len / 64 + 50), 200);
        auto t0 = Clock::now();
        for (uint64_t n = 0; n < it; ++n) fn(in.data(), in.size(), out.data(), out.size());
        return ns_per(t0, Clock::now(), it) / 1000.0;
    };
    const double ev = time(evmone::state::expmod_execute_evmone, oa);
#ifdef EVMONE_PRECOMPILES_GMP
    const double cur = time(evmone::state::expmod_execute_gmp, ob);
#else
    const double cur = time(evmone::state::expmod_execute, ob);
#endif
    std::printf("modexp %4zu/%4zu/%4zu evmone %9.2f us  gmp %9.2f us  x%.2f%s\n", base_len, exp_len, mod_len, ev,
                cur, ev / cur, oa == ob ? "" : "  OUTPUT MISMATCH");
}

}  // namespace


// Replays recorded precompile calls (one tx's trace) through evmone::state::call_precompile, the
// node's dispatch; output must equal the recorded one. Prints per-address ms per tx pass.
int bench_pcalls(const char* path, unsigned reps) {
    struct Call { uint8_t addr; std::vector<uint8_t> in, out; };
    const auto unhex = [](const std::string& h) {
        std::vector<uint8_t> v(h.size() / 2);
        for (size_t i = 0; i < v.size(); ++i) v[i] = uint8_t(std::stoul(h.substr(2 * i, 2), nullptr, 16));
        return v;
    };
    std::vector<Call> calls;
    std::ifstream f{path};
    unsigned a;
    std::string in, out;
    while (f >> a >> in) {
        std::getline(f, out);
        out.erase(0, out.find_first_not_of(' '));
        calls.push_back({uint8_t(a), unhex(in), unhex(out)});
    }
    std::map<uint8_t, std::vector<double>> ns;  // per address: ns per pass
    std::map<uint8_t, unsigned> n;
    unsigned bad = 0;
    for (unsigned r = 0; r < reps; ++r) {
        std::map<uint8_t, double> pass;
        for (const auto& c : calls) {
            evmc_message m{};
            m.kind = EVMC_CALL;
            m.gas = 30'000'000;
            m.code_address.bytes[19] = c.addr;
            m.recipient = m.code_address;
            m.input_data = c.in.data();
            m.input_size = c.in.size();
            const auto t0 = Clock::now();
            const auto res = evmone::state::call_precompile(EVMC_OSAKA, m);
            const auto t1 = Clock::now();
            pass[c.addr] += double(duration_cast<nanoseconds>(t1 - t0).count());
            if (r == 0) {
                ++n[c.addr];
                if (res.status_code != EVMC_SUCCESS || res.output_size != c.out.size() ||
                    !std::equal(c.out.begin(), c.out.end(), res.output_data))
                    ++bad;
            }
        }
        for (const auto& [k, v] : pass) ns[k].push_back(v);
    }
    double tot = 0;
    for (auto& [k, v] : ns) {
        const double first = v.front();
        std::sort(v.begin(), v.end());
        const double med = v[v.size() / 2];
        tot += med;
        std::printf("pcall 0x%02x n=%4u  median %8.3f ms/tx  min %8.3f  first %8.3f  %8.2f us/call\n", k,
                    n[k], med / 1e6, v.front() / 1e6, first / 1e6,
                    med / 1e3 / n[k]);
    }
    std::printf("pcall total median %.3f ms/tx over %zu calls, %u reps, output mismatches %u\n", tot / 1e6,
                calls.size(), reps, bad);
    return bad == 0 && !calls.empty() ? 0 : 1;
}

using ExpmodFn = evmone::state::ExecutionResult (*)(const uint8_t*, size_t, uint8_t*, size_t) noexcept;
struct ExpmodBackend { const char* name; ExpmodFn fn; };

namespace x86k = evmone::crypto::x86;

// evmone's MODEXP with one kernel for every modulus size and core type.
template <x86k::Kernel K, size_t LargeMin = x86k::Policy{}.large_min_words>
evmone::state::ExecutionResult expmod_kernel(const uint8_t* in, size_t n, uint8_t* out, size_t on) noexcept {
    static constexpr x86k::Override o{K, {1, 1, LargeMin}};
    x86k::set_thread_override(&o);
    const auto r = evmone::state::expmod_execute_evmone(in, n, out, on);
    x86k::set_thread_override(nullptr);
    return r;
}

std::vector<ExpmodBackend> expmod_backends() {
    std::vector<ExpmodBackend> b{{"intx", expmod_kernel<x86k::Kernel::portable>}};
    const auto best = x86k::kernel();
    if (best >= x86k::Kernel::adx) b.push_back({"adxs", expmod_kernel<x86k::Kernel::adx, SIZE_MAX>});  // schoolbook
    if (best >= x86k::Kernel::adx) b.push_back({"adx", expmod_kernel<x86k::Kernel::adx>});
    if (best >= x86k::Kernel::ifma) b.push_back({"ifma", expmod_kernel<x86k::Kernel::ifma>});
#ifdef EVMONE_PRECOMPILES_GMP
    b.push_back({"gmp", evmone::state::expmod_execute_gmp});
#endif
    b.push_back({"node", evmone::state::expmod_execute});  // As built: default policy, GMP routing if on.
    return b;
}

size_t be_len(const std::vector<uint8_t>& in, size_t k) {
    size_t n = 0;
    for (size_t i = 24; i < 32; ++i) n = n << 8 | (32 * k + i < in.size() ? in[32 * k + i] : 0);
    return n;
}

// Median us of reps calls (after one warm call); out gets the result.
double expmod_us(ExpmodFn fn, const std::vector<uint8_t>& in, std::vector<uint8_t>& out, unsigned reps) {
    std::vector<double> t(reps);
    fn(in.data(), in.size(), out.data(), out.size());
    for (auto& x : t) {
        const auto t0 = Clock::now();
        fn(in.data(), in.size(), out.data(), out.size());
        x = double(duration_cast<nanoseconds>(Clock::now() - t0).count()) / 1e3;
    }
    std::nth_element(t.begin(), t.begin() + reps / 2, t.end());
    return t[reps / 2];
}

// --modexp-corpus <file> [reps]: lines "<block> <input hex> <output hex>" (mainnet MODEXP calls).
// Per backend: total us, per-mod-size split; every output must equal the recorded one.
int bench_modexp_corpus(const char* path, unsigned reps) {
    const auto unhex = [](const std::string& h) {
        std::vector<uint8_t> v(h.size() / 2);
        for (size_t i = 0; i < v.size(); ++i) v[i] = uint8_t(std::stoul(h.substr(2 * i, 2), nullptr, 16));
        return v;
    };
    struct Call { std::vector<uint8_t> in, out; };
    std::vector<Call> calls;
    std::ifstream f{path};
    std::string blk, in, out;
    std::map<std::string, int> blocks;
    while (f >> blk >> in >> out) calls.push_back({unhex(in), unhex(out)}), ++blocks[blk];
    const auto be = expmod_backends();
    std::map<size_t, std::vector<double>> by_mod;  // mod_len -> us per backend
    std::map<size_t, unsigned> n_mod;
    std::vector<double> tot(be.size());
    unsigned bad = 0;
    for (const auto& c : calls) {
        const size_t m = be_len(c.in, 2);
        auto& row = by_mod[m];
        row.resize(be.size());
        ++n_mod[m];
        for (size_t k = 0; k < be.size(); ++k) {
            std::vector<uint8_t> o(m);
            const double us = expmod_us(be[k].fn, c.in, o, reps);
            row[k] += us, tot[k] += us;
            bad += o != c.out;
        }
    }
    std::printf("modexp corpus: %zu calls, %zu blocks with calls, reps %u, mismatches %u\n", calls.size(),
                blocks.size(), reps, bad);
    for (const auto& [m, row] : by_mod) {
        std::printf("  mod %4zu B n=%5u", m, n_mod[m]);
        for (size_t k = 0; k < be.size(); ++k) std::printf("  %s %10.1f us", be[k].name, row[k]);
        std::printf("\n");
    }
    std::printf("  total          ");
    for (size_t k = 0; k < be.size(); ++k) std::printf("  %s %10.1f us", be[k].name, tot[k]);
    std::printf("\n");
    return bad == 0 && !calls.empty() ? 0 : 1;
}

// --modexp-sizes [reps]: us/call per backend, random odd moduli, exp 3 B (65537) / 32 B / mod-sized.
int bench_modexp_sizes(unsigned reps) {
    const auto be = expmod_backends();
    std::mt19937_64 rng{4};
    unsigned bad = 0;
    for (size_t m : {8u, 16u, 24u, 32u, 48u, 64u, 96u, 128u, 192u, 256u, 384u, 512u, 768u, 1024u}) {
        for (size_t e : {size_t{3}, size_t{32}, m}) {
            std::vector<uint8_t> in(96 + m + e + m);
            for (size_t k = 0; k < 3; ++k) {
                const size_t len = k == 1 ? e : m;
                in[32 * k + 31] = uint8_t(len), in[32 * k + 30] = uint8_t(len >> 8);
            }
            for (size_t i = 96; i < in.size(); ++i) in[i] = uint8_t(rng());
            if (e == 3) in[96 + m] = 1, in[97 + m] = 0, in[98 + m] = 1;
            in[96 + m + e] |= 0x80;
            in.back() |= 1;
            std::printf("modexp %4zu/%4zu/%4zu", m, e, m);
            std::vector<uint8_t> ref(m), o(m);
            const unsigned r = std::clamp(unsigned(reps * 1024 / std::max<size_t>(1024, m * e)), 3u, reps);
            for (size_t k = 0; k < be.size(); ++k) {
                std::printf("  %s %9.2f", be[k].name, expmod_us(be[k].fn, in, k ? o : ref, r));
                bad += k && o != ref;
            }
            std::printf(" us\n");
        }
    }
    std::printf("modexp sizes mismatches %u\n", bad);
    return bad == 0 ? 0 : 1;
}

#ifdef HOST_EXEC
// Distinct valid signatures (random r with a curve x, random s): per-call cost without a hot single input.
int bench_ecrecover_backends(size_t sigs, unsigned reps) {
    struct Sig { uint8_t hash[32]; uint8_t rs[64]; bool odd; };
    std::mt19937_64 rng{0xEC5EC};
    std::vector<Sig> in;
    uint8_t addr[20];
    while (in.size() < sigs) {
        Sig x{};
        for (auto* b : {x.hash, x.rs, x.rs + 32})
            for (size_t i = 0; i < 32; ++i) b[i] = uint8_t(rng());
        x.rs[0] &= 0x7f;  // r, s < n
        x.rs[32] &= 0x7f;
        x.odd = rng() & 1;
        if (crypto::recover_address_evmmax(addr, x.hash, x.rs, x.odd)) in.push_back(x);
    }
    std::vector<std::array<uint8_t, 128>> pc(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        pc[i] = {};
        std::memcpy(pc[i].data(), in[i].hash, 32);
        pc[i][63] = in[i].odd ? 28 : 27;
        std::memcpy(pc[i].data() + 64, in[i].rs, 64);
    }
    unsigned bad = 0;
    for (const auto& x : in) {
        uint8_t a[20], b[20];
        bad += !crypto::recover_address_libsecp256k1(a, x.hash, x.rs, x.odd) ||
               !crypto::recover_address_evmmax(b, x.hash, x.rs, x.odd) || std::memcmp(a, b, 20) != 0;
    }
    const auto median_us = [&](auto&& one) {
        std::vector<double> t;
        for (unsigned r = 0; r < reps; ++r) {
            const auto t0 = Clock::now();
            for (size_t i = 0; i < in.size(); ++i) one(i);
            t.push_back(ns_per(t0, Clock::now(), in.size()) / 1e3);
        }
        std::sort(t.begin(), t.end());
        return t[t.size() / 2];
    };
    volatile uint8_t sink = 0;
    const double lib = median_us([&](size_t i) {
        crypto::recover_address_libsecp256k1(addr, in[i].hash, in[i].rs, in[i].odd);
        sink = sink + addr[0];
    });
    const double evm = median_us([&](size_t i) {
        crypto::recover_address_evmmax(addr, in[i].hash, in[i].rs, in[i].odd);
        sink = sink + addr[0];
    });
    const double pcall = median_us([&](size_t i) {
        const auto r = precompile::ecrec_run({pc[i].data(), pc[i].size()});
        sink = sink + (*r)[12];
    });
#ifdef ZILK_SECP256K1_LIBSECP
    const char* dispatch = "libsecp256k1";
#else
    const char* dispatch = "evmmax";
#endif
    std::printf("ecrecover us/call (%zu sigs, median of %u; G window %d, asm %d, dispatch %s): libsecp256k1 %.2f"
                " evmmax %.2f ECRECOVER %.2f mismatches %u\n",
                in.size(), reps, ZILK_SECP_W, ZILK_SECP_ASM, dispatch, lib, evm, pcall, bad);
    return bad == 0 ? 0 : 1;
}
#endif

int main(int argc, char* argv[]) {
#ifdef HOST_EXEC
    if (argc > 1 && std::string(argv[1]) == "--ecrecover")
        return bench_ecrecover_backends(argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 2048,
                                        argc > 3 ? unsigned(std::strtoul(argv[3], nullptr, 10)) : 15u);
#endif
    if (argc > 2 && std::string(argv[1]) == "--pcalls")
        return bench_pcalls(argv[2], argc > 3 ? unsigned(std::strtoul(argv[3], nullptr, 10)) : 21u);
    if (argc > 2 && std::string(argv[1]) == "--modexp-corpus")
        return bench_modexp_corpus(argv[2], argc > 3 ? unsigned(std::strtoul(argv[3], nullptr, 10)) : 11u);
    if (argc > 1 && std::string(argv[1]) == "--modexp-sizes")
        return bench_modexp_sizes(argc > 2 ? unsigned(std::strtoul(argv[2], nullptr, 10)) : 101u);
    if (argc > 1) iters = std::strtoull(argv[1], nullptr, 10);

#ifdef __x86_64__
    __builtin_cpu_init();
    std::printf("cpu: bmi2=%d avx2=%d sha=%d avx512f=%d\n", __builtin_cpu_supports("bmi2"),
                __builtin_cpu_supports("avx2"), __builtin_cpu_supports("sha"),
                __builtin_cpu_supports("avx512f"));
#endif

    // EVM keccak users, realistic sizes:
    //   20 addr key, 32 slot key/leaf ref, 33 short node, 68 typical leaf,
    //   134 two-child branch, 264+ large branch, 1200 tx RLP sighash
    for (size_t s : {20u, 32u, 33u, 68u, 136u, 264u, 532u, 1200u}) bench_keccak_scalar(s);

    // AVX2 4-way batch: differential check first, then the same sizes.
    const bool x4_ok = check_keccak_x4();
    if (x4_ok) std::printf("keccak_x4 differential: PASS (2000 random rounds + KAT)\n");
    else std::printf("keccak_x4 differential: FAIL\n");
    for (size_t s : {20u, 32u, 33u, 68u, 136u, 264u, 532u, 1200u}) bench_keccak_x4(s);

    bench_ecrecover();
    for (size_t s : {64u, 256u}) bench_sha256(s);
    bench_ripemd160(64);
    bench_blake2f();
    bench_modexp(32, 1, 32);   // common small modexp
    bench_modexp(32, 32, 32);  // heavy (zk-rollup-ish)
    bench_blake2f_precompile();
#ifdef ZILK_BLAKE2F_FAST
    std::printf("blake2f host path: %s\n", silkworm::blake2f_simd::path());
    bench_blake2f_kernel("evmone", evmone::crypto::blake2b_compress);
    bench_blake2f_kernel("sse41", silkworm::blake2f_simd::compress_sse41);
    if (silkworm::blake2f_simd::cpu_has_avx2()) bench_blake2f_kernel("avx2", silkworm::blake2f_simd::compress_avx2);
#endif
    // MODEXP precompile: evmone's code vs GMP's (host builds with ZILK_MODEXP_GMP).
    for (size_t m : {32u, 64u, 96u, 128u, 192u, 256u, 512u}) {
        bench_modexp_precompile(m, 3, m);   // RSA-style e=65537
        bench_modexp_precompile(m, 32, m);  // 256-bit exponent
    }
    // A differential FAIL is a broken primitive, not a slow one: exit nonzero
    // so a caller (bin/cryptobench.sh, a rig gate) can fail the run.
    return x4_ok ? 0 : 1;
}