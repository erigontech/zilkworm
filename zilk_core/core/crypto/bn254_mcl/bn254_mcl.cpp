// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/core/crypto/bn254_mcl.hpp>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <mcl/bn.hpp>

namespace silkworm::bn254_mcl {

namespace {

    using mcl::Fp;
    using mcl::Fp12;
    using mcl::Fr;
    using mcl::G1;
    using mcl::G2;

    void mul_raw(uint8_t out[64], const uint8_t in[96]) noexcept;

    // initPairing, then a known answer: [2](1,2) (EIP-196 test vector).
    bool init_once() noexcept {
        bool ok = false;
        mcl::initPairing(&ok, mcl::BN_SNARK1);
        if (!ok) return false;
        uint8_t in[96]{}, out[64];
        in[31] = 1;
        in[63] = 2;
        in[95] = 2;
        mul_raw(out, in);
        static constexpr uint8_t kTwoG[64] = {
            0x03, 0x06, 0x44, 0xe7, 0x2e, 0x13, 0x1a, 0x02, 0x9b, 0x85, 0x04, 0x5b, 0x68, 0x18, 0x15, 0x85,
            0xd9, 0x78, 0x16, 0xa9, 0x16, 0x87, 0x1c, 0xa8, 0xd3, 0xc2, 0x08, 0xc1, 0x6d, 0x87, 0xcf, 0xd3,
            0x15, 0xed, 0x73, 0x8c, 0x0e, 0x0a, 0x7c, 0x92, 0xe7, 0x84, 0x5f, 0x96, 0xb2, 0xae, 0x9c, 0x0a,
            0x68, 0xa6, 0xa4, 0x49, 0xe3, 0x53, 0x8f, 0xc7, 0xff, 0x3e, 0xbf, 0x7a, 0x5a, 0x18, 0xa2, 0xc4};
        return std::memcmp(out, kTwoG, sizeof(kTwoG)) == 0;
    }

    // Lazy for tests and tools; the node calls init() at startup and refuses to start on false.
    void ensure_init() noexcept {
        if (!init()) {
            std::fputs("bn254_mcl: mcl::initPairing(BN_SNARK1) failed\n", stderr);
            std::abort();
        }
    }

    bool is_zero(const uint8_t* b, size_t n) noexcept {
        for (size_t i = 0; i < n; ++i) {
            if (b[i]) return false;
        }
        return true;
    }

    // Precondition: value < p (checked by evmone's parser).
    void load_fp(Fp& f, const uint8_t be[32]) noexcept {
        uint8_t le[32];
        for (size_t i = 0; i < 32; ++i) le[i] = be[31 - i];
        bool ok = false;
        f.setArray(&ok, le, sizeof(le));
        if (!ok) std::abort();
    }

    void store_fp(uint8_t be[32], const Fp& f) noexcept {
        mcl::fp::Block b;
        f.getBlock(b);
        for (size_t w = 0; w < 4; ++w) {
            const uint64_t u = w < b.n ? static_cast<uint64_t>(b.p[w]) : 0;
            for (size_t k = 0; k < 8; ++k) be[31 - 8 * w - k] = static_cast<uint8_t>(u >> (8 * k));
        }
    }

    // (0,0) is the point at infinity.
    void load_g1(G1& p, const uint8_t in[64]) noexcept {
        if (is_zero(in, 64)) {
            p.clear();
            return;
        }
        load_fp(p.x, in);
        load_fp(p.y, in + 32);
        p.z = 1;
    }

    void store_g1(uint8_t out[64], G1& p) noexcept {
        if (p.isZero()) {
            std::memset(out, 0, 64);
            return;
        }
        p.normalize();
        store_fp(out, p.x);
        store_fp(out + 32, p.y);
    }

    // EVM order per Fp2: imaginary, real.
    void load_g2(G2& q, const uint8_t in[128]) noexcept {
        if (is_zero(in, 128)) {
            q.clear();
            return;
        }
        load_fp(q.x.b, in);
        load_fp(q.x.a, in + 32);
        load_fp(q.y.b, in + 64);
        load_fp(q.y.a, in + 96);
        q.z = 1;
    }

    void mul_raw(uint8_t out[64], const uint8_t in[96]) noexcept {
        G1 p, r;
        load_g1(p, in);
        // G1 has prime order r (cofactor 1), so [c]P = [c mod r]P for any 256-bit c.
        Fr s;
        bool ok = false;
        s.setBigEndianMod(&ok, in + 64, 32);
        if (!ok) std::abort();
        G1::mul(r, p, s);
        store_g1(out, r);
    }

}  // namespace

bool init() noexcept {
    static const bool ok = init_once();
    return ok;
}

const char* fp_path() noexcept {
    ensure_init();
    const bool fast = (mcl::bint::getCpuType() & mcl::bint::tAVX_BMI2_ADX) && mcl::fp::isEnableJIT();
    return fast ? "jit-bmi2-adx" : "portable";
}

void mul(uint8_t out[64], const uint8_t in[96]) noexcept {
    ensure_init();
    mul_raw(out, in);
}

bool pairing_check(const uint8_t* in, size_t n) noexcept {
    ensure_init();
    if (n == 0) return true;
    std::vector<G1> ps(n);
    std::vector<G2> qs(n);
    for (size_t i = 0; i < n; ++i) {
        load_g1(ps[i], in + 192 * i);
        load_g2(qs[i], in + 192 * i + 64);
    }
    Fp12 f;
    mcl::millerLoopVec(f, ps.data(), qs.data(), n);  // skips pairs with a zero point
    mcl::finalExp(f, f);
    return f.isOne();
}

}  // namespace silkworm::bn254_mcl
