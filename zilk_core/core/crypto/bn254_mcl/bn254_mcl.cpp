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
    std::optional<bool> pairing_raw(const uint8_t* in, size_t n) noexcept;
    void store_fp(uint8_t be[32], const Fp& f) noexcept;

    // EIP-196/197 vectors: [2](1,2); e(G1,G2)·e(-G1,G2) == 1 and e(G1,G2) != 1.
    bool known_answers() noexcept {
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
        if (std::memcmp(out, kTwoG, sizeof(kTwoG)) != 0) return false;

        // G2 generator, EVM order (x_im, x_re, y_im, y_re).
        static constexpr uint8_t kG2[128] = {
            0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a, 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb, 0x5d, 0x25,
            0xf1, 0xaa, 0x49, 0x33, 0x35, 0xa9, 0xe7, 0x12, 0x97, 0xe4, 0x85, 0xb7, 0xae, 0xf3, 0x12, 0xc2,
            0x18, 0x00, 0xde, 0xef, 0x12, 0x1f, 0x1e, 0x76, 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c, 0x44, 0x79,
            0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd, 0x46, 0xde, 0xbd, 0x5c, 0xd9, 0x92, 0xf6, 0xed,
            0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75, 0xec, 0x9e, 0x99, 0xad, 0x69, 0x0c, 0x33, 0x95,
            0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3, 0x55, 0xac, 0xda, 0xdc, 0xd1, 0x22, 0x97, 0x5b,
            0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb, 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb, 0x40, 0x8f,
            0xe3, 0xd1, 0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b, 0x4c, 0xe6, 0xcc, 0x01, 0x66, 0xfa, 0x7d, 0xaa};
        // -G1 = (1, p - 2).
        static constexpr uint8_t kNegY[32] = {
            0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
            0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x45};
        uint8_t pairs[384]{};
        pairs[31] = 1;
        pairs[63] = 2;
        std::memcpy(pairs + 64, kG2, 128);
        pairs[192 + 31] = 1;
        std::memcpy(pairs + 192 + 32, kNegY, 32);
        std::memcpy(pairs + 192 + 64, kG2, 128);
        if (pairing_raw(pairs, 2) != std::optional{true} || pairing_raw(pairs, 1) != std::optional{false}) return false;

        // A twist point outside G2 (x = 1, the y mcl's sqrt picks) must be refused.
        G2 t;
        t.x = 1;
        mcl::Fp2 rhs;
        mcl::Fp2::sqr(rhs, t.x);
        rhs *= t.x;
        rhs += G2::b_;
        if (!mcl::Fp2::squareRoot(t.y, rhs)) return false;
        t.z = 1;
        uint8_t q[192]{};
        store_fp(q + 64, t.x.b);
        store_fp(q + 96, t.x.a);
        store_fp(q + 128, t.y.b);
        store_fp(q + 160, t.y.a);
        return pairing_raw(q, 1) == std::nullopt;
    }

    bool init_once() noexcept {
        // Test seam: z6m_node's refusal path (bn254_mcl_test).
        if (const char* f = std::getenv("Z6M_BN254_MCL_FAIL_INIT"); f && *f == '1') return false;
        bool ok = false;
        mcl::initPairing(&ok, mcl::BN_SNARK1);
        return ok && known_answers();
    }

    // Lazy for tests and tools; the node calls init() at startup and refuses to start on false.
    void ensure_init() noexcept {
        if (!init()) {
            std::fputs("bn254_mcl: mcl init (BN_SNARK1 + known answers) failed\n", stderr);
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

    // false if the value is >= p.
    bool decode_fp(Fp& f, const uint8_t be[32]) noexcept {
        uint8_t le[32];
        for (size_t i = 0; i < 32; ++i) le[i] = be[31 - i];
        bool ok = false;
        f.setArray(&ok, le, sizeof(le));
        return ok;
    }

    // evmone's G1 rule: coordinates < p, then (0,0) or on y^2 = x^3 + 3.
    bool decode_g1(G1& p, const uint8_t in[64]) noexcept {
        if (!decode_fp(p.x, in) || !decode_fp(p.y, in + 32)) return false;
        if (p.x.isZero() && p.y.isZero()) {
            p.clear();
            return true;
        }
        p.z = 1;
        return p.isValid();  // on the curve; G1's order is not checked (cofactor 1)
    }

    // [x+1]Q + psi([x]Q) + psi^2([x]Q) == psi^3([2x]Q) (eprint 2022/348 ex. 1, evmone's g2_subgroup_check).
    // mcl::Frobenius is psi (untwist-Frobenius-twist) on G2.
    bool in_g2(const G2& q) noexcept {
        static constexpr int64_t kX = 4965661367192848881;  // BN254 (BN_SNARK1) parameter
        G2 xq, t, l, r;
        G2::mul(xq, q, kX);
        G2::add(l, xq, q);
        mcl::Frobenius(t, xq);
        l += t;
        mcl::Frobenius(t, t);
        l += t;
        G2::dbl(r, xq);
        mcl::Frobenius(r, r);
        mcl::Frobenius(r, r);
        mcl::Frobenius(r, r);
        return l == r;
    }

    // evmone's G2 rule: coordinates < p (EVM order per Fp2: imaginary, real), then all zero or on the
    // twist y^2 = x^3 + 3/(9+u) and in G2.
    bool decode_g2(G2& q, const uint8_t in[128]) noexcept {
        if (!decode_fp(q.x.b, in) || !decode_fp(q.x.a, in + 32) || !decode_fp(q.y.b, in + 64) ||
            !decode_fp(q.y.a, in + 96))
            return false;
        if (q.x.isZero() && q.y.isZero()) {
            q.clear();
            return true;
        }
        mcl::Fp2 lhs, rhs;
        mcl::Fp2::sqr(lhs, q.y);
        mcl::Fp2::sqr(rhs, q.x);
        rhs *= q.x;
        rhs += G2::b_;
        if (!(lhs == rhs)) return false;
        q.z = 1;
        return in_g2(q);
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

std::optional<bool> pairing_check(const uint8_t* in, size_t n) noexcept {
    ensure_init();
    return pairing_raw(in, n);
}

namespace {

std::optional<bool> pairing_raw(const uint8_t* in, size_t n) noexcept {
    if (n == 0) return true;
    std::vector<G1> ps(n);
    std::vector<G2> qs(n);
    for (size_t i = 0; i < n; ++i) {
        if (!decode_g1(ps[i], in + 192 * i) || !decode_g2(qs[i], in + 192 * i + 64)) return std::nullopt;
    }
    Fp12 f;
    mcl::millerLoopVec(f, ps.data(), qs.data(), n);  // skips pairs with a zero point
    mcl::finalExp(f, f);
    return f.isOne();
}

}  // namespace

}  // namespace silkworm::bn254_mcl
