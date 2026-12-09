// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "blob_kzg.hpp"

#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

#include <evmone_precompiles/sha256.hpp>

#include <zilk_core/dev/eez/eez_blob.hpp>
#include <zilk_core/dev/eez/eez_kzg_field.hpp>

#ifndef Z6M_KZG_SETUP_PATH
#define Z6M_KZG_SETUP_PATH ""
#endif

namespace zilk::rollup::kzg {

namespace eez = zilkworm::eez;
constexpr size_t kN = eez::kFieldElementsPerBlob;

struct Setup::Impl {
    std::vector<blst_p1_affine> g1_brp;
    std::vector<blst_fr> roots_brp;
};

namespace {

size_t rev12(size_t i) {
    size_t r = 0;
    for (unsigned k = 0; k < 12; ++k) r |= ((i >> k) & 1) << (11 - k);
    return r;
}

std::string hex(const uint8_t* p, size_t n) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        s.push_back(kDigits[p[i] >> 4]);
        s.push_back(kDigits[p[i] & 15]);
    }
    return s;
}

bool blob_to_poly(std::vector<blst_fr>& poly, const uint8_t* blob) {
    poly.resize(kN);
    for (size_t i = 0; i < kN; ++i) {
        if (!eez::kzg::fr_from_bytes(poly[i], blob + i * eez::kBytesPerFieldElement)) return false;
    }
    return true;
}

void msm(uint8_t* out48, const Setup::Impl& s, const std::vector<blst_fr>& coeffs) {
    std::vector<blst_scalar> scalars(kN);
    for (size_t i = 0; i < kN; ++i) blst_scalar_from_fr(&scalars[i], &coeffs[i]);
    const blst_p1_affine* points[2]{s.g1_brp.data(), nullptr};
    const uint8_t* sc[2]{scalars[0].b, nullptr};
    std::vector<limb_t> scratch(blst_p1s_mult_pippenger_scratch_sizeof(kN) / sizeof(limb_t) + 1);
    blst_p1 r;
    blst_p1s_mult_pippenger(&r, points, kN, sc, 255, scratch.data());
    blst_p1_compress(out48, &r);
}

bool fr_eq(const blst_fr& a, const blst_fr& b) { return std::memcmp(&a, &b, sizeof(blst_fr)) == 0; }

void batch_inverse(std::vector<blst_fr>& out, const std::vector<blst_fr>& in) {
    const size_t n = in.size();
    out.resize(n);
    std::vector<blst_fr> prefix(n);
    prefix[0] = in[0];
    for (size_t i = 1; i < n; ++i) blst_fr_mul(&prefix[i], &prefix[i - 1], &in[i]);
    blst_fr inv;
    blst_fr_eucl_inverse(&inv, &prefix[n - 1]);
    for (size_t i = n; i-- > 1;) {
        blst_fr_mul(&out[i], &inv, &prefix[i - 1]);
        blst_fr_mul(&inv, &inv, &in[i]);
    }
    out[0] = inv;
}

}  // namespace

Setup::Setup(std::unique_ptr<Impl> impl) : impl_{std::move(impl)} {}
Setup::~Setup() = default;

std::unique_ptr<Setup> Setup::load(const std::string& path_in, std::string& err) {
    const std::string path = path_in.empty() ? std::string{Z6M_KZG_SETUP_PATH} : path_in;
    std::ifstream in(path, std::ios::binary);
    const std::vector<uint8_t> raw{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    if (raw.size() != kN * 48) {
        err = "KZG setup " + path + ": want " + std::to_string(kN * 48) + " bytes";
        return nullptr;
    }
    uint8_t h[32];
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h), reinterpret_cast<const std::byte*>(raw.data()), raw.size());
    if (hex(h, 32) != kG1LagrangeSha256) {
        err = "KZG setup " + path + ": sha256 " + hex(h, 32) + " is not the c-kzg setup";
        return nullptr;
    }
    auto impl = std::make_unique<Impl>();
    impl->g1_brp.resize(kN);
    for (size_t i = 0; i < kN; ++i) {
        if (blst_p1_uncompress(&impl->g1_brp[rev12(i)], raw.data() + i * 48) != BLST_SUCCESS) {
            err = "KZG setup: bad G1 point " + std::to_string(i);
            return nullptr;
        }
    }
    impl->roots_brp.resize(kN);
    eez::kzg::brp_roots(impl->roots_brp.data());
    return std::unique_ptr<Setup>(new Setup(std::move(impl)));
}

bool blob_to_kzg_commitment(const Setup& s, const uint8_t* blob, uint8_t* commitment48) {
    std::vector<blst_fr> poly;
    if (!blob_to_poly(poly, blob)) return false;
    msm(commitment48, s.impl(), poly);
    return true;
}

bool compute_blob_kzg_proof(const Setup& s, const uint8_t* blob, const uint8_t* commitment48, uint8_t* proof48) {
    blst_p1_affine c;
    if (blst_p1_uncompress(&c, commitment48) != BLST_SUCCESS) return false;
    if (!blst_p1_affine_is_inf(&c) && !blst_p1_affine_in_g1(&c)) return false;
    std::vector<blst_fr> poly;
    if (!blob_to_poly(poly, blob)) return false;

    std::vector<uint8_t> input(eez::kzg::kChallengeInputSize);
    eez::kzg::write_challenge_prefix(input.data());
    std::memcpy(input.data() + eez::kzg::kChallengeBlobOffset, blob, eez::kBytesPerBlob);
    std::memcpy(input.data() + eez::kzg::kChallengeBlobOffset + eez::kBytesPerBlob, commitment48, 48);
    blst_fr z, y;
    eez::kzg::compute_challenge(z, input.data());
    if (!eez::kzg::evaluate_blob(y, blob, z)) return false;

    // As c-kzg compute_kzg_proof_impl.
    const std::vector<blst_fr>& w = s.impl().roots_brp;
    blst_fr one;
    eez::kzg::fr_from_u64(one, 1);
    std::vector<blst_fr> q(kN), den(kN), inv;
    size_t m = 0;
    for (size_t i = 0; i < kN; ++i) {
        if (fr_eq(z, w[i])) {
            m = i + 1;
            den[i] = one;
            q[i] = blst_fr{};
            continue;
        }
        blst_fr_sub(&q[i], &poly[i], &y);
        blst_fr_sub(&den[i], &w[i], &z);
    }
    batch_inverse(inv, den);
    for (size_t i = 0; i < kN; ++i) blst_fr_mul(&q[i], &q[i], &inv[i]);
    if (m != 0) {
        --m;
        q[m] = blst_fr{};
        for (size_t i = 0; i < kN; ++i) {
            if (i == m) {
                den[i] = one;
                continue;
            }
            blst_fr t;
            blst_fr_sub(&t, &z, &w[i]);
            blst_fr_mul(&den[i], &t, &z);
        }
        batch_inverse(inv, den);
        for (size_t i = 0; i < kN; ++i) {
            if (i == m) continue;
            blst_fr t;
            blst_fr_sub(&t, &poly[i], &y);
            blst_fr_mul(&t, &t, &w[i]);
            blst_fr_mul(&t, &t, &inv[i]);
            blst_fr_add(&q[m], &q[m], &t);
        }
    }
    msm(proof48, s.impl(), q);
    return true;
}

}  // namespace zilk::rollup::kzg
