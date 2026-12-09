// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_blob.hpp"

#ifdef Z6M_EEZ

#include <algorithm>
#include <cstring>
#include <memory>

#include <evmone_precompiles/kzg.hpp>
#include <evmone_precompiles/sha256.hpp>

#include "eez_kzg_field.hpp"

namespace zilkworm::eez {

namespace {

constexpr unsigned kLogN = 12;
// BLS12-381 r, little-endian words.
constexpr uint64_t kModulus[4]{0xffffffff00000001, 0x53bda402fffe5bfe, 0x3339d80809a1d805, 0x73eda753299d7d48};
constexpr uint64_t kRootExponent[4]{
    (kModulus[0] - 1) >> kLogN | kModulus[1] << (64 - kLogN), kModulus[1] >> kLogN | kModulus[2] << (64 - kLogN),
    kModulus[2] >> kLogN | kModulus[3] << (64 - kLogN), kModulus[3] >> kLogN};
constexpr char kDomain[17] = "FSBLOBVERIFY_V1_";

void sha256(uint8_t* out, const uint8_t* data, size_t size) noexcept {
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(out), reinterpret_cast<const std::byte*>(data), size);
}

// Only blst, memcpy and memset touch blst_fr (rv32 LTO aliasing).
void fr_copy(blst_fr& dst, const blst_fr& src) noexcept { std::memcpy(&dst, &src, sizeof(blst_fr)); }

void fr_zero(blst_fr& dst) noexcept { std::memset(&dst, 0, sizeof(blst_fr)); }

// blst_fr_from_uint64 casts uint64_t words to limbs.
void fr_u64(blst_fr& out, uint64_t v) noexcept {
    blst_scalar s;
    std::memset(&s, 0, sizeof(s));
    for (size_t i = 0; i < 8; ++i) s.b[i] = static_cast<uint8_t>(v >> (8 * i));
    blst_fr_from_scalar(&out, &s);
}

template <class T>
std::unique_ptr<T[]> scratch(size_t n) {
    return std::make_unique_for_overwrite<T[]>(n);
}

bool fr_eq(const blst_fr& a, const blst_fr& b) noexcept { return std::memcmp(&a, &b, sizeof(blst_fr)) == 0; }

size_t rev12(size_t i) noexcept {
    size_t r = 0;
    for (unsigned k = 0; k < kLogN; ++k) r |= ((i >> k) & 1) << (kLogN - 1 - k);
    return r;
}

bool element_zero(const uint8_t* e) noexcept {
    uint64_t acc = 0;
    for (size_t k = 0; k < kBytesPerFieldElement; k += 8) {
        uint64_t w;
        std::memcpy(&w, e + k, 8);
        acc |= w;
    }
    return acc == 0;
}

}  // namespace

void pack_blob(std::span<const uint8_t> stream, size_t index, uint8_t* out) noexcept {
    std::memset(out, 0, kBytesPerBlob);
    const size_t base = index * kLogicalBytesPerBlob;
    const size_t logical = stream.size() + 1;
    if (base >= logical) [[unlikely]] return;
    const size_t avail = std::min(logical - base, kLogicalBytesPerBlob);
    for (size_t k = 0; k < avail; ++k) {
        const size_t pos = base + k;
        const uint8_t b = pos < stream.size() ? stream[pos] : kCloseBlobStream;
        out[(k / kLogicalBytesPerElement) * kBytesPerFieldElement + kLogicalBytesPerElement -
            (k % kLogicalBytesPerElement)] = b;
    }
}

Buf pack_blobs(std::span<const uint8_t> stream) {
    const size_t n = blob_count_for(stream.size());
    Buf out(n * kBytesPerBlob);
    for (size_t i = 0; i < n; ++i) pack_blob(stream, i, out.data() + i * kBytesPerBlob);
    return out;
}

Hash versioned_hash(const uint8_t* commitment) noexcept {
    Hash h;
    sha256(h.bytes, commitment, 48);
    h.bytes[0] = 0x01;
    return h;
}

namespace kzg {

void write_challenge_prefix(uint8_t* input) noexcept {
    std::memcpy(input, kDomain, 16);
    std::memset(input + 16, 0, 16);
    input[30] = static_cast<uint8_t>(kFieldElementsPerBlob >> 8);
    input[31] = static_cast<uint8_t>(kFieldElementsPerBlob & 0xff);
}

void compute_challenge(blst_fr& z, const uint8_t* input) noexcept {
    uint8_t h[32];
    sha256(h, input, kChallengeInputSize);
    blst_scalar s;
    blst_scalar_from_bendian(&s, h);
    blst_fr_from_scalar(&z, &s);
}

bool fr_from_bytes(blst_fr& out, const uint8_t* be) noexcept {
    blst_scalar s;
    blst_scalar_from_bendian(&s, be);
    if (!blst_scalar_fr_check(&s)) [[unlikely]] return false;
    blst_fr_from_scalar(&out, &s);
    return true;
}

void fr_to_bytes(uint8_t* be, const blst_fr& a) noexcept {
    blst_scalar s;
    blst_scalar_from_fr(&s, &a);
    blst_bendian_from_scalar(be, &s);
}

void root_of_unity(blst_fr& out) noexcept {
    blst_fr g;
    fr_u64(g, 7);
    fr_u64(out, 1);
    for (int bit = 255; bit >= 0; --bit) {
        blst_fr_sqr(&out, &out);
        if (((kRootExponent[bit / 64] >> (bit % 64)) & 1) != 0) blst_fr_mul(&out, &out, &g);
    }
}

void fr_from_u64(blst_fr& out, uint64_t v) noexcept { fr_u64(out, v); }

void brp_roots(blst_fr* out) noexcept {
    blst_fr w, cur;
    root_of_unity(w);
    fr_u64(cur, 1);
    for (size_t i = 0; i < kFieldElementsPerBlob; ++i) {
        fr_copy(out[rev12(i)], cur);
        blst_fr_mul(&cur, &cur, &w);
    }
}

bool evaluate_blob(blst_fr& y, const uint8_t* blob, const blst_fr& z) noexcept {
    // Zero elements add nothing to the barycentric sum.
    auto idx = scratch<uint16_t>(kFieldElementsPerBlob);
    auto f = scratch<blst_fr>(kFieldElementsPerBlob + 1);
    size_t nnz = 0;
    for (size_t i = 0; i < kFieldElementsPerBlob; ++i) {
        const uint8_t* e = blob + i * kBytesPerFieldElement;
        if (element_zero(e)) continue;
        if (!fr_from_bytes(f[nnz], e)) [[unlikely]] return false;
        idx[nnz++] = static_cast<uint16_t>(i);
    }

    blst_fr zn, one;
    fr_copy(zn, z);
    for (unsigned k = 0; k < kLogN; ++k) blst_fr_sqr(&zn, &zn);
    fr_u64(one, 1);
    if (fr_eq(zn, one)) [[unlikely]] {
        auto roots = scratch<blst_fr>(kFieldElementsPerBlob);
        brp_roots(roots.get());
        fr_zero(y);
        for (size_t j = 0; j < nnz; ++j) {
            if (fr_eq(roots[idx[j]], z)) fr_copy(y, f[j]);
        }
        return true;
    }

    // Dense blobs take the full root table.
    auto w = scratch<blst_fr>(nnz + 1);
    if (nnz * 6 > kFieldElementsPerBlob) {
        auto roots = scratch<blst_fr>(kFieldElementsPerBlob);
        brp_roots(roots.get());
        for (size_t j = 0; j < nnz; ++j) fr_copy(w[j], roots[idx[j]]);
    } else {
        blst_fr pw[kLogN];
        root_of_unity(pw[0]);
        for (unsigned k = 1; k < kLogN; ++k) blst_fr_sqr(&pw[k], &pw[k - 1]);
        for (size_t j = 0; j < nnz; ++j) {
            const size_t e = rev12(idx[j]);
            fr_copy(w[j], one);
            for (unsigned k = 0; k < kLogN; ++k) {
                if (((e >> k) & 1) != 0) blst_fr_mul(&w[j], &w[j], &pw[k]);
            }
        }
    }

    // Batch inverse; N rides last.
    auto d = scratch<blst_fr>(nnz + 1);
    auto prefix = scratch<blst_fr>(nnz + 1);
    for (size_t j = 0; j < nnz; ++j) blst_fr_sub(&d[j], &z, &w[j]);
    fr_u64(d[nnz], kFieldElementsPerBlob);
    fr_copy(prefix[0], d[0]);
    for (size_t j = 1; j <= nnz; ++j) blst_fr_mul(&prefix[j], &prefix[j - 1], &d[j]);
    blst_fr inv;
    blst_fr_eucl_inverse(&inv, &prefix[nnz]);

    blst_fr sum, inv_n, dj_inv, t;
    fr_zero(sum);
    for (size_t j = nnz + 1; j-- > 0;) {
        if (j == 0) {
            fr_copy(dj_inv, inv);
        } else {
            blst_fr_mul(&dj_inv, &inv, &prefix[j - 1]);
            blst_fr_mul(&inv, &inv, &d[j]);
        }
        if (j == nnz) {
            fr_copy(inv_n, dj_inv);
            continue;
        }
        blst_fr_mul(&t, &dj_inv, &w[j]);
        blst_fr_mul(&t, &t, &f[j]);
        blst_fr_add(&sum, &sum, &t);
    }
    blst_fr_sub(&zn, &zn, &one);
    blst_fr_mul(&sum, &sum, &zn);
    blst_fr_mul(&y, &sum, &inv_n);
    return true;
}

bool verify_challenge_input(const uint8_t* input, const uint8_t* proof) noexcept {
    const uint8_t* const commitment = input + kChallengeBlobOffset + kBytesPerBlob;
    blst_fr z, y;
    compute_challenge(z, input);
    if (!evaluate_blob(y, input + kChallengeBlobOffset, z)) [[unlikely]] return false;
    uint8_t zb[32], yb[32];
    fr_to_bytes(zb, z);
    fr_to_bytes(yb, y);
    const Hash vh = versioned_hash(commitment);
    return evmone::crypto::kzg_verify_proof(reinterpret_cast<const std::byte*>(vh.bytes),
                                            reinterpret_cast<const std::byte*>(zb),
                                            reinterpret_cast<const std::byte*>(yb),
                                            reinterpret_cast<const std::byte*>(commitment),
                                            reinterpret_cast<const std::byte*>(proof));
}

}  // namespace kzg

bool verify_blob_kzg_proof(const uint8_t* blob, const uint8_t* commitment, const uint8_t* proof) noexcept {
    auto input = scratch<uint8_t>(kzg::kChallengeInputSize);
    kzg::write_challenge_prefix(input.get());
    std::memcpy(input.get() + kzg::kChallengeBlobOffset, blob, kBytesPerBlob);
    std::memcpy(input.get() + kzg::kChallengeBlobOffset + kBytesPerBlob, commitment, 48);
    return kzg::verify_challenge_input(input.get(), proof);
}

bool verify_blob_stream(std::span<const uint8_t> stream, std::span<const uint8_t> records,
                        std::vector<Hash>& versioned) {
    constexpr size_t kRecord = 96;
    const size_t n = records.size() / kRecord;
    if (n == 0 || records.size() != n * kRecord || n != blob_count_for(stream.size())) [[unlikely]] return false;
    auto input = scratch<uint8_t>(kzg::kChallengeInputSize);
    kzg::write_challenge_prefix(input.get());
    versioned.clear();
    versioned.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* const rec = records.data() + i * kRecord;
        pack_blob(stream, i, input.get() + kzg::kChallengeBlobOffset);
        std::memcpy(input.get() + kzg::kChallengeBlobOffset + kBytesPerBlob, rec, 48);
        if (!kzg::verify_challenge_input(input.get(), rec + 48)) [[unlikely]] return false;
        versioned.push_back(versioned_hash(rec));
    }
    return true;
}

}  // namespace zilkworm::eez

#endif
