// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
// AVX2 kernel: sneves/blake2-avx2 blake2b.c (CC0-1.0), PERMUTE_WITH_SHUFFLES, any round count.

#include <immintrin.h>

#include <zilk_core/core/crypto/blake2f_simd.hpp>

#define LOADU128(p) _mm_loadu_si128(reinterpret_cast<const __m128i*>(p))
#define ADD(a, b) _mm256_add_epi64(a, b)
#define XOR(a, b) _mm256_xor_si256(a, b)
#define ROT32(x) _mm256_shuffle_epi32((x), _MM_SHUFFLE(2, 3, 0, 1))
#define ROT24(x) _mm256_shuffle_epi8((x), r24)
#define ROT16(x) _mm256_shuffle_epi8((x), r16)
#define ROT63(x) _mm256_or_si256(_mm256_srli_epi64((x), 63), ADD((x), (x)))

#define BLAKE2B_G1_V1(a, b, c, d, m)              \
    do {                                          \
        a = ADD(a, m);                            \
        a = ADD(a, b);                            \
        d = XOR(d, a);                            \
        d = ROT32(d);                             \
        c = ADD(c, d);                            \
        b = XOR(b, c);                            \
        b = ROT24(b);                             \
    } while (0)

#define BLAKE2B_G2_V1(a, b, c, d, m)              \
    do {                                          \
        a = ADD(a, m);                            \
        a = ADD(a, b);                            \
        d = XOR(d, a);                            \
        d = ROT16(d);                             \
        c = ADD(c, d);                            \
        b = XOR(b, c);                            \
        b = ROT63(b);                             \
    } while (0)

#define BLAKE2B_DIAG_V1(a, b, c, d)                                 \
    do {                                                            \
        a = _mm256_permute4x64_epi64(a, _MM_SHUFFLE(2, 1, 0, 3));   \
        d = _mm256_permute4x64_epi64(d, _MM_SHUFFLE(1, 0, 3, 2));   \
        c = _mm256_permute4x64_epi64(c, _MM_SHUFFLE(0, 3, 2, 1));   \
    } while (0)

#define BLAKE2B_UNDIAG_V1(a, b, c, d)                               \
    do {                                                            \
        a = _mm256_permute4x64_epi64(a, _MM_SHUFFLE(0, 3, 2, 1));   \
        d = _mm256_permute4x64_epi64(d, _MM_SHUFFLE(1, 0, 3, 2));   \
        c = _mm256_permute4x64_epi64(c, _MM_SHUFFLE(2, 1, 0, 3));   \
    } while (0)

#include "blake2b-load-avx2.h"

#define BLAKE2B_ROUND_V1(a, b, c, d, r) \
    do {                                \
        __m256i b0;                     \
        BLAKE2B_LOAD_MSG_##r##_1(b0);   \
        BLAKE2B_G1_V1(a, b, c, d, b0);  \
        BLAKE2B_LOAD_MSG_##r##_2(b0);   \
        BLAKE2B_G2_V1(a, b, c, d, b0);  \
        BLAKE2B_DIAG_V1(a, b, c, d);    \
        BLAKE2B_LOAD_MSG_##r##_3(b0);   \
        BLAKE2B_G1_V1(a, b, c, d, b0);  \
        BLAKE2B_LOAD_MSG_##r##_4(b0);   \
        BLAKE2B_G2_V1(a, b, c, d, b0);  \
        BLAKE2B_UNDIAG_V1(a, b, c, d);  \
    } while (0)

namespace silkworm::blake2f_simd {

__attribute__((target("avx2"))) void compress_avx2(uint32_t rounds, uint64_t h[8], const uint64_t m[16],
                                                   const uint64_t t[2], bool last) noexcept {
    const auto* mb = reinterpret_cast<const uint8_t*>(m);
    const __m256i m0 = _mm256_broadcastsi128_si256(LOADU128(mb + 0));
    const __m256i m1 = _mm256_broadcastsi128_si256(LOADU128(mb + 16));
    const __m256i m2 = _mm256_broadcastsi128_si256(LOADU128(mb + 32));
    const __m256i m3 = _mm256_broadcastsi128_si256(LOADU128(mb + 48));
    const __m256i m4 = _mm256_broadcastsi128_si256(LOADU128(mb + 64));
    const __m256i m5 = _mm256_broadcastsi128_si256(LOADU128(mb + 80));
    const __m256i m6 = _mm256_broadcastsi128_si256(LOADU128(mb + 96));
    const __m256i m7 = _mm256_broadcastsi128_si256(LOADU128(mb + 112));
    const __m256i r16 = _mm256_setr_epi8(2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9,  //
                                         2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9);
    const __m256i r24 = _mm256_setr_epi8(3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10,  //
                                         3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10);
    __m256i t0, t1;

    __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(h));
    __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(h + 4));
    const __m256i iv0 = a;
    const __m256i iv1 = b;
    __m256i c = _mm256_setr_epi64x(0x6a09e667f3bcc908, static_cast<int64_t>(0xbb67ae8584caa73b),
                                   0x3c6ef372fe94f82b, static_cast<int64_t>(0xa54ff53a5f1d36f1));
    __m256i d = XOR(_mm256_setr_epi64x(0x510e527fade682d1, static_cast<int64_t>(0x9b05688c2b3e6c1f),
                                       0x1f83d9abfb41bd6b, 0x5be0cd19137e2179),
                    _mm256_setr_epi64x(static_cast<int64_t>(t[0]), static_cast<int64_t>(t[1]), last ? -1 : 0, 0));

    // Round i uses SIGMA[i % 10].
    for (uint32_t n = rounds; n != 0;) {
        BLAKE2B_ROUND_V1(a, b, c, d, 0);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 1);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 2);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 3);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 4);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 5);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 6);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 7);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 8);
        if (--n == 0) break;
        BLAKE2B_ROUND_V1(a, b, c, d, 9);
        --n;
    }

    a = XOR(XOR(a, c), iv0);
    b = XOR(XOR(b, d), iv1);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(h), a);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(h + 4), b);
}

}  // namespace silkworm::blake2f_simd
