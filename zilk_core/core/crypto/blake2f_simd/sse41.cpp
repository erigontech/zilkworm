// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
// SSE4.1 kernel: BLAKE2/BLAKE2 sse/blake2b.c (CC0-1.0), any round count.

#include <immintrin.h>

#include <zilk_core/core/crypto/blake2f_simd.hpp>

#define HAVE_SSSE3
#define HAVE_SSE41
#include "blake2b-round.h"

namespace silkworm::blake2f_simd {

__attribute__((target("sse4.1"))) void compress_sse41(uint32_t rounds, uint64_t h[8], const uint64_t m[16],
                                                      const uint64_t t[2], bool last) noexcept {
    __m128i b0, b1, t0, t1;
    const __m128i r16 = _mm_setr_epi8(2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9);
    const __m128i r24 = _mm_setr_epi8(3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10);
    const __m128i m0 = LOADU(m + 0);
    const __m128i m1 = LOADU(m + 2);
    const __m128i m2 = LOADU(m + 4);
    const __m128i m3 = LOADU(m + 6);
    const __m128i m4 = LOADU(m + 8);
    const __m128i m5 = LOADU(m + 10);
    const __m128i m6 = LOADU(m + 12);
    const __m128i m7 = LOADU(m + 14);

    __m128i row1l = LOADU(h + 0);
    __m128i row1h = LOADU(h + 2);
    __m128i row2l = LOADU(h + 4);
    __m128i row2h = LOADU(h + 6);
    __m128i row3l = _mm_set_epi64x(static_cast<int64_t>(0xbb67ae8584caa73b), 0x6a09e667f3bcc908);
    __m128i row3h = _mm_set_epi64x(static_cast<int64_t>(0xa54ff53a5f1d36f1), 0x3c6ef372fe94f82b);
    __m128i row4l = _mm_xor_si128(_mm_set_epi64x(static_cast<int64_t>(0x9b05688c2b3e6c1f), 0x510e527fade682d1),
                                  LOADU(t));
    __m128i row4h = _mm_xor_si128(_mm_set_epi64x(0x5be0cd19137e2179, 0x1f83d9abfb41bd6b),
                                  _mm_set_epi64x(0, last ? -1 : 0));

    // Round i uses SIGMA[i % 10].
    for (uint32_t n = rounds; n != 0;) {
        ROUND(0);
        if (--n == 0) break;
        ROUND(1);
        if (--n == 0) break;
        ROUND(2);
        if (--n == 0) break;
        ROUND(3);
        if (--n == 0) break;
        ROUND(4);
        if (--n == 0) break;
        ROUND(5);
        if (--n == 0) break;
        ROUND(6);
        if (--n == 0) break;
        ROUND(7);
        if (--n == 0) break;
        ROUND(8);
        if (--n == 0) break;
        ROUND(9);
        --n;
    }

    STOREU(h + 0, _mm_xor_si128(LOADU(h + 0), _mm_xor_si128(row3l, row1l)));
    STOREU(h + 2, _mm_xor_si128(LOADU(h + 2), _mm_xor_si128(row3h, row1h)));
    STOREU(h + 4, _mm_xor_si128(LOADU(h + 4), _mm_xor_si128(row4l, row2l)));
    STOREU(h + 6, _mm_xor_si128(LOADU(h + 6), _mm_xor_si128(row4h, row2h)));
}

}  // namespace silkworm::blake2f_simd
