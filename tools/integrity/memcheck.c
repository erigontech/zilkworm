// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// memcheck: fill N GiB of RAM with patterns, read them back, report every
// mismatching byte (offset within the 4 KiB page, xor). Userspace, no root:
// it tests whatever physical frames the kernel hands it, so run it more than
// once to cover more frames.  memcheck <GiB> <passes>
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>

int main(int argc, char** argv) {
    size_t gib = argc > 1 ? strtoull(argv[1], 0, 10) : 8;
    int passes = argc > 2 ? atoi(argv[2]) : 2;
    size_t n = gib << 30, words = n / 8;
    uint64_t* m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (m == MAP_FAILED) { perror("mmap"); return 1; }
    const uint64_t pats[] = {~0ull, 0ull, 0xAAAAAAAAAAAAAAAAull, 0x5555555555555555ull};
    long total = 0;
    for (int p = 0; p < passes; ++p) {
        for (int k = 0; k < 6; ++k) {
            // k<4: solid patterns; k>=4: address-derived, so each word differs
            int addr = k >= 4;
            uint64_t base = addr ? (k == 4 ? 0x9E3779B97F4A7C15ull : 0xC2B2AE3D27D4EB4Full) : pats[k];
            for (size_t i = 0; i < words; ++i) m[i] = addr ? (i * base) ^ (base >> 7) : base;
            __sync_synchronize();
            long bad = 0;
            for (size_t i = 0; i < words; ++i) {
                uint64_t want = addr ? (i * base) ^ (base >> 7) : base, got = m[i];
                if (got == want) continue;
                for (int b = 0; b < 8; ++b) {
                    uint8_t w = want >> (8 * b), g = got >> (8 * b);
                    if (w == g) continue;
                    size_t off = i * 8 + b;
                    if (bad < 20)
                        printf("pass %d pattern %d: off %zu page-off %zu want %02x got %02x xor %02x\n", p, k, off,
                               off % 4096, w, g, (uint8_t)(w ^ g));
                    ++bad;
                }
            }
            total += bad;
            printf("pass %d pattern %d: %ld bad bytes\n", p, k, bad);
            fflush(stdout);
        }
    }
    printf("total bad bytes: %ld in %zu GiB x %d passes\n", total, gib, passes);
    return total != 0;
}
