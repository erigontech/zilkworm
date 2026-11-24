// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// copycheck: on ONE cpu (pin it with taskset), copy an all-ones buffer over and
// over -- with `rep movsb` as the kernel's copy_from_user does, and with glibc
// memcpy -- and report every byte that comes out different (page offset, xor).
//   taskset -c N copycheck <GiB to copy per mode>
#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF (256u << 20)

static void rep_movsb(void* d, const void* s, size_t n) {
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
}

static long check(const uint8_t* d, int cpu, const char* mode, long* shown) {
    long bad = 0;
    const uint64_t* w = (const uint64_t*)d;
    for (size_t i = 0; i < BUF / 8; ++i) {
        if (w[i] == ~0ull) continue;
        for (int b = 0; b < 8; ++b) {
            uint8_t g = d[i * 8 + b];
            if (g == 0xFF) continue;
            size_t off = i * 8 + b;
            if ((*shown)++ < 10)
                printf("cpu %d %s: buffer-off %zu page-off %zu got %02x xor %02x\n", cpu, mode, off, off % 4096, g,
                       (uint8_t)(g ^ 0xFF));
            ++bad;
        }
    }
    return bad;
}

int main(int argc, char** argv) {
    size_t gib = argc > 1 ? strtoull(argv[1], 0, 10) : 16;
    size_t iters = (gib << 30) / BUF;
    uint8_t *src, *dst;
    if (posix_memalign((void**)&src, 4096, BUF) || posix_memalign((void**)&dst, 4096, BUF)) return 1;
    memset(src, 0xFF, BUF);
    int cpu = sched_getcpu();
    long shown = 0, bad_rep = 0, bad_mc = 0;
    for (size_t it = 0; it < iters; ++it) {
        memset(dst, 0, BUF);
        rep_movsb(dst, src, BUF);
        bad_rep += check(dst, cpu, "rep-movsb", &shown);
        memset(dst, 0, BUF);
        memcpy(dst, src, BUF);
        bad_mc += check(dst, cpu, "memcpy", &shown);
    }
    long bad_src = check(src, cpu, "source", &shown);
    printf("cpu %d (now %d): %zu GiB per mode: rep-movsb bad %ld, memcpy bad %ld, source bad %ld\n", cpu,
           sched_getcpu(), gib, bad_rep, bad_mc, bad_src);
    return (bad_rep || bad_mc || bad_src) ? 1 : 0;
}
