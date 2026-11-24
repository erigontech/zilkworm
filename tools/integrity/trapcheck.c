// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// trapcheck: hold <GiB> of RAM filled with 0xFF for <seconds>, re-scanning
// byte 2813 of every page every ~2 s and every byte every ~60 s. A byte that
// changes was written by something else (or a cell that decays): print when,
// which page, and the value, then restore it and keep watching.
//   trapcheck <GiB> <seconds>
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static double now() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

// Physical address of a virtual page (needs root; 0 otherwise).
static uint64_t phys_of(const void* va) {
    FILE* f = fopen("/proc/self/pagemap", "rb");
    if (!f) return 0;
    uint64_t e = 0;
    if (fseeko(f, (off_t)((uintptr_t)va / 4096 * 8), SEEK_SET) || fread(&e, 8, 1, f) != 1) e = 0;
    fclose(f);
    uint64_t pfn = e & ((1ull << 55) - 1);
    return (e >> 63) && pfn ? pfn * 4096 : 0;
}

// trapcheck <GiB> <seconds> [offline]: as root, prints the physical address of
// a flipping page; with `offline`, soft-offlines it and watches 60 s more.
int main(int argc, char** argv) {
    size_t gib = argc > 1 ? strtoull(argv[1], 0, 10) : 8;
    double secs = argc > 2 ? atof(argv[2]) : 600;
    int offline = argc > 3 && !strcmp(argv[3], "offline");
    uint64_t offlined = 0;
    size_t n = gib << 30, pages = n / 4096;
    uint8_t* m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (m == MAP_FAILED) { perror("mmap"); return 1; }
    madvise(m, n, MADV_NOHUGEPAGE);
    memset(m, 0xFF, n);
    double t0 = now(), last_full = t0;
    long hits = 0, scans = 0, full = 0;
    printf("holding %zu GiB (%zu pages) for %.0f s\n", gib, pages, secs); fflush(stdout);
    while (now() - t0 < secs) {
        for (size_t p = 0; p < pages; ++p) {
            volatile uint8_t* b = m + p * 4096 + 2813;
            if (*b != 0xFF) {
                uint64_t phys = phys_of(m + p * 4096);
                printf("t=%.1fs page %zu off 2813 got %02x xor %02x phys 0x%lx\n", now() - t0, p, *b,
                       (uint8_t)(*b ^ 0xFF), phys);
                fflush(stdout); *b = 0xFF; ++hits;
                if (offline && phys && phys != offlined) {
                    FILE* f = fopen("/sys/devices/system/memory/soft_offline_page", "w");
                    int ok = f && fprintf(f, "0x%lx\n", phys) > 0;
                    ok = f && (fclose(f) == 0) && ok;
                    printf("soft_offline_page 0x%lx: %s; watching another 60 s\n", phys, ok ? "done" : "FAILED");
                    fflush(stdout);
                    offlined = phys; secs = now() - t0 + 60;
                }
            }
        }
        ++scans;
        if (now() - last_full > 60) {
            const uint64_t* w = (const uint64_t*)m;
            for (size_t i = 0; i < n / 8; ++i) {
                if (w[i] == ~0ull) continue;
                size_t off = i * 8;
                printf("t=%.1fs full scan: page %zu off %zu word %016lx\n", now() - t0, off / 4096, off % 4096, w[i]);
                fflush(stdout); ((uint64_t*)m)[i] = ~0ull; ++hits;
            }
            ++full; last_full = now();
        }
        usleep(2000000);
    }
    printf("done: %.0f s, %ld quick scans, %ld full scans, %ld hits\n", now() - t0, scans, full, hits);
    return hits != 0;
}
