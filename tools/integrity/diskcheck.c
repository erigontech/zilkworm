// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// diskcheck: write <GiB> of a known pattern to <file> with O_DIRECT (no page
// cache: every block leaves from one buffer that is checked before each
// write), then read it back with O_DIRECT and report every bad byte.
// Each 4 KiB block: 8-byte block number, then 0xFF (a bit stuck at 0 shows).
//   diskcheck <file> <GiB> [write|read|both|buffered]
// buffered: the write goes through the page cache (many RAM frames), the read
// back is still O_DIRECT (from the disk).
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BUF (16u << 20)
#define BLK 4096u

static void fill(uint8_t* b, uint64_t first_blk) {
    memset(b, 0xFF, BUF);
    for (uint32_t i = 0; i < BUF / BLK; ++i) { uint64_t n = first_blk + i; memcpy(b + i * BLK, &n, 8); }
}
static double now() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "diskcheck <file> <GiB> [write|read|both]\n"); return 2; }
    const char* path = argv[1];
    uint64_t total = strtoull(argv[2], 0, 10) << 30, chunks = total / BUF;
    const char* mode = argc > 3 ? argv[3] : "both";
    uint8_t *b, *want;
    if (posix_memalign((void**)&b, BLK, BUF) || posix_memalign((void**)&want, BLK, BUF)) return 1;
    if (strcmp(mode, "read")) {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | (strcmp(mode, "buffered") ? O_DIRECT : 0), 0644);
        if (fd < 0) { perror("open w"); return 1; }
        double t0 = now();
        for (uint64_t c = 0; c < chunks; ++c) {
            fill(b, c * (BUF / BLK)); fill(want, c * (BUF / BLK));
            if (memcmp(b, want, BUF)) { printf("buffer bad before write at chunk %lu\n", c); return 3; }
            if (write(fd, b, BUF) != BUF) { perror("write"); return 1; }
            if (c % 1024 == 1023) { printf("wrote %lu GiB, %.0f MB/s\n", (c + 1) * BUF >> 30, (c + 1) * (double)BUF / (now() - t0) / 1e6); fflush(stdout); }
        }
        fsync(fd); close(fd);
        printf("write done in %.0f s\n", now() - t0); fflush(stdout);
    }
    if (strcmp(mode, "write")) {
        int fd = open(path, O_RDONLY | O_DIRECT);
        if (fd < 0) { perror("open r"); return 1; }
        long bad = 0; double t0 = now();
        for (uint64_t c = 0; c < chunks; ++c) {
            if (read(fd, b, BUF) != BUF) { perror("read"); return 1; }
            fill(want, c * (BUF / BLK));
            if (!memcmp(b, want, BUF)) continue;
            for (uint32_t i = 0; i < BUF; ++i) {
                if (b[i] == want[i]) continue;
                uint64_t off = c * BUF + i;
                if (bad < 50) printf("bad byte: off %lu block %lu page-off %lu want %02x got %02x xor %02x\n",
                                     off, off / BLK, off % BLK, want[i], b[i], want[i] ^ b[i]);
                ++bad;
            }
            fflush(stdout);
        }
        close(fd);
        printf("read done in %.0f s: %ld bad bytes in %lu GiB\n", now() - t0, bad, total >> 30);
        return bad != 0;
    }
    return 0;
}
