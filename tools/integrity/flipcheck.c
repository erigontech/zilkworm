// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// flipcheck <file> <offset> <len> <key-hex>: try every single-bit change of the
// bytes at [offset, offset+len) and report any whose keccak equals the key.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keccak_tiny.h"
int main(int argc, char** argv) {
    FILE* f = fopen(argv[1], "rb"); long off = atol(argv[2]); int len = atoi(argv[3]);
    uint8_t key[32]; for (int i = 0; i < 32; i++) sscanf(argv[4] + 2 * i, "%2hhx", &key[i]);
    uint8_t* b = malloc(len); fseek(f, off, SEEK_SET); if (fread(b, 1, len, f) != (size_t)len) return 2;
    uint8_t h[32]; int hits = 0;
    for (int i = 0; i < len; i++) for (int bit = 0; bit < 8; bit++) {
        b[i] ^= (1 << bit); keccak256(b, len, h);
        if (!memcmp(h, key, 32)) { printf("MATCH: byte %d (file offset %ld) bit %d: %02x -> %02x\n", i, off + i, bit, b[i] ^ (1 << bit), b[i]); hits++; }
        b[i] ^= (1 << bit);
    }
    printf("%d single-bit change(s) restore the key\n", hits);
    return hits == 1 ? 0 : 1;
}
