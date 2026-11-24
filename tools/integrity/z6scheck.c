// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6scheck: find what makes z6m_reconcile reject a chunked checkpoint before
// its "code done" line. For every chunk of the given kinds it checks:
//   CODE  keccak(bytecode) == the key it is stored under
//   HDRS  headers chain by parentHash, and the anchor (header block_number)
//         hashes to the header's block_hash
//   PREA/PRES  records strictly ascending across files (MultiSorted)
// and prints every failing record, with a diff against the key for CODE.
//   z6scheck <checkpoint-dir> <file.z6s>...   (files in manifest order per kind)
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "keccak_tiny.h"

static uint64_t u64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t u32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void hex(const uint8_t* p, int n) { for (int i = 0; i < n; i++) printf("%02x", p[i]); }

static uint8_t anchor_hash[32]; static uint64_t anchor_num; static int have_anchor_hdr;
static uint8_t prev_prea[32], prev_pres[32]; static int have_prea, have_pres;
static uint8_t prev_hdr_hash[32]; static uint64_t prev_hdr_num; static int have_prev_hdr;
static long bad_total, code_n, hdr_n, prea_n, pres_n; static int saw_anchor;

// RLP: the header is a list; its first item is parentHash (0xa0 + 32 bytes).
static const uint8_t* parent_of(const uint8_t* rlp, uint32_t len) {
    uint32_t p = 0;
    if (rlp[0] >= 0xf8) p = 1 + (rlp[0] - 0xf7); else if (rlp[0] >= 0xc0) p = 1; else return NULL;
    if (p + 33 > len || rlp[p] != 0xa0) return NULL;
    return rlp + p + 1;
}

int main(int argc, char** argv) {
    for (int a = 1; a < argc; a++) {
        int fd = open(argv[a], O_RDONLY); if (fd < 0) { perror(argv[a]); return 2; }
        struct stat st; fstat(fd, &st);
        const uint8_t* m = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) { perror("mmap"); return 2; }
        madvise((void*)m, st.st_size, MADV_SEQUENTIAL);
        if (memcmp(m, "Z6SN", 4)) { printf("%s: not a checkpoint chunk\n", argv[a]); continue; }
        if (!have_anchor_hdr) { anchor_num = u64(m + 20); memcpy(anchor_hash, m + 44, 32); have_anchor_hdr = 1; }
        uint32_t ns = u32(m + 120);
        for (uint32_t s = 0; s < ns; s++) {
            const uint8_t* e = m + 124 + 60 * s;
            uint64_t off = u64(e + 4), len = u64(e + 12);
            const uint8_t* b = m + off; uint64_t pos = 0;
            if (!memcmp(e, "CODE", 4)) {
                while (pos + 36 <= len) {
                    const uint8_t* h = b + pos; uint32_t l = u32(b + pos + 32); pos += 36;
                    if (pos + l > len) { printf("%s CODE: truncated record at %lu\n", argv[a], pos); bad_total++; break; }
                    uint8_t k[32]; keccak256(b + pos, l, k);
                    if (memcmp(k, h, 32)) {
                        printf("%s CODE BAD: key 0x", argv[a]); hex(h, 32); printf(" keccak 0x"); hex(k, 32);
                        printf(" len %u file-off %lu\n", l, (unsigned long)(off + pos)); bad_total++;
                    }
                    pos += l; code_n++;
                }
            } else if (!memcmp(e, "HDRS", 4)) {
                while (pos + 12 <= len) {
                    uint64_t num = u64(b + pos); uint32_t l = u32(b + pos + 8); pos += 12;
                    const uint8_t* rlp = b + pos; pos += l; hdr_n++;
                    uint8_t h[32]; keccak256(rlp, l, h);
                    const uint8_t* par = parent_of(rlp, l);
                    if (have_prev_hdr && num == prev_hdr_num + 1 && (!par || memcmp(par, prev_hdr_hash, 32))) {
                        printf("%s HDRS BAD: header %lu does not chain to %lu\n", argv[a], num, prev_hdr_num); bad_total++;
                    }
                    if (num == anchor_num) {
                        saw_anchor = 1;
                        if (memcmp(h, anchor_hash, 32)) {
                            printf("%s HDRS BAD: anchor %lu hashes to 0x", argv[a], num); hex(h, 32);
                            printf(", the file header says 0x"); hex(anchor_hash, 32); printf("\n"); bad_total++;
                        }
                    }
                    memcpy(prev_hdr_hash, h, 32); prev_hdr_num = num; have_prev_hdr = 1;
                }
            } else if (!memcmp(e, "PREA", 4) || !memcmp(e, "PRES", 4)) {
                int is_a = !memcmp(e, "PREA", 4); uint32_t rec = is_a ? 52 : 64;
                uint8_t* prev = is_a ? prev_prea : prev_pres; int* have = is_a ? &have_prea : &have_pres;
                if (len % rec) { printf("%s %.4s BAD: length %lu not a multiple of %u\n", argv[a], (const char*)e, len, rec); bad_total++; }
                for (; pos + rec <= len; pos += rec) {
                    if (*have && memcmp(b + pos, prev, 32) <= 0) {
                        printf("%s %.4s BAD: record at %lu not above the previous (0x", argv[a], (const char*)e, pos);
                        hex(prev, 32); printf(" then 0x"); hex(b + pos, 32); printf(")\n"); bad_total++;
                    }
                    memcpy(prev, b + pos, 32); *have = 1;
                    if (is_a) prea_n++; else pres_n++;
                }
            }
        }
        munmap((void*)m, st.st_size); close(fd);
    }
    printf("checked: %ld codes, %ld headers (anchor %lu %s), %ld PREA, %ld PRES; %ld bad\n", code_n, hdr_n,
           anchor_num, saw_anchor ? "seen" : "NOT SEEN", prea_n, pres_n, bad_total);
    return bad_total != 0;
}
