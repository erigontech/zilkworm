// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_dbcopy -- rebuild a z6m database by walking its tables, not its free list.
//
//   z6m_dbcopy --src <path> --dst <path> [--commit-mb <n>]
//
// mdbx_copy -c (compaction) and the allocator both read the garbage-collection
// records; a damaged GC record (mdbx_chk: "bad sequence") makes both fail with
// MDBX_CORRUPTED while every table is intact. This walks each named table
// through a read transaction in key order and appends the rows into a fresh
// environment, which therefore has a clean, minimal free list. Table flags
// (DUPSORT etc.) are taken from the source. Rows are appended, so the result
// is also compacted. A long read transaction on a live source pins its pages
// for the duration; the source keeps working and grows by what it writes.

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <mdbx.h>

namespace {

int die(const char* what, int rc) {
    std::fprintf(stderr, "%s: %s (%d)\n", what, mdbx_strerror(rc), rc);
    return 1;
}

double secs(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

}  // namespace

int main(int argc, char** argv) {
    std::string src, dst;
    size_t commit_mb = 1024;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { std::fprintf(stderr, "%s needs a value\n", a.c_str()); std::exit(2); }
            return argv[++i];
        };
        if (a == "--src") src = next();
        else if (a == "--dst") dst = next();
        else if (a == "--commit-mb") commit_mb = std::stoull(next());
        else { std::fprintf(stderr, "usage: z6m_dbcopy --src <path> --dst <path> [--commit-mb <n>]\n"); return 2; }
    }
    if (src.empty() || dst.empty()) {
        std::fprintf(stderr, "usage: z6m_dbcopy --src <path> --dst <path> [--commit-mb <n>]\n");
        return 2;
    }

    MDBX_env* se = nullptr;
    MDBX_env* de = nullptr;
    int rc = mdbx_env_create(&se);
    if (rc != MDBX_SUCCESS) return die("src env_create", rc);
    mdbx_env_set_option(se, MDBX_opt_max_db, 32);
    rc = mdbx_env_open(se, src.c_str(), static_cast<MDBX_env_flags_t>(MDBX_NOSUBDIR | MDBX_RDONLY), 0);
    if (rc != MDBX_SUCCESS) return die("src env_open", rc);

    rc = mdbx_env_create(&de);
    if (rc != MDBX_SUCCESS) return die("dst env_create", rc);
    mdbx_env_set_option(de, MDBX_opt_max_db, 32);
    // Same geometry as HostDb::open: 2 TB of address space, 4 KB pages, lazily backed.
    rc = mdbx_env_set_geometry(de, -1, -1, static_cast<intptr_t>(2ull << 40), -1, -1, 4096);
    if (rc != MDBX_SUCCESS) return die("dst geometry", rc);
    // Big write transactions: hold the dirty pages rather than spill them one at a time.
    mdbx_env_set_option(de, MDBX_opt_txn_dp_limit, 2u << 20);
    rc = mdbx_env_open(de, dst.c_str(),
                       static_cast<MDBX_env_flags_t>(MDBX_NOSUBDIR | MDBX_SAFE_NOSYNC | MDBX_LIFORECLAIM), 0664);
    if (rc != MDBX_SUCCESS) return die("dst env_open", rc);

    MDBX_txn* st = nullptr;
    rc = mdbx_txn_begin(se, nullptr, MDBX_TXN_RDONLY, &st);
    if (rc != MDBX_SUCCESS) return die("src txn", rc);

    // The main table's keys are the names of the named tables.
    MDBX_dbi main_dbi = 0;
    rc = mdbx_dbi_open(st, nullptr, MDBX_DB_DEFAULTS, &main_dbi);
    if (rc != MDBX_SUCCESS) return die("src main dbi", rc);
    std::vector<std::string> names;
    {
        MDBX_cursor* c = nullptr;
        rc = mdbx_cursor_open(st, main_dbi, &c);
        if (rc != MDBX_SUCCESS) return die("src main cursor", rc);
        MDBX_val k{}, v{};
        for (rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
            names.emplace_back(static_cast<const char*>(k.iov_base), k.iov_len);
        }
        mdbx_cursor_close(c);
    }
    std::printf("tables: %zu\n", names.size());

    const size_t commit_bytes = commit_mb << 20;
    const auto t_all = std::chrono::steady_clock::now();
    unsigned long long total_rows = 0, total_bytes = 0;
    for (const auto& name : names) {
        MDBX_dbi sdbi = 0;
        rc = mdbx_dbi_open(st, name.c_str(), MDBX_DB_ACCEDE, &sdbi);
        if (rc != MDBX_SUCCESS) return die(("src dbi " + name).c_str(), rc);
        unsigned flags = 0, state = 0;
        rc = mdbx_dbi_flags_ex(st, sdbi, &flags, &state);
        if (rc != MDBX_SUCCESS) return die(("src dbi flags " + name).c_str(), rc);
        const bool dup = (flags & MDBX_DUPSORT) != 0;

        MDBX_txn* dt = nullptr;
        rc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
        if (rc != MDBX_SUCCESS) return die("dst txn", rc);
        MDBX_dbi ddbi = 0;
        rc = mdbx_dbi_open(dt, name.c_str(), static_cast<MDBX_db_flags_t>(flags | MDBX_CREATE), &ddbi);
        if (rc != MDBX_SUCCESS) return die(("dst dbi " + name).c_str(), rc);

        MDBX_cursor* c = nullptr;
        rc = mdbx_cursor_open(st, sdbi, &c);
        if (rc != MDBX_SUCCESS) return die(("src cursor " + name).c_str(), rc);
        const auto t0 = std::chrono::steady_clock::now();
        unsigned long long rows = 0, bytes = 0, since_commit = 0;
        MDBX_val k{}, v{};
        const MDBX_put_flags_t pf = static_cast<MDBX_put_flags_t>(dup ? (MDBX_APPEND | MDBX_APPENDDUP) : MDBX_APPEND);
        for (rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
            MDBX_val kk = k, vv = v;
            int prc = mdbx_put(dt, ddbi, &kk, &vv, pf);
            if (prc != MDBX_SUCCESS) return die(("put " + name).c_str(), prc);
            ++rows;
            bytes += k.iov_len + v.iov_len;
            since_commit += k.iov_len + v.iov_len;
            if (since_commit >= commit_bytes) {
                prc = mdbx_txn_commit(dt);
                if (prc != MDBX_SUCCESS) return die("dst commit", prc);
                prc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
                if (prc != MDBX_SUCCESS) return die("dst txn", prc);
                since_commit = 0;
                std::printf("  %s: %llu rows, %.1f GB, %.0fs\n", name.c_str(), rows,
                            static_cast<double>(bytes) / 1e9, secs(t0));
                std::fflush(stdout);
            }
        }
        if (rc != MDBX_NOTFOUND) return die(("walk " + name).c_str(), rc);
        mdbx_cursor_close(c);
        rc = mdbx_txn_commit(dt);
        if (rc != MDBX_SUCCESS) return die("dst commit", rc);
        std::printf("table %s: %llu rows, %.1f GB, %.0fs%s\n", name.c_str(), rows,
                    static_cast<double>(bytes) / 1e9, secs(t0), dup ? " (dupsort)" : "");
        std::fflush(stdout);
        total_rows += rows;
        total_bytes += bytes;
    }
    mdbx_txn_abort(st);
    mdbx_env_sync(de);
    mdbx_env_close(de);
    mdbx_env_close(se);
    std::printf("done: %llu rows, %.1f GB in %.0fs\n", total_rows, static_cast<double>(total_bytes) / 1e9,
                secs(t_all));
    return 0;
}
