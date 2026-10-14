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

#include <atomic>
#include <cerrno>
#include <chrono>
#include <thread>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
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

//! Readers that walk 2-byte key-prefix ranges of a table a bounded window
//! ahead of the writer's own walk, touching the leaf pages so the writer finds
//! them in the page cache. A single cursor walk is one random 4 KB read per
//! leaf at queue depth 1 (measured ~11 MB/s on the code table); sixteen walks
//! at once use the drive. Nothing is buffered.
class RangeWarmers {
  public:
    RangeWarmers(MDBX_env* env, const std::string& table, unsigned threads, unsigned window)
        : env_{env}, table_{table}, window_{window} {
        for (unsigned t = 0; t < threads; ++t) readers_.emplace_back([this] { run(); });
    }
    ~RangeWarmers() { finish(); }
    void advance(unsigned prefix) noexcept { limit_.store(std::min(65536u, prefix + window_)); }
    void finish() {
        limit_.store(65536);
        for (auto& r : readers_) if (r.joinable()) r.join();
        readers_.clear();
    }
    unsigned long long pages() const noexcept { return rows_.load(); }

  private:
    void run() {
        MDBX_txn* txn = nullptr;
        if (mdbx_txn_begin(env_, nullptr, MDBX_TXN_RDONLY, &txn) != MDBX_SUCCESS) return;
        MDBX_dbi dbi = 0;
        if (mdbx_dbi_open(txn, table_.c_str(), MDBX_DB_ACCEDE, &dbi) != MDBX_SUCCESS) {
            mdbx_txn_abort(txn);
            return;
        }
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(txn, dbi, &c) != MDBX_SUCCESS) {
            mdbx_txn_abort(txn);
            return;
        }
        unsigned long long mine = 0;
        for (;;) {
            unsigned p = next_.load();
            if (p >= 65536) break;
            if (p >= limit_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            if (!next_.compare_exchange_weak(p, p + 1)) continue;
            uint8_t lo[2] = {static_cast<uint8_t>(p >> 8), static_cast<uint8_t>(p & 0xFF)};
            MDBX_val k{lo, 2}, v{};
            int rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
            while (rc == MDBX_SUCCESS) {
                const auto* kb = static_cast<const uint8_t*>(k.iov_base);
                if (k.iov_len < 2 || kb[0] != lo[0] || kb[1] != lo[1]) break;
                ++mine;
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
        }
        rows_.fetch_add(mine);
        mdbx_cursor_close(c);
        mdbx_txn_abort(txn);
    }

    MDBX_env* env_;
    std::string table_;
    unsigned window_;
    std::atomic<unsigned> next_{0}, limit_{0};
    std::atomic<unsigned long long> rows_{0};
    std::vector<std::thread> readers_;
};

}  // namespace

int main(int argc, char** argv) {
    std::string src, dst;
    size_t commit_mb = 1024;
    unsigned warm_threads = 16, warm_window = 64;
    std::string only;  // copy just this table (testing)
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { std::fprintf(stderr, "%s needs a value\n", a.c_str()); std::exit(2); }
            return argv[++i];
        };
        if (a == "--src") src = next();
        else if (a == "--dst") dst = next();
        else if (a == "--commit-mb") commit_mb = std::stoull(next());
        else if (a == "--warm-threads") warm_threads = static_cast<unsigned>(std::stoul(next()));
        else if (a == "--warm-window") warm_window = static_cast<unsigned>(std::stoul(next()));
        else if (a == "--only") only = next();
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
        if (!only.empty() && name != only) continue;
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
        MDBX_stat stt{};
        mdbx_dbi_stat(st, sdbi, &stt, sizeof stt);
        std::unique_ptr<RangeWarmers> warm;
        if (warm_threads > 1 && stt.ms_entries > 1000000) {
            warm = std::make_unique<RangeWarmers>(se, name, warm_threads, warm_window);
        }
        unsigned cur_prefix = 0;
        unsigned long long rows = 0, bytes = 0, since_commit = 0;
        MDBX_val k{}, v{};
        // APPEND for plain tables only. MDBX_APPENDDUP on a large dupsort table
        // produced a leaf page with keys out of order (mdbx_chk on the hoodi
        // copy: "corrupted leaf-page, node[23] key wrong order", mod-txnid of
        // the copy's own commit) with libmdbx 0.12.9; plain upserts in sorted
        // order are nearly as fast and go through the checked insert path.
        const MDBX_put_flags_t pf = static_cast<MDBX_put_flags_t>(dup ? MDBX_UPSERT : MDBX_APPEND);
        for (rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
            if (warm && k.iov_len >= 2) {
                const auto* kb = static_cast<const uint8_t*>(k.iov_base);
                const unsigned p = (static_cast<unsigned>(kb[0]) << 8) | kb[1];
                if (p != cur_prefix) {
                    cur_prefix = p;
                    warm->advance(p);
                }
            }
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
        if (warm) warm->finish();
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
