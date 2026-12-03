// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The walk z6m_warm runs: whole tables through a read cursor, one read
// transaction at a time renewed every ~renew_ms so a live writer's freed pages
// are not pinned for the whole run (mdbx reader lag). WarmOpts::only_key
// narrows the walk to one DUPSORT key's dups (per-address warming).
// Header-only so the test drives the same code the CLI does.

#pragma once

#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <mdbx.h>

#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct WarmStat {
    uint64_t rows{0};
    uint64_t bytes{0};   //!< key + value bytes read
    double seconds{0};   //!< wall time of the walk
    bool capped{false};  //!< stopped at WarmOpts::max_bytes
};

struct WarmOpts {
    uint64_t renew_ms{2000};  //!< a read txn lives at most this long (plus one batch)
    uint64_t pace_ms{0};      //!< sleep between batches
    size_t batch_rows{4096};  //!< rows per batch; progress, pace and renew check at a batch edge
    uint64_t max_bytes{0};    //!< budget for this table, 0 = no cap
    std::vector<uint8_t> only_key;  //!< DUPSORT table: walk just this key's dups, nothing else
};

//! At each batch edge as (table, rows, bytes, seconds since the walk started),
//! always with the read txn closed; false stops this table.
using WarmProgress = std::function<bool(const char*, uint64_t, uint64_t, double)>;

//! Walk `table` read-only, in key order, touching every row's pages.
inline Result<WarmStat> warm_table(HostDb& db, std::string_view table, const WarmOpts& o,
                                   const WarmProgress& on_progress = {}) {
    constexpr size_t kOffPage = 2048;  // mdbx: values at least this big live off the leaf page
    constexpr size_t kWarmPage = 4096;
    WarmStat out{};
    // Off-page values: mdbx hands back a pointer into its own page, so the data
    // pages are read only if the walk touches them.
    volatile uint64_t touched = 0;
    const auto t0 = std::chrono::steady_clock::now();
    const auto since0 = [&] {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    };
    // Resume point across a renew, copied while its pages are live.
    std::vector<uint8_t> last_key, last_val;
    bool have_pos = false;  // last_key holds a counted row (a key may be zero-length)
    MDBX_dbi dbi = 0;
    unsigned dbi_flags = 0;
    const std::string name{table};
    const auto same = [](const MDBX_val& v, const std::vector<uint8_t>& b) {
        return v.iov_len == b.size() && (b.empty() || std::memcmp(v.iov_base, b.data(), b.size()) == 0);
    };
    // iov_base is void*: const vector data would not convert (o is const)
    auto* const ok = const_cast<uint8_t*>(o.only_key.data());

    for (;;) {
        bool done = false, pace_due = false, progress_due = false;
        {
            auto tr = db.begin_read();
            if (!tr) return std::unexpected(tr.error());
            auto txn = std::move(*tr);
            if (dbi == 0) {
                if (mdbx_dbi_open(txn.raw(), name.c_str(), MDBX_DB_ACCEDE, &dbi) != MDBX_SUCCESS) {
                    return std::unexpected(Error::kNotFound);  // no such table in this store
                }
                (void)mdbx_dbi_flags(txn.raw(), dbi, &dbi_flags);
            }
            MDBX_cursor* c = nullptr;
            if (mdbx_cursor_open(txn.raw(), dbi, &c) != MDBX_SUCCESS) {
                return std::unexpected(Error::kDbIo);
            }
            MDBX_val k{}, v{};
            int rc;
            if (!have_pos) {
                if (o.only_key.empty()) {
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST);
                } else {
                    k = {ok, o.only_key.size()};
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_KEY);  // NOTFOUND: key absent
                }
            } else if (!o.only_key.empty()) {
                // Resume inside one key: GET_BOTH_RANGE under an exact key; a landing on
                // any other key means every dup of only_key was already counted.
                k = {ok, o.only_key.size()};
                v = {last_val.data(), last_val.size()};
                rc = mdbx_cursor_get(c, &k, &v, MDBX_GET_BOTH_RANGE);
                if (rc == MDBX_SUCCESS && same(k, o.only_key)) {
                    if (same(v, last_val)) rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_DUP);
                    // else: an uncounted dup >= last_val — count it
                } else if (rc == MDBX_SUCCESS) {
                    rc = MDBX_NOTFOUND;  // landed past the key: every dup counted
                }
            } else if ((dbi_flags & MDBX_DUPSORT) != 0) {
                k = {last_key.data(), last_key.size()};
                v = {last_val.data(), last_val.size()};
                rc = mdbx_cursor_get(c, &k, &v, MDBX_GET_BOTH_RANGE);
                if (rc == MDBX_NOTFOUND) {
                    // A writer removed every dup of last_key at or above last_val:
                    // the key's remaining dups were all counted, so step over the key.
                    k = {last_key.data(), last_key.size()};
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
                    if (rc == MDBX_SUCCESS && same(k, last_key)) {
                        rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_NODUP);
                    }  // else: already on the next key's first (uncounted) dup
                } else if (rc == MDBX_SUCCESS && same(k, last_key) && same(v, last_val)) {
                    // At the counted pair itself: step past it. A pair a writer removed
                    // meanwhile leaves the cursor on the next one, which is uncounted.
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
                }
            } else {
                k = {last_key.data(), last_key.size()};
                rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
                if (rc == MDBX_SUCCESS && same(k, last_key)) rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
            const auto opened = std::chrono::steady_clock::now();
            // only_key mode never leaves the key: NEXT_DUP ends it (NOTFOUND) instead of walking on
            const auto step = [&] {
                return mdbx_cursor_get(c, &k, &v, o.only_key.empty() ? MDBX_NEXT : MDBX_NEXT_DUP);
            };
            uint64_t batch = 0;
            while (rc == MDBX_SUCCESS) {
                ++out.rows;
                out.bytes += k.iov_len + v.iov_len;
                if (v.iov_len >= kOffPage) {  // one byte per page: the rest of the value is never read
                    const auto* p = static_cast<const uint8_t*>(v.iov_base);
                    for (size_t off = 0; off < v.iov_len; off += kWarmPage) touched += p[off];
                }
                if (o.max_bytes != 0 && out.bytes >= o.max_bytes) {
                    out.capped = true;
                    done = true;
                    break;
                }
                if (++batch < o.batch_rows) {
                    rc = step();
                    continue;
                }
                batch = 0;
                last_key.assign(static_cast<const uint8_t*>(k.iov_base),
                                static_cast<const uint8_t*>(k.iov_base) + k.iov_len);
                last_val.assign(static_cast<const uint8_t*>(v.iov_base),
                                static_cast<const uint8_t*>(v.iov_base) + v.iov_len);
                have_pos = true;
                // The callback must run with no read txn open (it may print, pace,
                // or write on the same env), so a pending callback ends this txn.
                progress_due = on_progress != nullptr;
                if (progress_due || std::chrono::steady_clock::now() - opened >=
                                        std::chrono::milliseconds(o.renew_ms) ||
                    o.pace_ms != 0) {
                    pace_due = o.pace_ms != 0;
                    break;  // fresh read txn next round; sleep first if pacing
                }
                rc = step();
            }
            mdbx_cursor_close(c);
            if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) return std::unexpected(Error::kDbIo);
            if (rc == MDBX_NOTFOUND) done = true;  // the end of the table
        }  // txn ends here: its reader slot is freed before any sleep or callback
        if (progress_due && !on_progress(name.c_str(), out.rows, out.bytes, since0())) done = true;
        if (done) {
            (void)touched;
            out.seconds = since0();
            return out;
        }
        if (pace_due) std::this_thread::sleep_for(std::chrono::milliseconds(o.pace_ms));
    }
}

//! Dup count of one DUPSORT key in `table` (0 if the key is absent); reads no
//! value pages -- the estimate --dry-run prints is count * 64.
inline Result<uint64_t> dup_count(HostDb& db, std::string_view table,
                                  const std::vector<uint8_t>& key) {
    auto tr = db.begin_read();
    if (!tr) return std::unexpected(tr.error());
    auto txn = std::move(*tr);
    const std::string name{table};
    MDBX_dbi dbi = 0;
    if (mdbx_dbi_open(txn.raw(), name.c_str(), MDBX_DB_ACCEDE, &dbi) != MDBX_SUCCESS) {
        return std::unexpected(Error::kNotFound);
    }
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(txn.raw(), dbi, &c) != MDBX_SUCCESS) {
        return std::unexpected(Error::kDbIo);
    }
    MDBX_val k{const_cast<uint8_t*>(key.data()), key.size()}, v{};
    uint64_t n = 0;
    const int rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_KEY);
    if (rc == MDBX_SUCCESS) {
        size_t cnt = 0;
        if (mdbx_cursor_count(c, &cnt) == MDBX_SUCCESS) n = cnt;
    } else if (rc != MDBX_NOTFOUND) {
        mdbx_cursor_close(c);
        return std::unexpected(Error::kDbIo);
    }
    mdbx_cursor_close(c);
    return n;
}

}  // namespace zilkworm::host
