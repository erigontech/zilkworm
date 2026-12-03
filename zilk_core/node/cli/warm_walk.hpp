// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The walk z6m_warm runs: whole tables through a read cursor, one read
// transaction at a time renewed every ~renew_ms so a live writer's freed pages
// are not pinned for the whole run (mdbx reader lag). WarmOpts::only_key
// narrows the walk to one DUPSORT key's dups (per-address warming).
// Header-only so the test drives the same code the CLI does.

#pragma once

#include <algorithm>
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
#include <zilk_core/node/page_track.hpp>

namespace zilkworm::host {

struct WarmStat {
    uint64_t rows{0};
    uint64_t bytes{0};   //!< key + value bytes read
    double seconds{0};   //!< wall time of the walk
    bool capped{false};  //!< stopped at WarmOpts::max_bytes
};

//! Where a walk stopped: the last row it counted, so the next call resumes just
//! past it instead of counting the rows again. `rows` is the walk's own total,
//! kept by whoever asked for it -- warm_table only moves the other three.
struct WarmPos {
    bool have{false};      //!< key/val hold a counted row (a key may be zero-length)
    std::vector<uint8_t> key{}, val{};
    uint64_t rows{0};      //!< rows the walk has taken in all its segments
};

struct WarmOpts {
    uint64_t renew_ms{2000};  //!< a read txn lives at most this long (plus one batch)
    uint64_t pace_ms{0};      //!< sleep between batches
    size_t batch_rows{4096};  //!< rows per batch; progress, pace and renew check at a batch edge
    uint64_t max_bytes{0};    //!< budget for this table, 0 = no cap
    std::vector<uint8_t> only_key;  //!< DUPSORT table: walk just this key's dups, nothing else
    WarmPos* resume{nullptr};  //!< resume a stopped walk from here; null: start at the first row
    PageTrack* track{nullptr};               //!< --hot-warm: mark each leaf page read as warmed
    std::vector<uint32_t>* pages{nullptr};   //!< and append it here (consecutive duplicates once)
    //! Called per row while its read txn is open (the key and value point into the map).
    std::function<void(const MDBX_val&, const MDBX_val&)> on_row;
    //! Called once per read txn, still open, as the walk leaves it: `at_end` when no row is left
    //! in the table/key. What the callback learned of these pages is valid only until the txn ends.
    std::function<void(bool at_end)> on_edge;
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
    // Resume point: the caller's when it has one (a walk across calls), else this
    // call's across a renew; set at a batch edge, while its pages are live.
    WarmPos own;
    WarmPos& pos = o.resume != nullptr ? *o.resume : own;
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
            if (!pos.have) {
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
                v = {pos.val.data(), pos.val.size()};
                rc = mdbx_cursor_get(c, &k, &v, MDBX_GET_BOTH_RANGE);
                if (rc == MDBX_SUCCESS && same(k, o.only_key)) {
                    if (same(v, pos.val)) rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_DUP);
                    // else: an uncounted dup >= pos.val — count it
                } else if (rc == MDBX_SUCCESS) {
                    rc = MDBX_NOTFOUND;  // landed past the key: every dup counted
                }
            } else if ((dbi_flags & MDBX_DUPSORT) != 0) {
                k = {pos.key.data(), pos.key.size()};
                v = {pos.val.data(), pos.val.size()};
                rc = mdbx_cursor_get(c, &k, &v, MDBX_GET_BOTH_RANGE);
                if (rc == MDBX_NOTFOUND) {
                    // A writer removed every dup of pos.key at or above pos.val:
                    // the key's remaining dups were all counted, so step over the key.
                    k = {pos.key.data(), pos.key.size()};
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
                    if (rc == MDBX_SUCCESS && same(k, pos.key)) {
                        rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_NODUP);
                    }  // else: already on the next key's first (uncounted) dup
                } else if (rc == MDBX_SUCCESS && same(k, pos.key) && same(v, pos.val)) {
                    // At the counted pair itself: step past it. A pair a writer removed
                    // meanwhile leaves the cursor on the next one, which is uncounted.
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
                }
            } else {
                k = {pos.key.data(), pos.key.size()};
                rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
                if (rc == MDBX_SUCCESS && same(k, pos.key)) rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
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
                if (o.on_row) o.on_row(k, v);
                if (o.track != nullptr && o.pages != nullptr && o.track->covers(v.iov_base)) {
                    const uint32_t pg = o.track->page_of(v.iov_base);
                    if (o.pages->empty() || o.pages->back() != pg) {
                        o.pages->push_back(pg);
                        o.track->warmed(pg);
                    }
                }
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
                pos.key.assign(static_cast<const uint8_t*>(k.iov_base),
                                static_cast<const uint8_t*>(k.iov_base) + k.iov_len);
                pos.val.assign(static_cast<const uint8_t*>(v.iov_base),
                                static_cast<const uint8_t*>(v.iov_base) + v.iov_len);
                pos.have = true;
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
            if (o.on_edge) o.on_edge(rc == MDBX_NOTFOUND || done);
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

//! Inclusive runs of consecutive slot buckets (a slot's first 2 bytes) and where a
//! warm_ranges walk stopped: the run it is in and the last dup it counted there.
struct BucketRun {
    uint32_t lo{0}, hi{0};
};
struct RangePos {
    size_t run{0};
    std::vector<uint8_t> val{};  //!< empty: the run's first dup is next
};

//! Walk only the dups of DUPSORT key `key` whose first 2 bytes fall in `runs`: one
//! GET_BOTH_RANGE seek per run, then NEXT_DUP to the run's end. Batch edges as warm_table
//! (read txn closed at each, `on_progress` false stops with `pos` at the last counted
//! dup). pos.run == runs.size() when every run is done.
inline Result<WarmStat> warm_ranges(HostDb& db, std::string_view table, const std::vector<uint8_t>& key,
                                    const std::vector<BucketRun>& runs, RangePos& pos, const WarmOpts& o,
                                    const WarmProgress& on_progress = {}) {
    WarmStat out{};
    volatile uint64_t touched = 0;
    const auto t0 = std::chrono::steady_clock::now();
    const auto since0 = [&] {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    };
    MDBX_dbi dbi = 0;
    const std::string name{table};
    auto* const kp = const_cast<uint8_t*>(key.data());
    while (pos.run < runs.size()) {
        bool stop = false;
        {
            auto tr = db.begin_read();
            if (!tr) return std::unexpected(tr.error());
            auto txn = std::move(*tr);
            if (dbi == 0 && mdbx_dbi_open(txn.raw(), name.c_str(), MDBX_DB_ACCEDE, &dbi) != MDBX_SUCCESS) {
                return std::unexpected(Error::kNotFound);
            }
            MDBX_cursor* c = nullptr;
            if (mdbx_cursor_open(txn.raw(), dbi, &c) != MDBX_SUCCESS) return std::unexpected(Error::kDbIo);
            uint64_t batch = 0;
            while (pos.run < runs.size() && batch < o.batch_rows) {
                const BucketRun r = runs[pos.run];
                uint8_t probe[64]{};
                size_t plen = 32;
                const bool resumed = !pos.val.empty();
                if (resumed) {
                    plen = std::min<size_t>(pos.val.size(), sizeof probe);
                    std::memcpy(probe, pos.val.data(), plen);
                } else {
                    probe[0] = static_cast<uint8_t>(r.lo >> 8);
                    probe[1] = static_cast<uint8_t>(r.lo);
                }
                MDBX_val k{kp, key.size()}, v{probe, plen};
                int rc = mdbx_cursor_get(c, &k, &v, MDBX_GET_BOTH_RANGE);
                if (rc == MDBX_SUCCESS && resumed && v.iov_len == pos.val.size() &&
                    std::memcmp(v.iov_base, pos.val.data(), v.iov_len) == 0) {
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_DUP);  // the counted one: step past it
                }
                bool run_done = true;
                while (rc == MDBX_SUCCESS) {
                    const auto* p = static_cast<const uint8_t*>(v.iov_base);
                    if (v.iov_len < 32 || (uint32_t{p[0]} << 8 | p[1]) > r.hi) break;
                    ++out.rows;
                    out.bytes += k.iov_len + v.iov_len;
                    for (size_t i = 0; i < v.iov_len; i += 64) touched += p[i];
                    if (o.on_row) o.on_row(k, v);
                    if (++batch >= o.batch_rows) {
                        pos.val.assign(p, p + v.iov_len);
                        run_done = false;
                        break;
                    }
                    rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_DUP);
                }
                if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) {
                    mdbx_cursor_close(c);
                    return std::unexpected(Error::kDbIo);
                }
                if (!run_done) break;
                ++pos.run;
                pos.val.clear();
            }
            mdbx_cursor_close(c);
        }  // txn closed: the callback may sleep, print or write
        if (on_progress && !on_progress(name.c_str(), out.rows, out.bytes, since0())) stop = true;
        if (stop) break;
        if (o.pace_ms != 0 && pos.run < runs.size()) std::this_thread::sleep_for(std::chrono::milliseconds(o.pace_ms));
    }
    (void)touched;
    out.seconds = since0();
    return out;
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
