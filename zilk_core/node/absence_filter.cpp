// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// AbsenceFilter: the build scan, the persist file and the undo-journal replay.

#include "absence_filter.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>

#include <zilk_core/print.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

static_assert(std::atomic<uint64_t>::is_always_lock_free);  // the bits are written as uint64_t

AbsenceFilter::~AbsenceFilter() = default;

void AbsenceFilter::note_false_negative(const char* kind, const evmc::address& a,
                                        const evmc::bytes32& slot) const noexcept {
    bad_.fetch_add(1, std::memory_order_relaxed);
    sys_println(std::string{"{\"absent_filter_false_negative\":{\"kind\":\""} + kind + "\",\"addr\":\"" +
                silkworm::to_hex(ByteView{a.bytes, sizeof a.bytes}) + "\",\"slot\":\"" +
                silkworm::to_hex(ByteView{slot.bytes, 32}) + "\"}}");
}

void AbsenceFilter::enqueue_check_(Kind k, const evmc::address& a, const evmc::bytes32& w) const noexcept {
    std::lock_guard lk{chk_mu_};
    if (chk_q_.size() < kCheckQueueMax) chk_q_.push_back(Check{k, a, w});
}

// ---- build ---------------------------------------------------------------

bool AbsenceFilter::begin_build(const HostDb& db) noexcept {
    auto t = db.begin_read();
    if (!t) return false;
    uint64_t total = 0;
    for (const auto& [name, st] : db.table_stats(*t)) {
        if (name == "accounts" || name == "storage" || name == "code") total += st.entries;
    }
    rows_total_.store(total, std::memory_order_relaxed);
    const uint64_t n_keys = total == 0 ? 1 : total;
    n_blocks_ = (n_keys * 9 + 511) / 512;  // ~9 bits/key
    n_words_ = n_blocks_ * kWordsPerBlock;
    words_ = std::make_unique<std::atomic<uint64_t>[]>(n_words_);  // zeroed anon
    scan_ = Scan{};
    rows_done_.store(0, std::memory_order_relaxed);
    state_.store(State::kBuilding, std::memory_order_release);  // inserts armed from here
    return true;
}

namespace {
inline MDBX_val key_val_(const evmc::address& a) noexcept {
    return MDBX_val{const_cast<uint8_t*>(a.bytes), 20};
}
inline MDBX_val key_val_(const evmc::bytes32& h) noexcept {
    return MDBX_val{const_cast<uint8_t*>(h.bytes), 32};
}
}  // namespace

size_t AbsenceFilter::build_step(const HostDb& db) noexcept {
    if (words_ == nullptr || state_.load(std::memory_order_acquire) != State::kBuilding) return 0;
    auto t = db.begin_read();
    if (!t) return kStepError;
    size_t n = 0;
    // Accounts, then code, then storage (the long pole last, so the filter
    // answers "absent" for the 0.44 B accounts while slots are still scanning).
    if (scan_.phase == 0) {
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(t->raw(), db.account_dbi(), &c) != MDBX_SUCCESS) return kStepError;
        {
            MDBX_val k = key_val_(scan_.acc), v{};
            int rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
            if (rc == MDBX_SUCCESS && k.iov_len == 20 && std::memcmp(k.iov_base, scan_.acc.bytes, 20) == 0)
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);  // the resume key is done
            while (rc == MDBX_SUCCESS && n < kScanChunk) {
                if (k.iov_len == 20) {
                    std::memcpy(scan_.acc.bytes, k.iov_base, 20);
                    insert_account(scan_.acc);
                    ++n;
                }
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
            mdbx_cursor_close(c);
            if (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS) return kStepError;
            if (rc == MDBX_NOTFOUND) {
                scan_.phase = 1;
                scan_.code = evmc::bytes32{};  // the next phase resumes from its own start
            }
        }
    } else if (scan_.phase == 1) {
        // code: keys only, the bodies are not read
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(t->raw(), db.code_dbi(), &c) != MDBX_SUCCESS) return kStepError;
        {
            MDBX_val k = key_val_(scan_.code), v{};
            int rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
            if (rc == MDBX_SUCCESS && k.iov_len == 32 && std::memcmp(k.iov_base, scan_.code.bytes, 32) == 0)
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            while (rc == MDBX_SUCCESS && n < kScanChunk) {
                if (k.iov_len == 32) {
                    std::memcpy(scan_.code.bytes, k.iov_base, 32);
                    insert_code(scan_.code);
                    ++n;
                }
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
            mdbx_cursor_close(c);
            if (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS) return kStepError;
            if (rc == MDBX_NOTFOUND) {
                scan_.phase = 2;
                scan_.acc = evmc::address{};  // storage scans from its own start
                scan_.slot = evmc::bytes32{};
            }
        }
    } else {
        // storage: (address, slot) dups in order. The resume is the last row
        // fully processed, skipped once; a datum the resume lands on that is
        // not that row (it was deleted since) is processed.
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(t->raw(), db.storage_dbi(), &c) != MDBX_SUCCESS) return kStepError;
        {
            MDBX_val k = key_val_(scan_.acc), d = key_val_(scan_.slot);
            int rc = mdbx_cursor_get(c, &k, &d, MDBX_GET_BOTH_RANGE);
            if (rc == MDBX_NOTFOUND)  // this address has no datum at/after the resume slot
                rc = mdbx_cursor_get(c, &k, &d, MDBX_SET_RANGE);  // the address, or the next one
            bool first = true;
            while (rc == MDBX_SUCCESS && n < kScanChunk) {
                if (k.iov_len == 20 && d.iov_len >= 32) {
                    const bool resume_row = first && k.iov_len == 20 && d.iov_len >= 32 &&
                                            std::memcmp(k.iov_base, scan_.acc.bytes, 20) == 0 &&
                                            std::memcmp(d.iov_base, scan_.slot.bytes, 32) == 0;
                    first = false;
                    if (!resume_row) {
                        std::memcpy(scan_.acc.bytes, k.iov_base, 20);
                        std::memcpy(scan_.slot.bytes, d.iov_base, 32);
                        insert_slot(scan_.acc, scan_.slot);
                        ++n;
                    }
                    rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_DUP);
                    if (rc == MDBX_NOTFOUND) rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_NODUP);
                } else {
                    rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_NODUP);
                }
            }
            mdbx_cursor_close(c);
            if (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS) return kStepError;
            if (rc == MDBX_NOTFOUND) scan_.phase = 3;
        }
    }
    rows_done_.fetch_add(n, std::memory_order_relaxed);
    return n;
}

size_t AbsenceFilter::run_checks(const HostDb& db) noexcept {
    std::vector<Check> q;
    {
        std::lock_guard lk{chk_mu_};
        q.swap(chk_q_);
    }
    if (q.empty() || state() != State::kReady) return 0;
    auto t = db.begin_read();
    if (!t) return 0;  // a dropped sample, not a wrong answer
    size_t n = 0;
    for (const Check& c : q) {
        bool found = false;
        uint64_t key = 0;
        const char* kind = "account";
        if (c.kind == Kind::kAccount) {
            MDBX_val k = key_val_(c.addr), v{};
            found = mdbx_get(t->raw(), db.account_dbi(), &k, &v) == MDBX_SUCCESS;
            key = key_account(c.addr);
        } else if (c.kind == Kind::kSlot) {
            kind = "slot";
            MDBX_cursor* cur = nullptr;
            if (mdbx_cursor_open(t->raw(), db.storage_dbi(), &cur) != MDBX_SUCCESS) break;
            MDBX_val k = key_val_(c.addr), d = key_val_(c.word);
            found = mdbx_cursor_get(cur, &k, &d, MDBX_GET_BOTH_RANGE) == MDBX_SUCCESS && d.iov_len >= 32 &&
                    std::memcmp(d.iov_base, c.word.bytes, 32) == 0;
            mdbx_cursor_close(cur);
            key = key_slot(c.addr, c.word);
        } else {
            kind = "code";
            MDBX_val k = key_val_(c.word), v{};
            found = mdbx_get(t->raw(), db.code_dbi(), &k, &v) == MDBX_SUCCESS;
            key = key_code(c.word);
        }
        ++n;
        chk_.fetch_add(1, std::memory_order_relaxed);
        // A row committed after the answer had its bits set first: it re-probes "maybe".
        if (found && !probe_(key)) {
            bad_.fetch_add(1, std::memory_order_relaxed);
            state_.store(State::kOff, std::memory_order_release);
            sys_println(std::string{"{\"absent_filter\":\"false_negative\",\"kind\":\""} + kind + "\",\"addr\":\"" +
                        silkworm::to_hex(ByteView{c.addr.bytes, sizeof c.addr.bytes}) + "\",\"word\":\"" +
                        silkworm::to_hex(ByteView{c.word.bytes, 32}) + "\",\"filter\":\"off\"}");
            break;
        }
    }
    return n;
}

// ---- persist -------------------------------------------------------------

namespace {
constexpr char kMagic[8] = {'Z', '6', 'M', 'A', 'B', 'F', '0', '1'};
struct Header {
    char magic[8];
    uint64_t n_blocks;
    uint64_t n_keys;
    uint64_t height;
    evmc::bytes32 head_hash;
};
static_assert(sizeof(Header) == 64);
}  // namespace

bool AbsenceFilter::save(const std::filesystem::path& file, uint64_t height, const evmc::bytes32& head_hash,
                         const std::function<void()>& pause) const noexcept {
    if (words_ == nullptr) return false;
    const std::filesystem::path tmp = file.string() + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    Header h{};
    std::memcpy(h.magic, kMagic, 8);
    h.n_blocks = n_blocks_;
    h.n_keys = rows_total_.load(std::memory_order_relaxed);
    h.height = height;
    h.head_hash = head_hash;
    bool ok = ::write(fd, &h, sizeof h) == static_cast<ssize_t>(sizeof h);
    const uint64_t* bits = reinterpret_cast<const uint64_t*>(words_.get());
    const size_t bytes = n_words_ * 8;
    size_t off = 0;
    while (ok && off < bytes) {
        if (pause) pause();
        const size_t len = std::min<size_t>(kSaveChunk, bytes - off);
        const ssize_t w = ::write(fd, bits + off / 8, len);
        ok = w > 0 && static_cast<size_t>(w) == len;
        // writeback per chunk: no GiB of dirty pages, a short final fdatasync
        if (ok) (void)::sync_file_range(fd, static_cast<off_t>(sizeof h + off), static_cast<off_t>(len),
                                        SYNC_FILE_RANGE_WRITE);
        off += len;
    }
    ok = ok && ::fdatasync(fd) == 0;
    if (ok) (void)::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);  // clean now: drop the file's pages
    ::close(fd);
    if (ok) {
        std::error_code ec;
        std::filesystem::rename(tmp, file, ec);
        ok = !ec;
    } else {
        std::filesystem::remove(tmp);
    }
    if (ok) saved_height_.store(height, std::memory_order_relaxed);
    return ok;
}

bool AbsenceFilter::load_and_replay(const HostDb& db, const std::filesystem::path& file) noexcept {
    const int fd = ::open(file.c_str(), O_RDONLY);
    if (fd < 0) return false;
    Header h{};
    bool ok = ::read(fd, &h, sizeof h) == static_cast<ssize_t>(sizeof h) &&
              std::memcmp(h.magic, kMagic, 8) == 0 && h.n_blocks > 0;
    if (ok) {
        n_blocks_ = h.n_blocks;
        n_words_ = n_blocks_ * kWordsPerBlock;
        words_ = std::make_unique<std::atomic<uint64_t>[]>(n_words_);
        const uint64_t* bits = reinterpret_cast<const uint64_t*>(words_.get());
        const size_t bytes = n_words_ * 8;
        size_t off = 0;
        while (ok && off < bytes) {
            const size_t len = std::min<size_t>(32 << 20, bytes - off);
            const ssize_t r = ::pread(fd, const_cast<uint64_t*>(bits) + off / 8, len, static_cast<off_t>(sizeof h + off));
            ok = r > 0 && static_cast<size_t>(r) == len;
            off += len;
        }
    }
    ::close(fd);
    if (!ok) {
        words_.reset();
        n_blocks_ = 0;
        n_words_ = 0;
        return false;
    }
    // Replay the commits past the file's height from the undo journal: every
    // key each record names, present or not (a record cannot say create vs
    // overwrite; an extra bit is a read, never a wrong answer).
    auto t = db.begin_read();
    if (!t) {
        words_.reset();
        n_blocks_ = 0;
        n_words_ = 0;
        return false;
    }
    const Meta m = db.get_meta(*t);
    // The persist ahead of the head means an unwind happened and the journal's
    // records for the unwound blocks are gone, so the file cannot be repaired —
    // rebuild.
    if (h.height > m.head) {
        words_.reset();
        n_blocks_ = 0;
        n_words_ = 0;
        return false;
    }
    // A head that moved to another branch at the file's height (an unclean stop)
    // leaves the file's keys wrong and unrepairable — rebuild.
    const auto canon = db.get_canonical(*t, h.height);
    if (!canon || !(*canon == h.head_hash)) {
        words_.reset();
        n_blocks_ = 0;
        n_words_ = 0;
        return false;
    }
    // The persist behind the head replays the commits after it: every key each
    // record names, present or not (a record cannot say create vs overwrite; an
    // extra bit is a read, never a wrong answer).
    for (uint64_t n = h.height + 1; n <= m.head; ++n) {
        const auto u = db.get_undo(*t, n);
        if (!u) {  // outside the journal's retention: rebuild
            words_.reset();
            n_blocks_ = 0;
            n_words_ = 0;
            return false;
        }
        for (const auto& [addr, row] : u->accounts) insert_account(addr);
        for (const auto& [addr, slot, value] : u->storage) insert_slot(addr, slot);
    }
    // UndoRecord has no code key, so a CREATE in the gap is invisible to the
    // replay. Take the whole code table (small, ~3M rows) — a safe superset.
    if (h.height < m.head) {
        MDBX_cursor* c = nullptr;
        bool scan_ok = mdbx_cursor_open(t->raw(), db.code_dbi(), &c) == MDBX_SUCCESS;
        MDBX_val k{}, v{};
        int rc = scan_ok ? mdbx_cursor_get(c, &k, &v, MDBX_FIRST) : MDBX_NOTFOUND;
        while (scan_ok && rc == MDBX_SUCCESS) {
            if (k.iov_len == 32) {
                evmc::bytes32 ch;
                std::memcpy(ch.bytes, k.iov_base, 32);
                insert_code(ch);
            }
            rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
        }
        if (c != nullptr) mdbx_cursor_close(c);
        if (!scan_ok || (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS)) {
            words_.reset();
            n_blocks_ = 0;
            n_words_ = 0;
            return false;
        }
    }
    saved_height_.store(m.head, std::memory_order_relaxed);
    state_.store(State::kReady, std::memory_order_release);
    return true;
}

}  // namespace zilkworm::host