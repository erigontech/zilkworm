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

size_t AbsenceFilter::build_step(const HostDb& db, size_t max_rows) noexcept {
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
            if (scan_.started && rc == MDBX_SUCCESS && k.iov_len == 20 &&
                std::memcmp(k.iov_base, scan_.acc.bytes, 20) == 0)
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);  // the resume key is done
            while (rc == MDBX_SUCCESS && n < max_rows) {
                if (k.iov_len == 20) {
                    std::memcpy(scan_.acc.bytes, k.iov_base, 20);
                    scan_.started = true;
                    insert_account(scan_.acc);
                    ++n;
                }
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
            mdbx_cursor_close(c);
            if (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS) return kStepError;
            if (rc == MDBX_NOTFOUND) {
                scan_.phase = 1;
                scan_.started = false;
                scan_.code = evmc::bytes32{};
            }
        }
    } else if (scan_.phase == 1) {
        // code: keys only, the bodies are not read
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(t->raw(), db.code_dbi(), &c) != MDBX_SUCCESS) return kStepError;
        {
            MDBX_val k = key_val_(scan_.code), v{};
            int rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
            if (scan_.started && rc == MDBX_SUCCESS && k.iov_len == 32 &&
                std::memcmp(k.iov_base, scan_.code.bytes, 32) == 0)
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            while (rc == MDBX_SUCCESS && n < max_rows) {
                if (k.iov_len == 32) {
                    std::memcpy(scan_.code.bytes, k.iov_base, 32);
                    scan_.started = true;
                    insert_code(scan_.code);
                    ++n;
                }
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
            mdbx_cursor_close(c);
            if (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS) return kStepError;
            if (rc == MDBX_NOTFOUND) {
                scan_.phase = 2;
                scan_.started = false;
                scan_.acc = evmc::address{};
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
            while (rc == MDBX_SUCCESS && n < max_rows) {
                if (k.iov_len == 20 && d.iov_len >= 32) {
                    const bool resume_row = first && scan_.started &&
                                            std::memcmp(k.iov_base, scan_.acc.bytes, 20) == 0 &&
                                            std::memcmp(d.iov_base, scan_.slot.bytes, 32) == 0;
                    first = false;
                    if (!resume_row) {
                        std::memcpy(scan_.acc.bytes, k.iov_base, 20);
                        std::memcpy(scan_.slot.bytes, d.iov_base, 32);
                        scan_.started = true;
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
constexpr char kMagicV1[8] = {'Z', '6', 'M', 'A', 'B', 'F', '0', '1'};  // complete, no tail
constexpr char kMagic[8] = {'Z', '6', 'M', 'A', 'B', 'F', '0', '2'};    // + Tail
struct Header {
    char magic[8];
    uint64_t n_blocks;
    uint64_t n_keys;
    uint64_t height;
    evmc::bytes32 head_hash;
};
static_assert(sizeof(Header) == 64);
struct Tail {
    uint64_t rows_done;
    uint8_t phase;
    uint8_t pad0[7];
    evmc::address acc;
    uint8_t pad1[12];
    evmc::bytes32 slot;
    evmc::bytes32 code;
    uint8_t started;
    uint8_t reserved[15];
};
static_assert(sizeof(Tail) == 128);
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
    Tail tl{};
    tl.rows_done = rows_done_.load(std::memory_order_relaxed);
    tl.phase = scan_.phase;
    tl.acc = scan_.acc;
    tl.slot = scan_.slot;
    tl.code = scan_.code;
    tl.started = scan_.started ? 1 : 0;
    constexpr off_t kBitsAt = sizeof(Header) + sizeof(Tail);
    bool ok = ::write(fd, &h, sizeof h) == static_cast<ssize_t>(sizeof h) &&
              ::write(fd, &tl, sizeof tl) == static_cast<ssize_t>(sizeof tl);
    const uint64_t* bits = reinterpret_cast<const uint64_t*>(words_.get());
    const size_t bytes = n_words_ * 8;
    size_t off = 0, prev_off = 0, prev_len = 0;
    while (ok && off < bytes) {
        if (pause) pause();
        const size_t len = std::min<size_t>(kSaveChunk, bytes - off);
        const ssize_t w = ::write(fd, bits + off / 8, len);
        ok = w > 0 && static_cast<size_t>(w) == len;
        // writeback per chunk; the previous chunk, clean by now, leaves the page cache (~2 chunks resident)
        if (ok) (void)::sync_file_range(fd, kBitsAt + static_cast<off_t>(off), static_cast<off_t>(len),
                                        SYNC_FILE_RANGE_WRITE);
        if (ok && prev_len != 0) {
            (void)::sync_file_range(fd, kBitsAt + static_cast<off_t>(prev_off), static_cast<off_t>(prev_len),
                                    SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER);
            (void)::posix_fadvise(fd, kBitsAt + static_cast<off_t>(prev_off), static_cast<off_t>(prev_len),
                                  POSIX_FADV_DONTNEED);
        }
        prev_off = off;
        prev_len = len;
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

void AbsenceFilter::drop_bits_() noexcept {
    words_.reset();
    n_blocks_ = 0;
    n_words_ = 0;
    scan_ = Scan{};
    rows_done_.store(0, std::memory_order_relaxed);
    rows_total_.store(0, std::memory_order_relaxed);
}

bool AbsenceFilter::read_tag_(const std::filesystem::path& file, Tag& tag) noexcept {
    const int fd = ::open(file.c_str(), O_RDONLY);
    if (fd < 0) return false;
    Header h{};
    const bool ok = ::read(fd, &h, sizeof h) == static_cast<ssize_t>(sizeof h) && h.n_blocks > 0 &&
                    (std::memcmp(h.magic, kMagicV1, 8) == 0 || std::memcmp(h.magic, kMagic, 8) == 0);
    ::close(fd);
    if (ok) tag = Tag{h.height, h.head_hash};
    return ok;
}

bool AbsenceFilter::load_bits_(const std::filesystem::path& file, Tag& tag) noexcept {
    const int fd = ::open(file.c_str(), O_RDONLY);
    if (fd < 0) return false;
    Header h{};
    Tail tl{};
    bool ok = ::read(fd, &h, sizeof h) == static_cast<ssize_t>(sizeof h) && h.n_blocks > 0;
    const bool v1 = ok && std::memcmp(h.magic, kMagicV1, 8) == 0;
    ok = ok && (v1 || std::memcmp(h.magic, kMagic, 8) == 0);
    if (ok && !v1) ok = ::read(fd, &tl, sizeof tl) == static_cast<ssize_t>(sizeof tl) && tl.phase <= 3;
    if (ok && v1) {
        tl.phase = 3;
        tl.rows_done = h.n_keys;
    }
    const off_t bits_at = static_cast<off_t>(sizeof h + (v1 ? 0 : sizeof tl));
    if (ok) {
        n_blocks_ = h.n_blocks;
        n_words_ = n_blocks_ * kWordsPerBlock;
        words_ = std::make_unique<std::atomic<uint64_t>[]>(n_words_);
        uint64_t* bits = reinterpret_cast<uint64_t*>(words_.get());
        const size_t bytes = n_words_ * 8;
        size_t off = 0;
        while (ok && off < bytes) {
            const size_t len = std::min<size_t>(32 << 20, bytes - off);
            const ssize_t r = ::pread(fd, bits + off / 8, len, bits_at + static_cast<off_t>(off));
            ok = r > 0 && static_cast<size_t>(r) == len;
            off += len;
        }
        (void)::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);  // the bits are anon now
    }
    ::close(fd);
    if (!ok) {
        drop_bits_();
        return false;
    }
    scan_ = Scan{tl.phase, tl.started != 0, tl.acc, tl.slot, tl.code};
    rows_total_.store(h.n_keys, std::memory_order_relaxed);
    rows_done_.store(tl.rows_done, std::memory_order_relaxed);
    tag = Tag{h.height, h.head_hash};
    return true;
}

bool AbsenceFilter::load_and_replay(const HostDb& db, const std::filesystem::path& file) noexcept {
    Tag tag{};
    if (!load_bits_(file, tag)) return false;
    auto t = db.begin_read();
    if (!t) {
        drop_bits_();
        return false;
    }
    const Meta m = db.get_meta(*t);
    // The persist ahead of the head means an unwind happened and the journal's
    // records for the unwound blocks are gone, so the file cannot be repaired —
    // rebuild (z6m_import --unwind-to retags it: open_for_unwind).
    if (tag.height > m.head) {
        drop_bits_();
        return false;
    }
    // A head that moved to another branch at the file's height (an unclean stop)
    // leaves the file's keys wrong and unrepairable — rebuild.
    const auto canon = db.get_canonical(*t, tag.height);
    if (!canon || !(*canon == tag.head_hash)) {
        drop_bits_();
        return false;
    }
    for (uint64_t n = tag.height + 1; n <= m.head; ++n) {
        const auto u = db.get_undo(*t, n);
        if (!u) {  // outside the journal's retention: rebuild
            drop_bits_();
            return false;
        }
        for (const auto& [addr, row] : u->accounts) insert_account(addr);
        for (const auto& [addr, slot, value] : u->storage) insert_slot(addr, slot);
    }
    // UndoRecord has no code key, so a CREATE in the gap is invisible to the
    // replay. Take the whole code table (small, ~3M rows) — a safe superset.
    if (tag.height < m.head) {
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
            drop_bits_();
            return false;
        }
    }
    saved_height_.store(m.head, std::memory_order_relaxed);
    state_.store(scan_done() ? State::kReady : State::kBuilding, std::memory_order_release);
    return true;
}

std::shared_ptr<AbsenceFilter> AbsenceFilter::open_for_unwind(const HostDb& db, const std::filesystem::path& file,
                                                              uint64_t target) noexcept {
    std::error_code ec;
    if (!std::filesystem::exists(file, ec)) return nullptr;
    std::shared_ptr<AbsenceFilter> f;
    try {
        f = std::make_shared<AbsenceFilter>(Mode::kOn);
    } catch (...) {
        std::filesystem::remove(file, ec);
        return nullptr;
    }
    Tag tag{};
    bool keep = false, load = false;
    if (read_tag_(file, tag)) {
        if (auto t = db.begin_read()) {
            const auto canon = db.get_canonical(*t, tag.height);
            const bool on_chain = tag.height <= db.get_meta(*t).head && canon && *canon == tag.head_hash;
            keep = on_chain && tag.height <= target;
            load = on_chain && tag.height > target;
        }
    }
    Tag bits_tag{};
    if (load && f->load_bits_(file, bits_tag) && bits_tag.height == tag.height && bits_tag.head_hash == tag.head_hash) {
        f->state_.store(State::kBuilding, std::memory_order_release);  // inserts armed, probes "maybe"
        return f;
    }
    if (!keep) std::filesystem::remove(file, ec);
    return nullptr;
}

}  // namespace zilkworm::host
