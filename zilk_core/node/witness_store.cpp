// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "witness_store.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {
    constexpr char kMagic[4] = {'Z', 'W', 'W', '1'};  //!< the legacy dump

    // The log's record: a fixed header, then `len` bytes of witness. The header
    // is checksummed on its own so a length can be trusted (or refused) before
    // it sizes a read, and the body has its own checksum so a record whose pages
    // were only partly written is recognised without parsing it.
    //
    //   0  u32 magic    "ZWR2"
    //   4  u32 kind     1 witness, 2 erase
    //   8  u64 seq      append order across both segments
    //  16  u64 lo       witness: its block; erase: first block erased
    //  24  u64 hi       erase: last block erased
    //  32  u32 len      body length (witness only; never 0)
    //  36  u32 crc      CRC-32 of the body
    //  40  u32 hcrc     CRC-32 of bytes 0..39
    constexpr size_t kHeaderSize = 44;
    constexpr uint32_t kRecMagic = uint32_t{'Z'} | uint32_t{'W'} << 8 | uint32_t{'R'} << 16 | uint32_t{'2'} << 24;
    constexpr uint32_t kKindWitness = 1;
    constexpr uint32_t kKindErase = 2;
    //! A witness is ~10 MB. A length past this is a damaged header, whatever its
    //! checksum says, and must not size an allocation.
    constexpr uint64_t kMaxBody = 1ull << 30;

    struct CrcTables {
        uint32_t t[8][256];
    };
    constexpr CrcTables make_crc_tables() {
        CrcTables c{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t v = i;
            for (int k = 0; k < 8; ++k) v = (v & 1u) ? (v >> 1) ^ 0xEDB88320u : v >> 1;
            c.t[0][i] = v;
        }
        for (uint32_t i = 0; i < 256; ++i) {
            for (size_t s = 1; s < 8; ++s) c.t[s][i] = (c.t[s - 1][i] >> 8) ^ c.t[0][c.t[s - 1][i] & 0xFFu];
        }
        return c;
    }
    constexpr CrcTables kCrc = make_crc_tables();

    //! CRC-32 (IEEE), slicing by 8: ~5 ms for a 10 MB witness. `crc` is the
    //! running state, 0xFFFFFFFF to start; the result is xored with the same on
    //! the way out (crc32()).
    uint32_t crc32_update(uint32_t crc, const uint8_t* p, size_t n) {
        while (n >= 8) {
            const uint32_t a = crc ^ (uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24);
            crc = kCrc.t[7][a & 0xFFu] ^ kCrc.t[6][(a >> 8) & 0xFFu] ^ kCrc.t[5][(a >> 16) & 0xFFu] ^
                  kCrc.t[4][a >> 24] ^ kCrc.t[3][p[4]] ^ kCrc.t[2][p[5]] ^ kCrc.t[1][p[6]] ^ kCrc.t[0][p[7]];
            p += 8;
            n -= 8;
        }
        while (n-- > 0) crc = kCrc.t[0][(crc ^ *p++) & 0xFFu] ^ (crc >> 8);
        return crc;
    }
    uint32_t crc32(const uint8_t* p, size_t n) { return crc32_update(0xFFFFFFFFu, p, n) ^ 0xFFFFFFFFu; }

    void put_le32(uint8_t* p, uint32_t v) {
        for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    void put_le64(uint8_t* p, uint64_t v) {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    uint32_t get_le32(const uint8_t* p) {
        return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
    }
    uint64_t get_le64(const uint8_t* p) {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= uint64_t{p[i]} << (8 * i);
        return v;
    }

    struct Rec {
        uint32_t kind{0};
        uint64_t seq{0};
        uint64_t lo{0};
        uint64_t hi{0};
        uint32_t len{0};
        uint32_t crc{0};
        int seg{0};
        uint64_t off{0};  //!< where the header starts in its segment
    };

    void encode_header(uint8_t* h, uint32_t kind, uint64_t seq, uint64_t lo, uint64_t hi, uint32_t len,
                       uint32_t crc) {
        put_le32(h + 0, kRecMagic);
        put_le32(h + 4, kind);
        put_le64(h + 8, seq);
        put_le64(h + 16, lo);
        put_le64(h + 24, hi);
        put_le32(h + 32, len);
        put_le32(h + 36, crc);
        put_le32(h + 40, crc32(h, 40));
    }
    //! False for anything that is not a header this code wrote: wrong magic
    //! (zeros, a legacy segment, garbage), a failed checksum, or fields that no
    //! writer produces.
    bool decode_header(const uint8_t* h, Rec& r) {
        if (get_le32(h) != kRecMagic || get_le32(h + 40) != crc32(h, 40)) return false;
        r.kind = get_le32(h + 4);
        r.seq = get_le64(h + 8);
        r.lo = get_le64(h + 16);
        r.hi = get_le64(h + 24);
        r.len = get_le32(h + 32);
        r.crc = get_le32(h + 36);
        if (r.kind == kKindWitness) return r.len != 0 && r.len <= kMaxBody;
        if (r.kind == kKindErase) return r.len == 0 && r.lo <= r.hi;
        return false;
    }

    struct Fd {
        int fd;
        explicit Fd(int f) : fd{f} {}
        ~Fd() {
            if (fd >= 0) ::close(fd);
        }
        Fd(const Fd&) = delete;
        Fd& operator=(const Fd&) = delete;
    };

    bool read_exact(int fd, void* buf, size_t n, uint64_t off) {
        auto* p = static_cast<uint8_t*>(buf);
        while (n > 0) {
            const ssize_t r = ::pread(fd, p, n, static_cast<off_t>(off));
            if (r < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (r == 0) return false;  // the file ends inside the record
            p += r;
            n -= static_cast<size_t>(r);
            off += static_cast<uint64_t>(r);
        }
        return true;
    }
    //! 0, or the errno of the write that failed.
    int write_exact(int fd, const void* buf, size_t n, uint64_t off) {
        const auto* p = static_cast<const uint8_t*>(buf);
        while (n > 0) {
            const ssize_t r = ::pwrite(fd, p, n, static_cast<off_t>(off));
            if (r < 0) {
                if (errno == EINTR) continue;
                return errno;
            }
            if (r == 0) return EIO;
            p += r;
            n -= static_cast<size_t>(r);
            off += static_cast<uint64_t>(r);
        }
        return 0;
    }

    //! A log line must never be the thing that throws: it is written from
    //! catch blocks and from the commit thread.
    void log_line(const char* msg) noexcept {
        try {
            sys_println(msg);
        } catch (...) {
        }
    }
    void log_line(const std::string& msg) noexcept {
        try {
            sys_println(msg);
        } catch (...) {
        }
    }

    // ---- the legacy dump ---------------------------------------------------
    bool put_u64(uint64_t v, std::FILE* f) {
        uint8_t b[8];
        put_le64(b, v);
        return std::fwrite(b, 1, 8, f) == 8;
    }
    bool put_u32(uint32_t v, std::FILE* f) {
        uint8_t b[4];
        put_le32(b, v);
        return std::fwrite(b, 1, 4, f) == 4;
    }
    bool read_n(std::FILE* f, void* p, size_t n) { return std::fread(p, 1, n, f) == n; }
    bool get_u64(std::FILE* f, uint64_t& out) {
        uint8_t b[8];
        if (!read_n(f, b, 8)) return false;
        out = get_le64(b);
        return true;
    }
    bool get_u32(std::FILE* f, uint32_t& out) {
        uint8_t b[4];
        if (!read_n(f, b, 4)) return false;
        out = get_le32(b);
        return true;
    }

    // ---- every live store, for WitnessStore::unwound_to ----------------------
    struct Registry {
        std::mutex mu;
        std::vector<WitnessStore*> stores;
    };
    Registry& registry() {
        static Registry* r = new Registry;  // never destroyed: a store may outlive main's statics
        return *r;
    }

    // ---- scanning a segment -------------------------------------------------
    struct Scan {
        std::vector<Rec> recs;
        uint64_t end{0};   //!< where the last intact record ends
        uint64_t size{0};  //!< the file's size
        bool existed{false};
    };

    bool body_intact(int fd, const Rec& r, std::vector<uint8_t>& buf) {
        uint32_t crc = 0xFFFFFFFFu;
        uint64_t off = r.off + kHeaderSize;
        uint64_t left = r.len;
        while (left > 0) {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(left, buf.size()));
            if (!read_exact(fd, buf.data(), n, off)) return false;
            crc = crc32_update(crc, buf.data(), n);
            off += n;
            left -= n;
        }
        return (crc ^ 0xFFFFFFFFu) == r.crc;
    }

    //! Walks the headers of a segment, skipping the bodies: a header says how far
    //! to the next one, and a bound against the file's size keeps a damaged
    //! length from sizing anything. The walk stops at the first header that is
    //! not intact, so zero-filled pages and torn appends are a tail, never data.
    //! Then the last records' bodies are checked, because the likeliest damage
    //! is an append whose header page reached the disk and whose body did not.
    Scan scan_segment(const std::filesystem::path& path, int seg) {
        Scan s;
        const Fd fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
        if (fd.fd < 0) return s;
        struct stat st {};
        if (::fstat(fd.fd, &st) != 0) return s;
        s.existed = true;
        s.size = static_cast<uint64_t>(st.st_size);
        uint8_t hb[kHeaderSize];
        uint64_t off = 0;
        while (off + kHeaderSize <= s.size) {
            Rec r;
            if (!read_exact(fd.fd, hb, kHeaderSize, off) || !decode_header(hb, r)) break;
            if (r.len > s.size - off - kHeaderSize) break;  // the body runs past the end of the file
            r.seg = seg;
            r.off = off;
            s.recs.push_back(r);
            off += kHeaderSize + r.len;
        }
        s.end = off;
        std::vector<uint8_t> buf;
        while (!s.recs.empty() && s.recs.back().kind == kKindWitness) {
            if (buf.empty()) buf.resize(1u << 20);
            if (body_intact(fd.fd, s.recs.back(), buf)) break;
            s.end = s.recs.back().off;
            s.recs.pop_back();
        }
        return s;
    }
}  // namespace

std::optional<WitnessBlock> witness_block(ByteView mfbd) {
    try {
        if (mfbd.size() < kInputHeaderSizeMFBD + sizeof(FlatBundleHeader)) return std::nullopt;
        uint32_t magic = 0, version = 0;
        uint64_t n_bundles = 0;
        std::memcpy(&magic, mfbd.data(), sizeof magic);
        std::memcpy(&version, mfbd.data() + 4, sizeof version);
        std::memcpy(&n_bundles, mfbd.data() + 8, sizeof n_bundles);
        if (magic != kInputMagicMFBD || version != kInputVersionMFBD || n_bundles == 0) return std::nullopt;

        const ByteView bundle = mfbd.substr(kInputHeaderSizeMFBD);
        FlatBundleHeader fh;
        std::memcpy(&fh, bundle.data(), sizeof fh);
        if (fh.magic != kFlatBundleMagic || fh.version != kFlatBundleVersion) return std::nullopt;
        if (fh.blocks_rlp_size <= sizeof(uint64_t) ||
            uint64_t{fh.blocks_rlp_off} + fh.blocks_rlp_size > bundle.size()) {
            return std::nullopt;
        }
        uint64_t n_blocks = 0;
        std::memcpy(&n_blocks, bundle.data() + fh.blocks_rlp_off, sizeof n_blocks);
        if (n_blocks == 0) return std::nullopt;

        // The block is a list whose first item, the header, is a list too.
        ByteView v = bundle.substr(fh.blocks_rlp_off + sizeof(uint64_t), fh.blocks_rlp_size - sizeof(uint64_t));
        const auto outer = silkworm::rlp::decode_header(v);
        if (!outer || !outer->list) return std::nullopt;
        const ByteView body = v.substr(0, outer->payload_length);
        ByteView after = body;
        const auto inner = silkworm::rlp::decode_header(after);
        if (!inner || !inner->list) return std::nullopt;
        ByteView header_rlp = body.substr(0, body.size() - after.size() + inner->payload_length);

        BlockHeader header;
        if (!silkworm::rlp::decode(header_rlp, header)) return std::nullopt;
        WitnessBlock wb;
        wb.number = header.number;
        wb.hash = header.hash();
        wb.parent_hash = header.parent_hash;
        return wb;
    } catch (...) {
        return std::nullopt;
    }
}

WitnessStore::WitnessStore(size_t keep, std::filesystem::path dir)
    : keep_{keep == 0 ? 1 : keep}, dir_{std::move(dir)}, file_{dir_ / "witnesses.dat"} {
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    try {
        load_last_dump();
    } catch (...) {
        log_line("{\"witness_store\":\"dump load failed\"}");
    }
    std::lock_guard lk{registry().mu};
    registry().stores.push_back(this);
}

WitnessStore::WitnessStore(size_t keep, std::filesystem::path dir, bool incremental)
    : keep_{keep == 0 ? 1 : keep}, dir_{std::move(dir)}, file_{dir_ / "witnesses.dat"} {
    incremental_ = incremental;
    std::error_code ec;
    if (!dir_.empty()) std::filesystem::create_directories(dir_, ec);
    try {
        if (dir_.empty()) {
            // memory only: nothing to load
        } else if (incremental_) {
            load_segments();
        } else {
            load_last_dump();
        }
    } catch (...) {
        // Nothing here may stop the node from starting: a store that could not
        // read its files serves nothing from them and writes after them.
        log_line("{\"witness_store\":\"load failed\"}");
    }
    std::lock_guard lk{registry().mu};
    registry().stores.push_back(this);
}

WitnessStore::~WitnessStore() {
    {
        auto& r = registry();
        std::lock_guard lk{r.mu};
        r.stores.erase(std::remove(r.stores.begin(), r.stores.end(), this), r.stores.end());
    }
    // Best effort: a clean shutdown keeps the resident witnesses the next run can
    // serve. A crash falls back to the last periodic dump. Incremental mode has
    // already written every landed witness.
    try {
        if (!incremental_) flush();
    } catch (...) {
    }
}

void WitnessStore::unwound_to(uint64_t block) {
    if (block == UINT64_MAX) return;
    auto& r = registry();
    std::lock_guard lk{r.mu};
    for (WitnessStore* s : r.stores) s->erase_from(block + 1);
}

void WitnessStore::trim_to(uint64_t db_head) {
    // The log's newest record, whatever it is for: the index's last entry. A
    // log that ends past the database's head holds witnesses of blocks the
    // database does not hold -- a kill between a batch's flush and the witness
    // thread's persist, or between a per-block commit and its persist -- and
    // they are cut here, once, the way an unwind would cut them.
    if (index_.empty()) return;
    const uint64_t newest = index_.rbegin()->first;
    if (newest <= db_head) return;
    log_line("{\"witness_store\":\"trimmed past the database head\",\"from\":" + std::to_string(db_head + 1) +
             ",\"to\":" + std::to_string(newest) + "}");
    erase_from(db_head + 1);
}

void WitnessStore::load_segments() {
    // The dump this mode replaced can be neither read nor refreshed any more: left
    // alone it is ~1 GB of witnesses at keep 128 that nothing serves.
    for (const auto& p : {file_, std::filesystem::path{file_.string() + ".tmp"}}) {
        std::error_code ec;
        const auto n = std::filesystem::file_size(p, ec);
        if (!ec && std::filesystem::remove(p, ec)) {
            log_line("{\"witness_store\":\"removed legacy dump\",\"file\":\"" + p.filename().string() +
                     "\",\"bytes\":" + std::to_string(n) + "}");
        }
    }

    Scan scans[2] = {scan_segment(segment(0), 0), scan_segment(segment(1), 1)};
    for (int i = 0; i < 2; ++i) {
        // A crash mid-append leaves a torn tail; cut it, or the next append
        // would land behind it where no reader gets to. A file that is not a log
        // at all (a segment of the format before this one) is all tail.
        if (scans[i].existed && scans[i].size > scans[i].end) {
            log_line("{\"witness_store\":\"cut unreadable segment tail\",\"segment\":" + std::to_string(i) +
                     ",\"bytes\":" + std::to_string(scans[i].size - scans[i].end) + "}");
            std::error_code ec;
            std::filesystem::resize_file(segment(i), scans[i].end, ec);
        }
    }

    // The newest record says which segment is active -- not the highest block
    // number: after a reorg the newest records are the lower ones.
    uint64_t newest[2] = {0, 0};
    std::vector<Rec> all;
    for (const Scan& s : scans) {
        for (const Rec& r : s.recs) {
            newest[r.seg] = std::max(newest[r.seg], r.seq);
            all.push_back(r);
        }
    }
    active_ = newest[1] > newest[0] ? 1 : 0;
    active_off_ = scans[active_].end;
    active_count_ = static_cast<size_t>(std::count_if(scans[active_].recs.begin(), scans[active_].recs.end(),
                                                      [](const Rec& r) { return r.kind == kKindWitness; }));
    next_seq_ = std::max(newest[0], newest[1]) + 1;

    // Oldest first: the last record for a block wins, and a tombstone removes
    // what was appended before it and nothing after.
    std::stable_sort(all.begin(), all.end(), [](const Rec& a, const Rec& b) { return a.seq < b.seq; });
    for (const Rec& r : all) {
        if (r.kind == kKindWitness) {
            index_[r.lo] = Loc{r.seg, r.off, r.len, r.crc, r.seq};
        } else {
            index_.erase(index_.lower_bound(r.lo), index_.upper_bound(r.hi));
        }
    }
}

bool WitnessStore::append_locked(uint32_t kind, uint64_t lo, uint64_t hi, const Bytes* body, uint32_t body_crc) {
    // Rotate lazily, on the append that needs the room: truncating at open would
    // destroy the older segment before anything asked for the space.
    if (kind == kKindWitness && active_count_ >= keep_) rotate_locked();

    const uint32_t len = body != nullptr ? static_cast<uint32_t>(body->size()) : 0;
    uint8_t hdr[kHeaderSize];
    encode_header(hdr, kind, next_seq_, lo, hi, len, body_crc);

    const Fd fd{::open(segment(active_).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644)};
    if (fd.fd < 0) {
        log_line("{\"witness_store\":\"segment open failed\",\"errno\":" + std::to_string(errno) + "}");
        return false;
    }
    // Appends go where the last good record ended, not where the file happens to
    // end: a rolled-back append may have left bytes behind.
    struct stat st {};
    if (::fstat(fd.fd, &st) == 0) {
        const auto size = static_cast<uint64_t>(st.st_size);
        if (size > active_off_ && ::ftruncate(fd.fd, static_cast<off_t>(active_off_)) != 0) {
            log_line("{\"witness_store\":\"segment cut failed\",\"errno\":" + std::to_string(errno) + "}");
            return false;
        }
        if (size < active_off_) active_off_ = size;  // the file lost its tail behind our back
    }

    int err = write_exact(fd.fd, hdr, kHeaderSize, active_off_);
    if (err == 0 && body != nullptr) err = write_exact(fd.fd, body->data(), body->size(), active_off_ + kHeaderSize);
    if (err != 0) {
        // One short write (ENOSPC, EFBIG, EIO) must not strand every later
        // record behind a torn one: cut back to the last good end.
        const bool cut = ::ftruncate(fd.fd, static_cast<off_t>(active_off_)) == 0;
        log_line("{\"witness_store\":\"segment write failed\",\"block\":" + std::to_string(lo) +
                 ",\"errno\":" + std::to_string(err) + (cut ? "" : ",\"cut\":false") + "}");
        return false;
    }

#ifdef __linux__
    // Write the record back now and drop it from the page cache: the log is read
    // only after a restart or for a block beyond the resident set, while the
    // ~9 MB a block appends would otherwise sit in the cache and push out the
    // database's pages, whose re-reads are the node's cold reads. Runs on the
    // commit thread, at idle IO priority, between blocks.
    {
        const auto rec_off = static_cast<off64_t>(active_off_);
        const auto rec_len = static_cast<off64_t>(kHeaderSize + len);
        if (::sync_file_range(fd.fd, rec_off, rec_len,
                              SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER) == 0) {
            (void)::posix_fadvise(fd.fd, static_cast<off_t>(rec_off), static_cast<off_t>(rec_len),
                                  POSIX_FADV_DONTNEED);
        }
    }
#endif
    const uint64_t seq = next_seq_++;
    const uint64_t off = active_off_;
    active_off_ += kHeaderSize + len;
    if (kind == kKindWitness) {
        ++active_count_;
        std::lock_guard lk{mu_};
        index_[lo] = Loc{active_, off, len, body_crc, seq};
    }
    dumps_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

void WitnessStore::rotate_locked() {
    const int next = 1 - active_;
    const Fd t{::open(segment(next).c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};  // the older segment goes
    if (t.fd < 0) {
        // Keep appending to the full segment rather than lose the block; the next
        // append tries again.
        log_line("{\"witness_store\":\"segment rotate failed\",\"errno\":" + std::to_string(errno) + "}");
        return;
    }
    {
        // After the truncate, not before: a reader that already holds a location
        // in it finds an empty file or a newer record, and its checks refuse both.
        std::lock_guard lk{mu_};
        for (auto it = index_.begin(); it != index_.end();) {
            it = it->second.seg == next ? index_.erase(it) : std::next(it);
        }
    }
    active_ = next;
    active_count_ = 0;
    active_off_ = 0;
}

bool WitnessStore::persist(uint64_t block) {
    if (!incremental_ || dir_.empty()) return false;
    // Runs on the commit thread, after the block has landed: nothing in here may
    // throw, and the copy that used to sit under mu_ is a shared pointer now.
    try {
        std::shared_ptr<const Bytes> w;
        {
            std::lock_guard lk{mu_};
            if (const auto it = mem_.find(block); it != mem_.end()) w = it->second.bytes;
        }
        if (!w) {
            log_line("{\"witness_store\":\"persist skipped: block not resident\",\"block\":" + std::to_string(block) +
                     "}");
            return false;
        }
        if (w->size() > kMaxBody) {
            log_line("{\"witness_store\":\"persist skipped: witness too large\",\"block\":" + std::to_string(block) +
                     "}");
            return false;
        }
        const uint32_t crc = crc32(w->data(), w->size());
        std::lock_guard lk{log_mu_};
        {
            // Still the witness that was staged? An unwind that ran while the
            // checksum was computed has erased it, and a record appended now would
            // land after the tombstone and bring the dead block back.
            std::lock_guard mem_lk{mu_};
            const auto it = mem_.find(block);
            if (it == mem_.end() || it->second.bytes != w) return false;
        }
        return append_locked(kKindWitness, block, 0, w.get(), crc);
    } catch (...) {
        log_line("{\"witness_store\":\"persist failed\"}");
        return false;
    }
}

size_t WitnessStore::resident() const noexcept {
    std::lock_guard lk{mu_};
    return mem_.size();
}

void WitnessStore::put(uint64_t block, Bytes witness) {
    // Flush outside the lock (stage() has released it): it is file I/O, and
    // get() must not block on it.
    if (stage(block, std::move(witness))) {
        flush();
    } else if (incremental_) {
        persist(block);
    }
}

void WitnessStore::evict_locked() {
    while (mem_.size() > keep_) {
        auto oldest = mem_.begin();
        for (auto it = mem_.begin(); it != mem_.end(); ++it) {
            if (it->second.stamp < oldest->second.stamp) oldest = it;
        }
        mem_.erase(oldest);
    }
}

bool WitnessStore::stage(uint64_t block, Bytes witness) {
    if (witness.empty()) return false;
    auto buf = std::make_shared<const Bytes>(std::move(witness));
    std::lock_guard lk{mu_};
    mem_[block] = Resident{std::move(buf), ++stamp_};
    evict_locked();
    if (incremental_) return false;  // persist() writes each block as it lands
    if (++since_flush_ < keep_) return false;
    since_flush_ = 0;
    return true;
}

void WitnessStore::erase(uint64_t block) { forget(block, block); }

void WitnessStore::erase_from(uint64_t block) { forget(block, UINT64_MAX); }

void WitnessStore::forget(uint64_t lo, uint64_t hi) {
    try {
        // log_mu_ first: a persist() cannot land a record in the range between the
        // purge below and the tombstone that makes it stick.
        std::lock_guard log_lk{log_mu_};
        bool in_mem = false;
        bool on_disk = false;
        {
            std::lock_guard lk{mu_};
            const auto mb = mem_.lower_bound(lo);
            const auto me = mem_.upper_bound(hi);
            in_mem = mb != me;
            mem_.erase(mb, me);
            if (incremental_) {
                const auto ib = index_.lower_bound(lo);
                const auto ie = index_.upper_bound(hi);
                on_disk = ib != ie;
                index_.erase(ib, ie);
            }
        }
        if (incremental_) {
            // Only when something on disk is affected: a block that was staged and
            // never persisted (a failed commit) leaves the log untouched.
            if (on_disk) append_locked(kKindErase, lo, hi, nullptr, 0);
        } else if (in_mem) {
            // The dump is the only other place they live: take them out of it too.
            std::error_code ec;
            if (std::filesystem::exists(file_, ec)) {
                if (resident() == 0) {
                    std::filesystem::remove(file_, ec);
                } else {
                    flush();
                }
            }
        }
    } catch (...) {
        log_line("{\"witness_store\":\"erase failed\"}");
    }
}

std::optional<Bytes> WitnessStore::get(uint64_t block) const {
    if (auto w = get_shared(block)) return Bytes{*w};
    return std::nullopt;
}

std::shared_ptr<const Bytes> WitnessStore::get_shared(uint64_t block) const {
    try {
        Loc loc;
        {
            std::lock_guard lk{mu_};
            if (const auto it = mem_.find(block); it != mem_.end()) return it->second.bytes;
            if (incremental_) {
                // The index knows every block the log holds: a miss costs a map
                // lookup, a hit one read of one record.
                const auto ix = index_.find(block);
                if (ix == index_.end()) return nullptr;
                loc = ix->second;
            }
        }
        return incremental_ ? read_logged(block, loc) : read_dump(block);
    } catch (...) {
        return nullptr;
    }
}

std::shared_ptr<const Bytes> WitnessStore::read_logged(uint64_t block, const Loc& loc) const {
    // No lock is held, so the segment may be rotated under this read. Everything
    // that follows checks the bytes against the location it was given, and a
    // truncated or rewritten file fails one of the checks.
    const Fd fd{::open(segment(loc.seg).c_str(), O_RDONLY | O_CLOEXEC)};
    if (fd.fd < 0) return nullptr;
    uint8_t hb[kHeaderSize];
    Rec r;
    if (!read_exact(fd.fd, hb, kHeaderSize, loc.off) || !decode_header(hb, r)) return nullptr;
    if (r.kind != kKindWitness || r.seq != loc.seq || r.lo != block || r.len != loc.len || r.crc != loc.crc) {
        return nullptr;
    }
    struct stat st {};
    if (::fstat(fd.fd, &st) != 0 || loc.off + kHeaderSize + r.len > static_cast<uint64_t>(st.st_size)) {
        return nullptr;
    }
    auto buf = std::make_shared<Bytes>();
    buf->resize(r.len);  // bounded by the file's size, and by kMaxBody in decode_header
    if (!read_exact(fd.fd, buf->data(), r.len, loc.off + kHeaderSize)) return nullptr;
    if (crc32(buf->data(), buf->size()) != r.crc) return nullptr;
    return buf;
}

std::shared_ptr<const Bytes> WitnessStore::read_dump(uint64_t block) const {
    // Not resident: it may still be in the last dump (up to one keep-window
    // older than what memory holds). Scan the flat file rather than index it --
    // this path is rare and the file is at most `keep` witnesses.
    std::error_code ec;
    const uint64_t size = std::filesystem::file_size(file_, ec);
    if (ec) return nullptr;
    std::FILE* f = std::fopen(file_.c_str(), "rb");
    if (f == nullptr) return nullptr;
    char magic[4];
    uint32_t count = 0;
    std::shared_ptr<const Bytes> found;
    if (read_n(f, magic, 4) && std::memcmp(magic, kMagic, 4) == 0 && get_u32(f, count)) {
        uint64_t used = 8;
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t b = 0;
            uint32_t len = 0;
            if (!get_u64(f, b) || !get_u32(f, len)) break;
            used += 12;
            if (len > size - used) break;  // a damaged length must not size an allocation
            if (b == block) {
                Bytes w(len, 0);
                if (read_n(f, w.data(), len)) found = std::make_shared<const Bytes>(std::move(w));
                break;
            }
            if (std::fseek(f, static_cast<long>(len), SEEK_CUR) != 0) break;
            used += len;
        }
    }
    std::fclose(f);
    return found;
}

void WitnessStore::flush() const {
    // Snapshot under the lock, write without it. The witnesses are shared, so the
    // snapshot is pointers, not a second copy of ~1 GB.
    std::vector<std::pair<uint64_t, std::shared_ptr<const Bytes>>> snap;
    {
        std::lock_guard lk{mu_};
        snap.reserve(mem_.size());
        for (const auto& [b, r] : mem_) snap.emplace_back(b, r.bytes);
    }
    if (snap.empty()) return;

    const auto tmp = file_.string() + ".tmp";
    std::FILE* f = std::fopen(tmp.c_str(), "wb");
    if (f == nullptr) {
        sys_println("{\"witness_store\":\"dump open failed\"}");
        return;
    }
    bool ok = std::fwrite(kMagic, 1, 4, f) == 4 && put_u32(static_cast<uint32_t>(snap.size()), f);
    for (const auto& [b, w] : snap) {
        ok = ok && put_u64(b, f) && put_u32(static_cast<uint32_t>(w->size()), f) &&
             (w->empty() || std::fwrite(w->data(), 1, w->size(), f) == w->size());
    }
    ok = (std::fflush(f) == 0) && ok;
    ok = (std::fclose(f) == 0) && ok;
    std::error_code ec;
    if (!ok) {
        // A short dump must not replace a whole one.
        sys_println("{\"witness_store\":\"dump write failed\"}");
        std::filesystem::remove(tmp, ec);
        return;
    }
    // Atomic replace: a crash before this leaves the previous dump whole.
    std::filesystem::rename(tmp, file_, ec);
    if (ec) {
        sys_println("{\"witness_store\":\"dump rename failed\"}");
        std::filesystem::remove(tmp, ec);
        return;
    }
    dumps_.fetch_add(1, std::memory_order_relaxed);
}

void WitnessStore::load_last_dump() {
    std::error_code ec;
    const uint64_t size = std::filesystem::file_size(file_, ec);
    if (ec) return;
    std::FILE* f = std::fopen(file_.c_str(), "rb");
    if (f == nullptr) return;
    char magic[4];
    uint32_t count = 0;
    if (read_n(f, magic, 4) && std::memcmp(magic, kMagic, 4) == 0 && get_u32(f, count)) {
        uint64_t used = 8;
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t b = 0;
            uint32_t len = 0;
            if (!get_u64(f, b) || !get_u32(f, len)) break;
            used += 12;
            if (len > size - used) break;  // a damaged length must not size an allocation
            Bytes w(len, 0);
            if (len != 0 && !read_n(f, w.data(), len)) break;
            used += len;
            if (w.empty()) continue;
            mem_[b] = Resident{std::make_shared<const Bytes>(std::move(w)), ++stamp_};
        }
        evict_locked();
    }
    std::fclose(f);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
