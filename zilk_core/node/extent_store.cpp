// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/node/node_key.hpp>

#include <atomic>
#include <thread>
#include "extent_store.hpp"

#ifdef HOST_EXEC

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <map>

#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {

    constexpr uint32_t kExtMagic = 0x58453659;  // "Y6EX"
    constexpr uint32_t kDirMagic = 0x49443659;  // "Y6DI"
    constexpr uint32_t kWalMagic = 0x41573659;  // "Y6WA"
    constexpr size_t kHeader = 64;
    constexpr size_t kSector = 4096;
    constexpr size_t kSlot = 4;
    constexpr size_t kRecHdr = 3;  // klen u8, vlen u16

    struct Header {
        uint32_t magic;
        uint8_t cls;
        uint8_t k;
        uint16_t nrec;
        uint32_t used;  // bytes of record area in use, counted from kHeader
        uint32_t dead;  // of which dead
        uint64_t prefix;
        uint64_t gen;
        uint8_t pad[32];
    };
    static_assert(sizeof(Header) == kHeader);

    std::atomic<uint64_t> g_dir_syncs{0};
    std::atomic<int64_t> g_dir_sync_fail_in{0};  // test seam: the Nth next fsync_dir fails; 0 = off

    // Makes a create/rename in `dir` survive power loss.
    Result<void> fsync_dir(const std::filesystem::path& dir) {
        if (g_dir_sync_fail_in.load(std::memory_order_relaxed) > 0 &&
            g_dir_sync_fail_in.fetch_sub(1, std::memory_order_relaxed) == 1)
            return std::unexpected(Error::kDbIo);
        const int fd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (fd < 0) return std::unexpected(Error::kDbIo);
        const int rc = ::fsync(fd);
        ::close(fd);
        if (rc != 0) return std::unexpected(Error::kDbIo);
        g_dir_syncs.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    inline uint16_t ld16(const uint8_t* p) noexcept {
        uint16_t v;
        std::memcpy(&v, p, 2);
        return v;
    }
    inline uint32_t ld32(const uint8_t* p) noexcept {
        uint32_t v;
        std::memcpy(&v, p, 4);
        return v;
    }
    inline uint64_t ld64(const uint8_t* p) noexcept {
        uint64_t v;
        std::memcpy(&v, p, 8);
        return v;
    }
    inline void st16(uint8_t* p, uint16_t v) noexcept { std::memcpy(p, &v, 2); }
    inline void st32(uint8_t* p, uint32_t v) noexcept { std::memcpy(p, &v, 4); }
    inline void st64(uint8_t* p, uint64_t v) noexcept { std::memcpy(p, &v, 8); }

    uint64_t fnv1a(const uint8_t* p, size_t n) noexcept {
        uint64_t h = 1469598103934665603ull;
        for (size_t i = 0; i < n; ++i) {
            h ^= p[i];
            h *= 1099511628211ull;
        }
        return h;
    }

    int key_cmp(const uint8_t* a, size_t la, const uint8_t* b, size_t lb) noexcept {
        const int c = std::memcmp(a, b, std::min(la, lb));
        if (c != 0) return c;
        return la < lb ? -1 : (la > lb ? 1 : 0);
    }

    //! A mutable extent image.
    struct Img {
        std::vector<uint8_t> buf;
        Header* h() noexcept { return reinterpret_cast<Header*>(buf.data()); }
        const Header* h() const noexcept { return reinterpret_cast<const Header*>(buf.data()); }
        size_t size() const noexcept { return buf.size(); }
        uint32_t slot(size_t i) const noexcept { return ld32(buf.data() + size() - kSlot * (i + 1)); }
        void set_slot(size_t i, uint32_t off) noexcept { st32(buf.data() + size() - kSlot * (i + 1), off); }
        const uint8_t* key(uint32_t off, size_t& klen) const noexcept {
            klen = buf[off];
            return buf.data() + off + kRecHdr;
        }
        size_t rec_len(uint32_t off) const noexcept { return kRecHdr + buf[off] + ld16(&buf[off + 1]); }
        size_t free_bytes() const noexcept {
            return size() - kHeader - h()->used - kSlot * h()->nrec;
        }

        void init(uint8_t cls, uint8_t k, uint64_t prefix, size_t sz) {
            buf.assign(sz, 0);
            Header* hd = h();
            hd->magic = kExtMagic;
            hd->cls = cls;
            hd->k = k;
            hd->prefix = prefix;
        }

        //! Binary search. Returns true if found; `pos` is the slot or the
        //! insertion point.
        bool find(const uint8_t* key, size_t klen, size_t& pos) const noexcept {
            size_t lo = 0, hi = h()->nrec;
            while (lo < hi) {
                const size_t mid = (lo + hi) / 2;
                size_t kl;
                const uint8_t* kp = this->key(slot(mid), kl);
                const int c = key_cmp(kp, kl, key, klen);
                if (c == 0) {
                    pos = mid;
                    return true;
                }
                if (c < 0) lo = mid + 1; else hi = mid;
            }
            pos = lo;
            return false;
        }

        //! Append a record and insert its slot at `pos`. False if no room.
        bool insert(size_t pos, const uint8_t* key, size_t klen, const uint8_t* val, size_t vlen) {
            const size_t need = kRecHdr + klen + vlen + kSlot;
            if (free_bytes() < need) return false;
            Header* hd = h();
            const uint32_t off = static_cast<uint32_t>(kHeader + hd->used);
            buf[off] = static_cast<uint8_t>(klen);
            st16(&buf[off + 1], static_cast<uint16_t>(vlen));
            std::memcpy(&buf[off + kRecHdr], key, klen);
            std::memcpy(&buf[off + kRecHdr + klen], val, vlen);
            hd->used += static_cast<uint32_t>(kRecHdr + klen + vlen);
            // Shift slots [pos, nrec) down one (they live at the end, growing
            // backward, so "down" is toward lower addresses).
            const size_t n = hd->nrec;
            uint8_t* table_end = buf.data() + size();
            uint8_t* dst = table_end - kSlot * (n + 1);
            uint8_t* src = table_end - kSlot * n;
            std::memmove(dst, src, kSlot * (n - pos));
            set_slot(pos, off);
            hd->nrec = static_cast<uint16_t>(n + 1);
            return true;
        }

        void erase(size_t pos) {
            Header* hd = h();
            const uint32_t off = slot(pos);
            hd->dead += static_cast<uint32_t>(rec_len(off));
            // Slots [pos+1, n) move to [pos, n-1): each one 4 bytes toward the
            // end, since slot i lives at end - 4*(i+1).
            const size_t n = hd->nrec;
            uint8_t* table_end = buf.data() + size();
            uint8_t* dst = table_end - kSlot * (n - 1);
            uint8_t* src = table_end - kSlot * n;
            std::memmove(dst, src, kSlot * (n - 1 - pos));
            hd->nrec = static_cast<uint16_t>(n - 1);
            // The vacated top slot is left as garbage below the table.
        }

        //! Rewrite the record area without dead bytes, optionally into a
        //! different size.
        void compact_into(Img& out, uint8_t cls, size_t sz) const {
            out.init(cls, h()->k, h()->prefix, sz);
            out.h()->gen = h()->gen;
            const size_t n = h()->nrec;
            uint32_t used = 0;
            for (size_t i = 0; i < n; ++i) {
                const uint32_t off = slot(i);
                const size_t rl = rec_len(off);
                const uint32_t noff = static_cast<uint32_t>(kHeader + used);
                std::memcpy(&out.buf[noff], &buf[off], rl);
                out.set_slot(i, noff);
                used += static_cast<uint32_t>(rl);
            }
            out.h()->used = used;
            out.h()->nrec = static_cast<uint16_t>(n);
        }

        size_t live_bytes() const noexcept { return h()->used - h()->dead + kSlot * h()->nrec; }
    };

    Result<void> pwrite_all(int fd, const uint8_t* p, size_t n, uint64_t off) {
        while (n > 0) {
            const ssize_t w = ::pwrite(fd, p, n, static_cast<off_t>(off));
            if (w <= 0) return std::unexpected(Error::kDbIo);
            p += w;
            n -= static_cast<size_t>(w);
            off += static_cast<uint64_t>(w);
        }
        return {};
    }

    Result<void> pread_all(int fd, uint8_t* p, size_t n, uint64_t off) {
        while (n > 0) {
            const ssize_t r = ::pread(fd, p, n, static_cast<off_t>(off));
            if (r <= 0) return std::unexpected(Error::kDbIo);
            p += r;
            n -= static_cast<size_t>(r);
            off += static_cast<uint64_t>(r);
        }
        return {};
    }

    struct DirHeader {
        uint32_t magic;
        uint8_t k;
        uint8_t base_log2;
        uint16_t pad;
        uint64_t file_len;
        uint64_t lsn;
        uint64_t entries;
    };

}  // namespace

// ---- keys -------------------------------------------------------------------

size_t ExtentRegion::suffix_key(std::span<const uint8_t> path, uint8_t k, uint8_t* out) noexcept {
    size_t n = 0;
    size_t i = k;
    for (; i + 1 < path.size(); i += 2) {
        out[n++] = static_cast<uint8_t>((path[i] << 4) | (path[i + 1] & 0x0F));
    }
    if (i < path.size()) out[n++] = static_cast<uint8_t>(path[i] << 4);
    out[n++] = static_cast<uint8_t>(path.size());
    return n;
}

uint64_t ExtentRegion::prefix_of_(std::span<const uint8_t> path) const noexcept {
    uint64_t p = 0;
    for (size_t i = 0; i < opts_.prefix_nibbles; ++i) p = (p << 4) | (path[i] & 0x0F);
    return p;
}

ExtentRegion::DirEntry ExtentRegion::dir_entry(uint64_t prefix) const noexcept {
    DirEntry e{};
    if (prefix >= dir_.size()) return e;
    const uint64_t v = __atomic_load_n(&dir_[prefix], __ATOMIC_ACQUIRE);
    e.unit = v >> 8;
    e.cls = static_cast<uint8_t>(v & 0xFF);
    return e;
}

uint8_t* ExtentRegion::extent_ptr_(uint64_t unit) const noexcept {
    return map_ + unit * extent_size_(0);
}

// ---- open / files ------------------------------------------------------------

Result<std::unique_ptr<ExtentRegion>> ExtentRegion::open(const std::filesystem::path& dir,
                                                         const std::string& name,
                                                         const Options& o) {
    std::unique_ptr<ExtentRegion> r{new ExtentRegion};
    r->opts_ = o;
    r->prefault_mode_.store(static_cast<uint8_t>(o.prefault), std::memory_order_relaxed);
    if (o.prefix_nibbles == 0 || o.prefix_nibbles > 8) return std::unexpected(Error::kBadPayload);
    if (auto x = r->open_files_(dir, name); !x) return std::unexpected(x.error());
    return r;
}

Result<void> ExtentRegion::open_files_(const std::filesystem::path& dir, const std::string& name) {
    std::error_code ec;
    std::vector<std::filesystem::path> made;  // directories this call creates, so their entries can be synced
    for (auto p = dir; !p.empty() && !std::filesystem::exists(p, ec); p = p.parent_path()) made.push_back(p);
    std::filesystem::create_directories(dir, ec);
    if (!opts_.read_only) {
        for (const auto& m : made) {
            if (auto x = fsync_dir(m.parent_path()); !x) return x;
        }
    }
    ext_path_ = dir / (name + ".ext");
    dir_path_ = dir / (name + ".dir");
    wal_path_ = dir / (name + ".wal");

    const int flags = opts_.read_only ? O_RDONLY : (O_RDWR | O_CREAT);
    ext_fd_ = ::open(ext_path_.c_str(), flags, 0644);
    if (ext_fd_ < 0) return std::unexpected(Error::kDbIo);
    if (!opts_.read_only) {
        wal_fd_ = ::open(wal_path_.c_str(), O_RDWR | O_CREAT | O_APPEND, 0644);
        if (wal_fd_ < 0) return std::unexpected(Error::kDbIo);
        // The WAL is fdatasync'd per batch: its directory entry must be durable first.
        if (auto x = fsync_dir(dir); !x) return x;
    }

    const uint64_t entries = uint64_t{1} << (4 * opts_.prefix_nibbles);
    dir_.assign(entries, 0);

    // Directory: present after the first checkpoint.
    struct stat ds{};
    if (::stat(dir_path_.c_str(), &ds) == 0 && ds.st_size >= static_cast<off_t>(sizeof(DirHeader))) {
        const int dfd = ::open(dir_path_.c_str(), O_RDONLY);
        if (dfd < 0) return std::unexpected(Error::kDbIo);
        DirHeader dh{};
        auto x = pread_all(dfd, reinterpret_cast<uint8_t*>(&dh), sizeof dh, 0);
        if (!x || dh.magic != kDirMagic || dh.k != opts_.prefix_nibbles ||
            dh.base_log2 != opts_.base_class_log2 || dh.entries != entries) {
            ::close(dfd);
            return std::unexpected(Error::kDbCorrupt);
        }
        x = pread_all(dfd, reinterpret_cast<uint8_t*>(dir_.data()), entries * 8, sizeof dh);
        ::close(dfd);
        if (!x) return std::unexpected(Error::kDbIo);
        file_len_ = dh.file_len;
        lsn_ = checkpoint_lsn_ = dh.lsn;
    } else {
        // Unit 0 means "no extent" in the directory, so the first base unit is
        // never handed out.
        file_len_ = extent_size_(0);
    }

    struct stat es{};
    if (::fstat(ext_fd_, &es) != 0) return std::unexpected(Error::kDbIo);
    const uint64_t fsz = static_cast<uint64_t>(es.st_size);
    if (auto x = remap_(std::max<uint64_t>(std::max(fsz, file_len_), extent_size_(0))); !x) return x;

    for (const uint64_t v : dir_) {
        if (v != 0) {
            ++st_.extents;
            ++st_.extents_by_class[v & 0xFF];
        }
    }
    st_.file_bytes = file_len_;

    if (!opts_.read_only) {
        if (auto x = recover_(); !x) return x;
    } else {
        struct stat ws{};
        if (::stat(wal_path_.c_str(), &ws) == 0 && ws.st_size > 0) {
            // A log with content means the region is not at a checkpoint.
            // Its patches are in place already (the log is for a crash), so
            // a reader beside a running writer sees the current state; only
            // a torn in-place write from a crash would need the recovery a
            // read-only open cannot do, hence the note.
            sys_println("{\"extent_region\":\"pending_log\",\"wal_bytes\":" + std::to_string(ws.st_size) +
                        ",\"note\":\"read-only beside a writer, or a crash not yet recovered\"}");
            st_.wal_bytes = static_cast<uint64_t>(ws.st_size);
        }
    }
    return {};
}

ExtentRegion::~ExtentRegion() {
    if (map_ != nullptr) ::munmap(map_, map_len_);
    if (ext_fd_ >= 0) ::close(ext_fd_);
    if (wal_fd_ >= 0) ::close(wal_fd_);
}

Result<void> ExtentRegion::remap_(uint64_t need) {
    // The mapping is made once, map_bytes long, and the file grows into it:
    // a mapping that moved would invalidate every view a reader holds. The
    // file is grown in 1 GB steps so the ftruncates are rare; it is sparse
    // past file_len_, so the step costs no disk.
    if (map_ == nullptr) {
        const uint64_t len = opts_.read_only ? std::max<uint64_t>(need, 1) : std::max(opts_.map_bytes, need);
        const int prot = opts_.read_only ? PROT_READ : (PROT_READ | PROT_WRITE);
        void* m = ::mmap(nullptr, len, prot, MAP_SHARED, ext_fd_, 0);
        if (m == MAP_FAILED) return std::unexpected(Error::kDbIo);
        map_ = static_cast<uint8_t*>(m);
        map_len_ = len;
        // A lookup reads a few pages spread through an extent; the kernel's 128 KiB read-around only doubles the IO.
        // A VMA flag, so restart-level: --extent-map-random, off by default (today's behaviour).
        if (opts_.map_random) ::madvise(map_, map_len_, MADV_RANDOM);
    }
    if (need > map_len_) return std::unexpected(Error::kMapFull);
    if (!opts_.read_only) {
        constexpr uint64_t kStep = 1ull << 30;
        const uint64_t new_len = ((need + kStep - 1) / kStep) * kStep;
        struct stat es{};
        if (::fstat(ext_fd_, &es) != 0) return std::unexpected(Error::kDbIo);
        if (static_cast<uint64_t>(es.st_size) < new_len && ::ftruncate(ext_fd_, static_cast<off_t>(new_len)) != 0) {
            return std::unexpected(Error::kDbIo);
        }
    }
    return {};
}

Result<uint64_t> ExtentRegion::allocate_(uint8_t cls) {
    const size_t sz = extent_size_(cls);
    // Align every extent to its own size, so a class-c extent never straddles
    // a boundary a smaller class would use and the unit arithmetic stays simple.
    const uint64_t aligned = ((file_len_ + sz - 1) / sz) * sz;
    if (auto x = remap_(aligned + sz); !x) return std::unexpected(x.error());
    file_len_ = aligned + sz;
    st_.file_bytes = file_len_;
    ++st_.extents;
    ++st_.extents_by_class[cls];
    return aligned / extent_size_(0);
}

Result<void> ExtentRegion::write_dir_() {
    const auto tmp = dir_path_.string() + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return std::unexpected(Error::kDbIo);
    DirHeader dh{};
    dh.magic = kDirMagic;
    dh.k = opts_.prefix_nibbles;
    dh.base_log2 = opts_.base_class_log2;
    dh.file_len = file_len_;
    dh.lsn = lsn_;
    dh.entries = dir_.size();
    auto x = pwrite_all(fd, reinterpret_cast<const uint8_t*>(&dh), sizeof dh, 0);
    if (x) x = pwrite_all(fd, reinterpret_cast<const uint8_t*>(dir_.data()), dir_.size() * 8, sizeof dh);
    if (x && ::fsync(fd) != 0) x = std::unexpected(Error::kDbIo);
    ::close(fd);
    if (!x) return x;
    if (::rename(tmp.c_str(), dir_path_.c_str()) != 0) return std::unexpected(Error::kDbIo);
    return fsync_dir(dir_path_.parent_path());
}

uint64_t ExtentRegion::dir_syncs() noexcept { return g_dir_syncs.load(std::memory_order_relaxed); }

void ExtentRegion::fail_dir_sync_in(int64_t n) noexcept { g_dir_sync_fail_in.store(n, std::memory_order_relaxed); }

Result<void> ExtentRegion::wal_append_(ByteView rec) {
    if (replaying_) return {};
    if (auto x = pwrite_all(wal_fd_, rec.data(), rec.size(), 0); !x) return x;  // O_APPEND
    if (::fdatasync(wal_fd_) != 0) return std::unexpected(Error::kDbIo);
    st_.wal_bytes += rec.size();
    return {};
}

// ---- reads --------------------------------------------------------------------

void ExtentRegion::advise_(const uint8_t* ext, uint8_t cls) const noexcept {
    lookups_.fetch_add(1, std::memory_order_relaxed);
    const auto mode = prefault_mode_.load(std::memory_order_relaxed);
    if (mode == static_cast<uint8_t>(ExtentPrefault::kOff)) return;
    const size_t sz = extent_size_(cls);
    if (mode == static_cast<uint8_t>(ExtentPrefault::kOn)) {
        ::madvise(const_cast<uint8_t*>(ext), sz, MADV_WILLNEED);
        willneed_bytes_.fetch_add(sz, std::memory_order_relaxed);
        return;
    }
    // slots: the header page and the slot table, where the binary search probes (nrec is u16, so <= 256 KiB).
    // The header page is advised before it is read: its first touch would otherwise get the kernel's read-around.
    const size_t head = std::min<size_t>(kHeader, sz);
    ::madvise(const_cast<uint8_t*>(ext), head, MADV_WILLNEED);
    const auto* h = reinterpret_cast<const Header*>(ext);
    const size_t room = sz - head;
    const size_t slots = h->magic == kExtMagic ? std::min<size_t>(kSlot * h->nrec, room) : 0;
    if (slots != 0) ::madvise(const_cast<uint8_t*>(ext) + sz - slots, slots, MADV_WILLNEED);
    willneed_bytes_.fetch_add(head + slots, std::memory_order_relaxed);
}

std::optional<ByteView> ExtentRegion::get(std::span<const uint8_t> path) const noexcept {
    if (!covers(path)) return std::nullopt;
    const DirEntry e = dir_entry(prefix_of_(path));
    if (e.unit == 0) return std::nullopt;
    const uint8_t* ext = extent_ptr_(e.unit);
    advise_(ext, e.cls);
    const Header* h = reinterpret_cast<const Header*>(ext);
    if (h->magic != kExtMagic) return std::nullopt;
    const size_t sz = extent_size_(h->cls);
    uint8_t key[33];
    const size_t klen = suffix_key(path, opts_.prefix_nibbles, key);
    size_t lo = 0, hi = h->nrec;
    while (lo < hi) {
        const size_t mid = (lo + hi) / 2;
        const uint32_t off = ld32(ext + sz - kSlot * (mid + 1));
        const size_t kl = ext[off];
        const int c = key_cmp(ext + off + kRecHdr, kl, key, klen);
        if (c == 0) {
            const size_t vl = ld16(ext + off + 1);
            return ByteView{ext + off + kRecHdr + kl, vl};
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return std::nullopt;
}

std::optional<size_t> ExtentRegion::get_copy(std::span<const uint8_t> path, uint8_t* out,
                                             size_t cap) const noexcept {
    if (!covers(path)) return std::nullopt;
    const uint64_t prefix = prefix_of_(path);
    uint8_t key[33];
    const size_t klen = suffix_key(path, opts_.prefix_nibbles, key);
    for (unsigned spin = 0;; ++spin) {
        if (spin > 0) {
            if (spin < 64) {
                __builtin_ia32_pause();
            } else {
                std::this_thread::yield();
            }
        }
        const DirEntry e = dir_entry(prefix);
        if (e.unit == 0) return std::nullopt;
        const uint8_t* ext = extent_ptr_(e.unit);
        advise_(ext, e.cls);  // before the gen load: the extent's first touch must not get the kernel's read-around
        const uint64_t* genp = reinterpret_cast<const uint64_t*>(ext + offsetof(Header, gen));
        const uint64_t g1 = __atomic_load_n(genp, __ATOMIC_ACQUIRE);
        if (g1 & 1) continue;  // a patch is in progress
        const Header* h = reinterpret_cast<const Header*>(ext);
        bool sane = h->magic == kExtMagic && h->cls <= opts_.max_class;
        std::optional<size_t> found;
        if (sane) {
            const size_t sz = extent_size_(h->cls);
            size_t lo = 0, hi = h->nrec;
            while (lo < hi) {
                const size_t mid = (lo + hi) / 2;
                const uint32_t off = ld32(ext + sz - kSlot * (mid + 1));
                if (off < kHeader || off + kRecHdr > sz) {
                    sane = false;
                    break;
                }
                const size_t kl = ext[off];
                if (kl > 33 || off + kRecHdr + kl > sz) {
                    sane = false;
                    break;
                }
                const int c = key_cmp(ext + off + kRecHdr, kl, key, klen);
                if (c == 0) {
                    const size_t vl = ld16(ext + off + 1);
                    if (vl > cap || off + kRecHdr + kl + vl > sz) {
                        sane = false;
                        break;
                    }
                    std::memcpy(out, ext + off + kRecHdr + kl, vl);
                    found = vl;
                    break;
                }
                if (c < 0) lo = mid + 1; else hi = mid;
            }
        }
        const uint64_t g2 = __atomic_load_n(genp, __ATOMIC_ACQUIRE);
        if (g1 != g2) continue;  // patched underneath us: read again
        // A stable but insane extent (a damaged header, say) is "absent", as
        // get() answers it, never a spin: the caller's hash check is what
        // turns that into a reported fault.
        if (!sane) {
            ++faults_;
            return std::nullopt;
        }
        return found;
    }
}

Result<void> ExtentRegion::for_each(const Visitor& visit) const {
    std::array<uint8_t, 64> path{};
    for (uint64_t prefix = 0; prefix < dir_.size(); ++prefix) {
        const DirEntry e = dir_entry(prefix);
        if (e.unit == 0) continue;
        const uint8_t* ext = extent_ptr_(e.unit);
        const Header* h = reinterpret_cast<const Header*>(ext);
        if (h->magic != kExtMagic) return std::unexpected(Error::kDbCorrupt);
        const size_t sz = extent_size_(h->cls);
        for (size_t i = 0; i < opts_.prefix_nibbles; ++i) {
            path[i] = static_cast<uint8_t>((prefix >> (4 * (opts_.prefix_nibbles - 1 - i))) & 0xF);
        }
        for (size_t s = 0; s < h->nrec; ++s) {
            const uint32_t off = ld32(ext + sz - kSlot * (s + 1));
            const size_t kl = ext[off];
            const size_t vl = ld16(ext + off + 1);
            const uint8_t* key = ext + off + kRecHdr;
            const size_t depth = key[kl - 1];
            if (depth < opts_.prefix_nibbles || depth > 64) return std::unexpected(Error::kDbCorrupt);
            for (size_t j = opts_.prefix_nibbles; j < depth; ++j) {
                const uint8_t b = key[(j - opts_.prefix_nibbles) / 2];
                path[j] = ((j - opts_.prefix_nibbles) & 1) ? (b & 0x0F) : (b >> 4);
            }
            if (!visit({path.data(), depth}, ByteView{key + kl, vl})) return {};
        }
    }
    return {};
}

ExtentRegion::Stats ExtentRegion::stats() const noexcept {
    Stats s = st_;
    s.read_faults = faults_.load(std::memory_order_relaxed);
    return s;
}

size_t ExtentRegion::record_count(uint64_t prefix) const noexcept {
    const DirEntry e = dir_entry(prefix);
    if (e.unit == 0) return 0;
    return reinterpret_cast<const Header*>(extent_ptr_(e.unit))->nrec;
}

std::optional<std::vector<uint8_t>> ExtentRegion::nth_path(uint64_t prefix, size_t i) const {
    const DirEntry e = dir_entry(prefix);
    if (e.unit == 0) return std::nullopt;
    const uint8_t* ext = extent_ptr_(e.unit);
    const Header* h = reinterpret_cast<const Header*>(ext);
    if (i >= h->nrec) return std::nullopt;
    const size_t sz = extent_size_(h->cls);
    const uint32_t off = ld32(ext + sz - kSlot * (i + 1));
    const size_t kl = ext[off];
    const uint8_t* key = ext + off + kRecHdr;
    const size_t depth = key[kl - 1];
    std::vector<uint8_t> path(depth);
    for (size_t j = 0; j < opts_.prefix_nibbles; ++j) {
        path[j] = static_cast<uint8_t>((prefix >> (4 * (opts_.prefix_nibbles - 1 - j))) & 0xF);
    }
    for (size_t j = opts_.prefix_nibbles; j < depth; ++j) {
        const uint8_t b = key[(j - opts_.prefix_nibbles) / 2];
        path[j] = ((j - opts_.prefix_nibbles) & 1) ? (b & 0x0F) : (b >> 4);
    }
    return path;
}

void ExtentRegion::evict_cache() const noexcept {
    if (map_ != nullptr) ::madvise(map_, map_len_, MADV_DONTNEED);
    if (ext_fd_ >= 0) {
        ::fdatasync(ext_fd_);
        ::posix_fadvise(ext_fd_, 0, 0, POSIX_FADV_DONTNEED);
    }
}

// ---- apply --------------------------------------------------------------------

Result<void> ExtentRegion::apply(const std::vector<Put>& puts, uint64_t tag) {
    if (opts_.read_only) return std::unexpected(Error::kDbIo);
    // Group by prefix. A map keeps prefixes ordered, which keeps the in-place
    // writes below in file order for the common case of a freshly built region.
    std::map<uint64_t, std::vector<const Put*>> groups;
    for (const auto& p : puts) {
        const std::span<const uint8_t> path{p.path.data(), p.path_len};
        if (!covers(path)) return std::unexpected(Error::kBadPayload);
        groups[prefix_of_(path)].push_back(&p);
    }

    struct Patched {
        uint64_t prefix;
        uint64_t unit;        // where the image goes
        uint8_t cls;
        bool fresh;           // newly allocated area: no pre-images needed
        Img img;
        std::vector<size_t> dirty;  // sector indices within the extent (in-place only)
    };
    std::vector<Patched> work;
    work.reserve(groups.size());
    const uint64_t lsn = lsn_ + 1;
    uint64_t sectors_logged = 0;
    const uint64_t file_len_before = file_len_;

    // The log record's length field is a u32 (stamped just before the append).
    // Its exact size is known before the record is built: the fixed fields, one
    // entry per put, one per patched extent, one pre-image sector per dirty
    // sector (counted in the loop below). A batch whose record would not fit
    // cannot be committed atomically, so it is refused before anything is
    // logged or patched: the caller fails its transaction and the store stays
    // where it was. Normal node use is nowhere near -- one block's batch logs
    // a few MB -- it took replaying a long unwind as a single batch to
    // approach 4 GiB.
    uint64_t rec_bytes = 52;  // magic+len+lsn+tag+file_len, nputs, ndir, nsect, fnv
    for (const auto& p : puts) rec_bytes += 3 + p.path_len + p.row.size();

    for (auto& [prefix, list] : groups) {
        Patched w{};
        w.prefix = prefix;
        const DirEntry e = dir_entry(prefix);
        if (e.unit == 0) {
            w.cls = 0;
            w.img.init(0, opts_.prefix_nibbles, prefix, extent_size_(0));
            w.fresh = true;
        } else {
            w.cls = e.cls;
            w.unit = e.unit;
            const uint8_t* ext = extent_ptr_(e.unit);
            w.img.buf.assign(ext, ext + extent_size_(e.cls));
            if (w.img.h()->magic != kExtMagic) return std::unexpected(Error::kDbCorrupt);
        }
        for (const Put* p : list) {
            const std::span<const uint8_t> path{p->path.data(), p->path_len};
            uint8_t key[33];
            const size_t klen = suffix_key(path, opts_.prefix_nibbles, key);
            size_t pos = 0;
            const bool found = w.img.find(key, klen, pos);
            if (p->row.empty()) {
                if (found) {
                    st_.records -= 1;
                    st_.record_bytes -= w.img.rec_len(w.img.slot(pos));
                    w.img.erase(pos);
                }
                continue;
            }
            if (found) {
                const uint32_t off = w.img.slot(pos);
                const size_t vl = ld16(&w.img.buf[off + 1]);
                if (vl == p->row.size()) {
                    std::memcpy(&w.img.buf[off + kRecHdr + klen], p->row.data(), vl);
                    continue;
                }
                st_.records -= 1;
                st_.record_bytes -= w.img.rec_len(off);
                w.img.erase(pos);
            }
            while (!w.img.insert(pos, key, klen, p->row.data(), p->row.size())) {
                // Out of room: compact, then grow to the smallest class that
                // holds the live bytes plus this record at 90 %.
                const size_t need = w.img.live_bytes() + kRecHdr + klen + p->row.size() + kSlot;
                uint8_t cls = w.img.h()->cls;
                if (w.img.h()->dead == 0 || need > (extent_size_(cls) - kHeader) * 9 / 10) {
                    while (cls < opts_.max_class && need > (extent_size_(cls) - kHeader) * 9 / 10) ++cls;
                    if (need > extent_size_(cls) - kHeader) return std::unexpected(Error::kDbFull);
                }
                Img bigger;
                w.img.compact_into(bigger, cls, extent_size_(cls));
                ++st_.compactions;
                if (cls != w.cls) {
                    ++st_.moves;
                    w.cls = cls;
                    w.fresh = true;  // goes to a new unit
                }
                w.img = std::move(bigger);
                // The slot position is unchanged by compaction.
            }
            st_.records += 1;
            st_.record_bytes += kRecHdr + klen + p->row.size();
        }
        w.img.h()->gen = lsn * 2;  // even: at rest
        if (w.fresh) {
            auto u = allocate_(w.cls);
            if (!u) return std::unexpected(u.error());
            w.unit = *u;
        } else {
            const uint8_t* ext = extent_ptr_(w.unit);
            const size_t ns = extent_size_(w.cls) / kSector;
            for (size_t s = 0; s < ns; ++s) {
                if (std::memcmp(ext + s * kSector, w.img.buf.data() + s * kSector, kSector) != 0) {
                    w.dirty.push_back(s);
                }
            }
            sectors_logged += w.dirty.size();
        }
        work.push_back(std::move(w));
    }

    rec_bytes += 25 * work.size() + (8 + kSector) * sectors_logged;
    if (rec_bytes > UINT32_MAX) {
        sys_println("{\"extent\":\"wal_record_too_large\",\"bytes\":" + std::to_string(rec_bytes) + "}");
        return std::unexpected(Error::kDbFull);
    }

    // ---- the log record -----------------------------------------------------
    // [magic u32][len u32][lsn u64][tag u64][file_len_before u64]
    // [nputs u32]{len u8, path[len], rowlen u16, row}
    // [ndir u32]{prefix u64, unit u64, cls u8, old_packed u64}
    // [nsect u32]{offset u64, 4096 bytes}
    // [fnv u64]
    Bytes rec;
    auto put32 = [&](uint32_t v) { uint8_t b[4]; st32(b, v); rec.append(b, b + 4); };
    auto put64 = [&](uint64_t v) { uint8_t b[8]; st64(b, v); rec.append(b, b + 8); };
    put32(kWalMagic);
    put32(0);  // length, patched below
    put64(lsn);
    put64(tag);
    put64(file_len_before);
    put32(static_cast<uint32_t>(puts.size()));
    for (const auto& p : puts) {
        rec.push_back(p.path_len);
        rec.append(p.path.data(), p.path.data() + p.path_len);
        uint8_t b[2];
        st16(b, static_cast<uint16_t>(p.row.size()));
        rec.append(b, b + 2);
        rec.append(p.row.begin(), p.row.end());
    }
    put32(static_cast<uint32_t>(work.size()));
    for (const auto& w : work) {
        put64(w.prefix);
        put64(w.unit);
        rec.push_back(w.cls);
        put64(dir_[w.prefix]);  // what the entry held before: undo_last puts it back
    }
    put32(static_cast<uint32_t>(sectors_logged));
    for (const auto& w : work) {
        if (w.fresh) continue;
        const uint8_t* ext = extent_ptr_(w.unit);
        for (const size_t s : w.dirty) {
            put64(w.unit * extent_size_(0) + s * kSector);
            rec.append(ext + s * kSector, ext + (s + 1) * kSector);
        }
    }
    // The size estimate above made this unreachable; it stands so a drifted
    // encoding can never stamp a wrapped length either.
    if (rec.size() > UINT32_MAX - 8) return std::unexpected(Error::kDbFull);
    st32(rec.data() + 4, static_cast<uint32_t>(rec.size() + 8));
    put64(fnv1a(rec.data(), rec.size()));
    if (auto x = wal_append_(ByteView{rec}); !x) return x;

    // ---- the writes, in place -----------------------------------------------
    // A patched extent is a seqlock for its readers (get_copy): its generation
    // goes odd before the first sector changes and even after the last, both
    // through the mapping with release stores; the sectors themselves go
    // through pwrite, which lands in the same page cache the mapping shows.
    // The header sector is written around the generation word, never over it.
    constexpr size_t kGenOff = offsetof(Header, gen);
    for (const auto& w : work) {
        const uint64_t base = w.unit * extent_size_(0);
        if (w.fresh) {
            if (auto x = pwrite_all(ext_fd_, w.img.buf.data(), w.img.size(), base); !x) return x;
        } else {
            uint64_t* genp = reinterpret_cast<uint64_t*>(extent_ptr_(w.unit) + kGenOff);
            __atomic_store_n(genp, lsn * 2 - 1, __ATOMIC_RELEASE);
            for (const size_t s : w.dirty) {
                if (s == 0) continue;
                if (auto x = pwrite_all(ext_fd_, w.img.buf.data() + s * kSector, kSector, base + s * kSector); !x) {
                    return x;
                }
            }
            if (auto x = pwrite_all(ext_fd_, w.img.buf.data(), kGenOff, base); !x) return x;
            if (auto x = pwrite_all(ext_fd_, w.img.buf.data() + kGenOff + 8, kSector - kGenOff - 8,
                                    base + kGenOff + 8);
                !x) {
                return x;
            }
            __atomic_store_n(genp, lsn * 2, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&dir_[w.prefix], (w.unit << 8) | w.cls, __ATOMIC_RELEASE);
    }
    lsn_ = lsn;
    ++st_.applies;
    st_.last_tag = tag;
    st_.sectors_logged += sectors_logged;
    return {};
}

Result<void> ExtentRegion::undo_last() {
    if (opts_.read_only) return std::unexpected(Error::kDbIo);
    struct stat ws{};
    if (::fstat(wal_fd_, &ws) != 0) return std::unexpected(Error::kDbIo);
    if (ws.st_size == 0) return {};
    std::vector<uint8_t> wal(static_cast<size_t>(ws.st_size));
    if (auto x = pread_all(wal_fd_, wal.data(), wal.size(), 0); !x) return x;
    size_t pos = 0, last = 0, last_len = 0;
    while (pos + 16 <= wal.size()) {
        if (ld32(&wal[pos]) != kWalMagic) break;
        const uint32_t len = ld32(&wal[pos + 4]);
        if (len < 48 || pos + len > wal.size()) break;
        if (fnv1a(&wal[pos], len - 8) != ld64(&wal[pos + len - 8])) break;
        last = pos;
        last_len = len;
        pos += len;
    }
    if (last_len == 0) return {};
    const uint8_t* r = &wal[last];
    const uint64_t file_len_before = ld64(r + 24);
    size_t p = 32;
    const uint32_t nputs = ld32(r + p);
    p += 4;
    for (uint32_t i = 0; i < nputs; ++i) {
        const uint8_t len = r[p];
        p += 1 + len;
        const uint16_t rl = ld16(r + p);
        p += 2 + rl;
    }
    const uint32_t ndir = ld32(r + p);
    p += 4;
    std::vector<std::pair<uint64_t, uint64_t>> dir_moves;  // prefix, old packed entry
    for (uint32_t i = 0; i < ndir; ++i) {
        dir_moves.emplace_back(ld64(r + p), ld64(r + p + 17));
        p += 25;
    }
    const uint32_t nsect = ld32(r + p);
    p += 4;
    for (uint32_t i = 0; i < nsect; ++i) {
        const uint64_t off = ld64(r + p);
        p += 8;
        if (auto x = pwrite_all(ext_fd_, r + p, kSector, off); !x) return x;
        p += kSector;
    }
    // Pre-images restore every in-place extent; a prefix the batch moved to a
    // fresh unit (or created) goes back to the entry it had, which the record
    // carries. The space past file_len_before is simply reused.
    for (const auto& [prefix, old] : dir_moves) {
        __atomic_store_n(&dir_[prefix], old, __ATOMIC_RELEASE);
    }
    file_len_ = file_len_before;
    if (::ftruncate(wal_fd_, static_cast<off_t>(last)) != 0) return std::unexpected(Error::kDbIo);
    if (::fdatasync(wal_fd_) != 0) return std::unexpected(Error::kDbIo);
    st_.wal_bytes = last;
    lsn_ = lsn_ > 0 ? lsn_ - 1 : 0;
    return {};
}

Result<void> ExtentRegion::checkpoint() {
    if (opts_.read_only) return std::unexpected(Error::kDbIo);
    if (::fdatasync(ext_fd_) != 0) return std::unexpected(Error::kDbIo);
    if (auto x = write_dir_(); !x) return x;
    if (::ftruncate(wal_fd_, 0) != 0) return std::unexpected(Error::kDbIo);
    if (::fdatasync(wal_fd_) != 0) return std::unexpected(Error::kDbIo);
    checkpoint_lsn_ = lsn_;
    st_.wal_bytes = 0;
    return {};
}

Result<void> ExtentRegion::recover_() {
    struct stat ws{};
    if (::fstat(wal_fd_, &ws) != 0) return std::unexpected(Error::kDbIo);
    if (ws.st_size == 0) return {};
    std::vector<uint8_t> wal(static_cast<size_t>(ws.st_size));
    if (auto x = pread_all(wal_fd_, wal.data(), wal.size(), 0); !x) return x;

    // Parse whole, checksummed records; stop at the first torn one.
    struct Rec {
        size_t off, len;
    };
    std::vector<Rec> recs;
    size_t pos = 0;
    while (pos + 16 <= wal.size()) {
        if (ld32(&wal[pos]) != kWalMagic) break;
        const uint32_t len = ld32(&wal[pos + 4]);
        if (len < 48 || pos + len > wal.size()) break;
        if (fnv1a(&wal[pos], len - 8) != ld64(&wal[pos + len - 8])) break;
        recs.push_back({pos, len});
        pos += len;
    }
    size_t redo = 0;
    for (const auto& rc : recs) {
        if (ld64(&wal[rc.off + 16]) <= opts_.committed_tag) ++redo;
    }
    sys_println("{\"extent_recover\":{\"records\":" + std::to_string(recs.size()) + ",\"redo\":" +
                std::to_string(redo) + ",\"undo\":" + std::to_string(recs.size() - redo) +
                ",\"wal_bytes\":" + std::to_string(wal.size()) + "}}");

    // Undo, newest first: every sector a record was about to dirty goes back
    // to what it held before that record.
    for (auto it = recs.rbegin(); it != recs.rend(); ++it) {
        const uint8_t* r = &wal[it->off];
        size_t p = 32;
        const uint32_t nputs = ld32(r + p);
        p += 4;
        for (uint32_t i = 0; i < nputs; ++i) {
            const uint8_t len = r[p];
            p += 1 + len;
            const uint16_t rl = ld16(r + p);
            p += 2 + rl;
        }
        const uint32_t ndir = ld32(r + p);
        p += 4 + ndir * 25;
        const uint32_t nsect = ld32(r + p);
        p += 4;
        for (uint32_t i = 0; i < nsect; ++i) {
            const uint64_t off = ld64(r + p);
            p += 8;
            if (auto x = pwrite_all(ext_fd_, r + p, kSector, off); !x) return x;
            p += kSector;
        }
    }
    // Space allocated after the checkpoint is simply reused: file_len_ is the
    // checkpointed length, so redo allocates over it.
    if (::fdatasync(ext_fd_) != 0) return std::unexpected(Error::kDbIo);
    // Directory as of the checkpoint is what open_files_ loaded; the extents
    // counters must match it again.
    st_ = Stats{};
    for (const uint64_t v : dir_) {
        if (v != 0) {
            ++st_.extents;
            ++st_.extents_by_class[v & 0xFF];
        }
    }
    st_.file_bytes = file_len_;

    // Redo, oldest first, through the normal path -- but the log must not grow
    // while it is being replayed. Only the batches the owner's commit reached;
    // the rest stay undone (their tag is above committed_tag), and since tags
    // never decrease along the log, that is a prefix.
    replaying_ = true;
    Result<void> res{};
    for (const auto& rc : recs) {
        const uint8_t* r = &wal[rc.off];
        const uint64_t tag = ld64(r + 16);
        if (tag > opts_.committed_tag) break;
        size_t p = 32;
        const uint32_t nputs = ld32(r + p);
        p += 4;
        std::vector<Put> puts(nputs);
        for (uint32_t i = 0; i < nputs; ++i) {
            puts[i].path_len = r[p];
            std::memcpy(puts[i].path.data(), r + p + 1, puts[i].path_len);
            p += 1 + static_cast<size_t>(puts[i].path_len);
            const uint16_t rl = ld16(r + p);
            puts[i].row.assign(r + p + 2, r + p + 2 + rl);
            p += 2 + rl;
        }
        res = apply(puts, tag);
        if (!res) break;
    }
    replaying_ = false;
    if (!res) return res;
    return checkpoint();
}

// ---- Builder ------------------------------------------------------------------

ExtentRegion::Builder::Builder(ExtentRegion& r) : r_{r} {}
ExtentRegion::Builder::~Builder() = default;

Result<void> ExtentRegion::Builder::add(std::span<const uint8_t> path, ByteView row) {
    if (!r_.covers(path) || row.size() < kRowHash) return std::unexpected(Error::kBadPayload);
    const uint64_t prefix = r_.prefix_of_(path);
    if (have_ && prefix != cur_prefix_) {
        if (prefix < cur_prefix_) return std::unexpected(Error::kBadPayload);  // not in key order
        if (auto x = seal_(); !x) return x;
    }
    if (!have_ || prefix != cur_prefix_) {
        cur_prefix_ = prefix;
        have_ = true;
    }
    uint8_t key[33];
    const size_t klen = suffix_key(path, r_.opts_.prefix_nibbles, key);
    pending_.emplace_back(Bytes{key, klen}, Bytes{row.begin(), row.end()});
    pending_bytes_ += kRecHdr + klen + row.size() + kSlot;
    return {};
}

Result<void> ExtentRegion::Builder::seal_() {
    if (pending_.empty()) return {};
    std::sort(pending_.begin(), pending_.end(), [](const auto& a, const auto& b) {
        return key_cmp(a.first.data(), a.first.size(), b.first.data(), b.first.size()) < 0;
    });
    uint8_t cls = 0;
    const double fill = std::clamp(r_.opts_.build_fill, 0.1, 1.0);
    while (cls < r_.opts_.max_class &&
           static_cast<double>(pending_bytes_) > fill * static_cast<double>(r_.extent_size_(cls) - kHeader)) {
        ++cls;
    }
    if (pending_bytes_ > r_.extent_size_(cls) - kHeader) return std::unexpected(Error::kDbFull);
    Img img;
    img.init(cls, r_.opts_.prefix_nibbles, cur_prefix_, r_.extent_size_(cls));
    for (size_t i = 0; i < pending_.size(); ++i) {
        const auto& [k, v] = pending_[i];
        if (!img.insert(i, k.data(), k.size(), v.data(), v.size())) return std::unexpected(Error::kDbFull);
        r_.st_.records += 1;
        r_.st_.record_bytes += kRecHdr + k.size() + v.size();
    }
    img.h()->gen = r_.lsn_ * 2;
    auto unit = r_.allocate_(cls);
    if (!unit) return std::unexpected(unit.error());
    if (auto x = pwrite_all(r_.ext_fd_, img.buf.data(), img.size(), *unit * r_.extent_size_(0)); !x) return x;
    __atomic_store_n(&r_.dir_[cur_prefix_], (*unit << 8) | cls, __ATOMIC_RELEASE);
    pending_.clear();
    pending_bytes_ = 0;
    return {};
}

Result<void> ExtentRegion::Builder::finish() {
    if (auto x = seal_(); !x) return x;
    have_ = false;
    return r_.checkpoint();
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
