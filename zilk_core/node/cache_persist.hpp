// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The shared node cache (prefetch.hpp SharedNodeCache) across restarts; loaded only if the node resumes at the file's head, else cold.
//
// Layout (little-endian; the header has its own checksum):
//
//    0   8  magic "Z6MSNC1"
//    8   2  version (1)
//   10   2  reserved
//   12   4  header size (128; a reader refuses any other)
//   16   8  entry count
//   24   8  head block number
//   32  32  head block hash
//   64  32  head state root
//   96   8  payload bytes (the records)
//  104   4  payload CRC-32
//  108   4  header CRC-32 (of bytes 0..107)
//  112   4  how long the dump took, milliseconds (a note for the next startup)
//  116  12  reserved
//
// Record: u16 key length, the key (encode_node_key's bytes), 32 bytes of node hash, u16 rlp length, the rlp.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/prefetch.hpp>

namespace zilkworm::host::cache_persist {

//! What one dump or load did. `attempted` is the flag being on and there being
//! something to try; `ok` is that a file was written whole or loaded whole.
//! `why` says what else happened, in words, for the log line.
struct Report {
    bool attempted{false};
    bool ok{false};
    uint64_t entries{0};       //!< written / inserted
    uint64_t entries_seen{0};  //!< load only: the entries the file claims
    size_t bytes{0};           //!< payload bytes written / read
    uint32_t ms{0};            //!< how long it took
    uint32_t dump_ms{0};       //!< load only: how long the dump had taken
    std::string why;           //!< "" when ok
};

//! Internal: the format, the checksum and the file plumbing. A named namespace,
//! not an anonymous one: the functions below capture the Fd into lambdas, and a
//! lambda holding an internal-linkage type inside an inline function is exactly
//! what -Wsubobject-linkage refuses.
namespace detail {

    inline constexpr char kMagic[8] = {'Z', '6', 'M', 'S', 'N', 'C', '1', 0};
    inline constexpr uint16_t kVersion = 1;
    inline constexpr size_t kHeaderSize = 128;
    inline constexpr size_t kHeaderCrcAt = 108;  //!< where the header's own CRC sits
    inline constexpr size_t kMaxKeyLen = kMemKeyMax;  // the cache keys by owner keccak (node_key.hpp encode_mem_key)
    inline constexpr size_t kMaxRlpLen = 1u << 16;
    //! A record is at least two u16 lengths and a hash, so a count past this
    //! cannot fit in the payload the header names.
    inline constexpr size_t kMinRecord = 2 + 2 + 32;
    //! Records are buffered a megabyte at a time: a full cache is ~500 MB, and
    //! building the file in RAM would double the cache's footprint to do it.
    inline constexpr size_t kIoBuffer = 1u << 20;

    //! A file descriptor that closes itself, and that can be closed early by a
    //! writer that wants the error -- the destructor's close has no one to tell.
    struct Fd {
        int fd;
        explicit Fd(int f) : fd{f} {}
        ~Fd() {
            if (fd >= 0) (void)!::close(fd);
        }
        Fd(const Fd&) = delete;
        Fd& operator=(const Fd&) = delete;
        int close_now() {
            if (fd < 0) return 0;
            const int e = ::close(fd) != 0 ? errno : 0;
            fd = -1;
            return e;
        }
    };

    // CRC-32 (IEEE), slicing by 8, as witness_store's: the running state starts
    // at 0xFFFFFFFF and is xored with it on the way out (crc32()).
    struct CrcTables {
        uint32_t t[8][256];
    };
    inline constexpr CrcTables make_crc_tables() {
        CrcTables c{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t v = i;
            for (int k = 0; k < 8; ++k) v = (v & 1u) ? (v >> 1) ^ 0xEDB88320u : v >> 1;
            c.t[0][i] = v;
        }
        for (uint32_t s = 1; s < 8; ++s) {
            for (uint32_t i = 0; i < 256; ++i)
                c.t[s][i] = (c.t[s - 1][i] >> 8) ^ c.t[0][c.t[s - 1][i] & 0xFFu];
        }
        return c;
    }
    inline constexpr CrcTables kCrc = make_crc_tables();

    inline uint32_t crc32_update(uint32_t crc, const uint8_t* p, size_t n) {
        while (n >= 8) {
            const uint32_t a =
                crc ^ (uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24);
            crc = kCrc.t[7][a & 0xFFu] ^ kCrc.t[6][(a >> 8) & 0xFFu] ^ kCrc.t[5][(a >> 16) & 0xFFu] ^
                  kCrc.t[4][a >> 24] ^ kCrc.t[3][p[4]] ^ kCrc.t[2][p[5]] ^ kCrc.t[1][p[6]] ^ kCrc.t[0][p[7]];
            p += 8;
            n -= 8;
        }
        while (n-- > 0) crc = kCrc.t[0][(crc ^ *p++) & 0xFFu] ^ (crc >> 8);
        return crc;
    }
    inline uint32_t crc32(const uint8_t* p, size_t n) { return crc32_update(0xFFFFFFFFu, p, n) ^ 0xFFFFFFFFu; }

    inline void put_le16(uint8_t* p, uint16_t v) {
        p[0] = static_cast<uint8_t>(v);
        p[1] = static_cast<uint8_t>(v >> 8);
    }
    inline void put_le32(uint8_t* p, uint32_t v) {
        for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    inline void put_le64(uint8_t* p, uint64_t v) {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    inline uint16_t get_le16(const uint8_t* p) {
        return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8));
    }
    inline uint32_t get_le32(const uint8_t* p) {
        return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
    }
    inline uint64_t get_le64(const uint8_t* p) {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= uint64_t{p[i]} << (8 * i);
        return v;
    }

    //! The file a head dumps to, and the only one a head loads. The head block
    //! is in the name so a startup that finds several can take the one it is at
    //! and delete the rest without reading them.
    inline std::filesystem::path file_of(const std::filesystem::path& dir, uint64_t head) {
        return dir / ("shared-nodes-" + std::to_string(head) + ".dat");
    }

    //! 0, or the errno of the write that failed.
    inline int write_exact(int fd, const void* buf, size_t n) {
        const auto* p = static_cast<const uint8_t*>(buf);
        while (n > 0) {
            const ssize_t r = ::write(fd, p, n);
            if (r < 0) {
                if (errno == EINTR) continue;
                return errno;
            }
            if (r == 0) return EIO;
            p += r;
            n -= static_cast<size_t>(r);
        }
        return 0;
    }
    //! 0, or the errno of the read that fell short (the file's end is an EIO).
    inline int read_exact(int fd, void* buf, size_t n) {
        auto* p = static_cast<uint8_t*>(buf);
        while (n > 0) {
            const ssize_t r = ::read(fd, p, n);
            if (r < 0) {
                if (errno == EINTR) continue;
                return errno;
            }
            if (r == 0) return EIO;
            p += r;
            n -= static_cast<size_t>(r);
        }
        return 0;
    }

    inline void encode_header(uint8_t* h, uint64_t count, uint64_t head_number, const evmc::bytes32& head_hash,
                       const evmc::bytes32& state_root, uint64_t payload_bytes, uint32_t payload_crc,
                       uint32_t dump_ms) {
        std::memset(h, 0, kHeaderSize);
        std::memcpy(h, kMagic, sizeof kMagic);
        put_le16(h + 8, kVersion);
        put_le32(h + 12, static_cast<uint32_t>(kHeaderSize));
        put_le64(h + 16, count);
        put_le64(h + 24, head_number);
        std::memcpy(h + 32, head_hash.bytes, 32);
        std::memcpy(h + 64, state_root.bytes, 32);
        put_le64(h + 96, payload_bytes);
        put_le32(h + 104, payload_crc);
        put_le32(h + 112, dump_ms);
        put_le32(h + kHeaderCrcAt, crc32(h, kHeaderCrcAt));
    }

    struct Header {
        uint64_t count{0};
        uint64_t head_number{0};
        evmc::bytes32 head_hash{};
        evmc::bytes32 state_root{};
        uint64_t payload_bytes{0};
        uint32_t payload_crc{0};
        uint32_t dump_ms{0};
    };

    //! False for anything this code did not write: wrong magic, version or
    //! header size, a failed header checksum, or a count that cannot fit the
    //! payload it names. The tag is the caller's to check; it knows the head.
    inline bool decode_header(const uint8_t* h, Header& r) {
        if (std::memcmp(h, kMagic, sizeof kMagic) != 0) return false;
        if (get_le16(h + 8) != kVersion) return false;
        if (get_le32(h + 12) != kHeaderSize) return false;
        if (get_le32(h + kHeaderCrcAt) != crc32(h, kHeaderCrcAt)) return false;
        r.count = get_le64(h + 16);
        r.head_number = get_le64(h + 24);
        std::memcpy(r.head_hash.bytes, h + 32, 32);
        std::memcpy(r.state_root.bytes, h + 64, 32);
        r.payload_bytes = get_le64(h + 96);
        r.payload_crc = get_le32(h + 104);
        r.dump_ms = get_le32(h + 112);
        return r.payload_bytes / kMinRecord >= r.count;
    }

    //! Is `name` a file of ours -- a dump, or the temp file of one that died?
    inline bool ours(const std::string& name) {
        if (name.rfind("shared-nodes-", 0) != 0) return false;
        return name.size() > 4 && (name.compare(name.size() - 4, 4, ".dat") == 0 ||
                                   name.compare(name.size() - 4, 4, ".tmp") == 0);
    }

    //! Deletes every other dump of this directory, and any temp file a crashed
    //! dump left. Best effort: an error is ignored, the next startup tries again.
    inline void remove_other_dumps(const std::filesystem::path& dir, const std::filesystem::path& keep) {
        std::error_code ec;
        std::filesystem::directory_iterator it{dir, ec};
        if (ec) return;
        for (const auto& e : it) {
            if (!ours(e.path().filename().string()) || e.path() == keep) continue;
            std::filesystem::remove(e.path(), ec);
        }
    }

}  // namespace detail

//! The dump and the load read the format's own names unqualified.
using detail::Fd;
using detail::Header;
using detail::decode_header;
using detail::encode_header;
using detail::file_of;
using detail::get_le16;
using detail::kHeaderSize;
using detail::kIoBuffer;
using detail::kMaxKeyLen;
using detail::kMaxRlpLen;
using detail::kMinRecord;
using detail::crc32_update;
using detail::put_le16;
using detail::read_exact;
using detail::remove_other_dumps;
using detail::write_exact;

//! Streams every entry `cache` holds into <dir>/shared-nodes-<head>.dat tagged with (head_number, head_hash, state_root) and deletes
//! other heads' dumps. Never throws or fails the caller (on error the temp file is removed and the previous dump stands). The cache's
//! writers must be stopped: a file of mixed heads must not load; the node dumps after the engine stopped and any commit landed.
inline Report dump(const prefetch::SharedNodeCache& cache, const std::filesystem::path& dir,
                   uint64_t head_number, const evmc::bytes32& head_hash,
                   const evmc::bytes32& state_root) {
    const auto t0 = std::chrono::steady_clock::now();
    Report rep;
    rep.attempted = true;
    if (!cache.enabled()) {
        rep.why = "the shared node cache is off";
        return rep;
    }
    const std::filesystem::path file = file_of(dir, head_number);
    // The temp file carries this process's id, so two nodes sharing a directory
    // dump into two files: each rename replaces the dump with a whole file of
    // its own, and whichever lands last is the one a load reads. A stale temp
    // of a dump that died is another process's name no more, and goes with the
    // other dumps.
    const std::filesystem::path tmp =
        file.string() + "." + std::to_string(::getpid()) + ".tmp";
    {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);  // best effort: a failure is the open's error below
    }

    int err = 0;
    uint64_t count = 0, payload_bytes = 0;
    {
        Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};
        if (fd.fd < 0) {
            rep.why = std::string{"cannot create "} + tmp.string() + ": " + std::strerror(errno);
            return rep;
        }
        // The header's place is reserved first and written last: the count and
        // the payload's size and checksum are only known once the records have
        // gone out. A crash before that leaves a temp file of zeros and records,
        // which no load can mistake for a dump (its magic is zeros).
        uint8_t zero[kHeaderSize] = {};
        err = write_exact(fd.fd, zero, kHeaderSize);
        std::vector<uint8_t> buf;
        buf.reserve(kIoBuffer);
        uint32_t crc = 0xFFFFFFFFu;
        const auto flush_buf = [&]() -> bool {
            if (buf.empty() || err != 0) return err == 0;
            err = write_exact(fd.fd, buf.data(), buf.size());
            if (err != 0) return false;
            crc = crc32_update(crc, buf.data(), buf.size());
            payload_bytes += buf.size();
            buf.clear();
            return true;
        };
        bool walked = false;
        try {
            walked = err == 0 && cache.for_each([&](std::string_view key, const evmc::bytes32& hash,
                                                    ByteView rlp) {
                if (key.size() > kMaxKeyLen || rlp.size() > kMaxRlpLen) return true;  // never one of our records
                if (buf.size() + 2 + key.size() + 32 + 2 + rlp.size() > kIoBuffer && !flush_buf()) return false;
                uint8_t len[2];
                put_le16(len, static_cast<uint16_t>(key.size()));
                buf.insert(buf.end(), len, len + 2);
                buf.insert(buf.end(), key.begin(), key.end());
                buf.insert(buf.end(), hash.bytes, hash.bytes + 32);
                put_le16(len, static_cast<uint16_t>(rlp.size()));
                buf.insert(buf.end(), len, len + 2);
                buf.insert(buf.end(), rlp.begin(), rlp.end());
                ++count;
                return true;
            });
        } catch (...) {
            err = ENOMEM;  // no memory for the walk's own buffer: the dump fails, the old file stands
        }
        // A walk that stopped early (it only does on a write error) has said so
        // through `err`; no header goes out for half a file.
        if (walked && flush_buf()) {
            uint8_t h[kHeaderSize];
            encode_header(h, count, head_number, head_hash, state_root, payload_bytes,
                          crc ^ 0xFFFFFFFFu,
                          static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                    std::chrono::steady_clock::now() - t0).count()));
            err = ::pwrite(fd.fd, h, kHeaderSize, 0) != static_cast<ssize_t>(kHeaderSize) ? EIO : 0;
        }
        if (err == 0) err = ::fsync(fd.fd) != 0 ? errno : 0;
        if (const int close_err = fd.close_now(); err == 0) err = close_err;
    }
    if (err != 0) {
        std::error_code ec;
        std::filesystem::remove(tmp, ec);
        rep.why = std::string{"dump write failed: "} + std::strerror(err);
        return rep;
    }
    // Atomic replace: a crash before this leaves the previous dump whole.
    std::error_code ec;
    std::filesystem::rename(tmp, file, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        rep.why = "dump rename failed: " + ec.message();
        return rep;
    }
    // The rename is only as durable as the directory entry that names the file.
    {
        const Fd d{::open(dir.c_str(), O_RDONLY | O_CLOEXEC)};
        if (d.fd >= 0) (void)!::fsync(d.fd);
    }
    remove_other_dumps(dir, file);
    rep.ok = true;
    rep.entries = count;
    rep.bytes = static_cast<size_t>(payload_bytes);
    rep.ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return rep;
}

//! Loads <dir>/shared-nodes-<head_number>.dat into `cache` if tagged with exactly this head. Entries go in through restore(), so
//! the byte budget and eviction hold. Anything else (no file, another head, bad checksum, a damaged record part-way) leaves the cache
//! as a cold start left it (empty, tagged with this head) and says why; other heads' dumps are deleted unless `keep_others`
//! (--warm-refill reads their positions, then deletes them). Startup only.
inline Report load(prefetch::SharedNodeCache& cache, const std::filesystem::path& dir,
                   uint64_t head_number, const evmc::bytes32& head_hash,
                   const evmc::bytes32& state_root, bool keep_others = false) {
    const auto t0 = std::chrono::steady_clock::now();
    Report rep;
    rep.attempted = true;
    if (!cache.enabled()) {
        rep.why = "the shared node cache is off";
        return rep;
    }
    const std::filesystem::path file = file_of(dir, head_number);
    const Fd fd{::open(file.c_str(), O_RDONLY | O_CLOEXEC)};
    if (fd.fd < 0) {
        rep.why = "no dump for head " + std::to_string(head_number) + " in " + dir.string();
        if (!keep_others) remove_other_dumps(dir, file);
        return rep;
    }
    uint8_t h[kHeaderSize];
    if (int err = read_exact(fd.fd, h, kHeaderSize); err != 0) {
        rep.why = std::string{"cannot read the header: "} + std::strerror(err);
        return rep;
    }
    Header hdr{};
    if (!decode_header(h, hdr)) {
        rep.why = "not a dump this code wrote (magic, version, size or header checksum)";
        return rep;
    }
    rep.dump_ms = hdr.dump_ms;
    rep.entries_seen = hdr.count;
    if (hdr.head_number != head_number || hdr.head_hash != head_hash || hdr.state_root != state_root) {
        rep.why = "tagged with head " + std::to_string(hdr.head_number) + " hash " +
                  silkworm::to_hex(ByteView{hdr.head_hash.bytes, sizeof hdr.head_hash.bytes}) +
                  " root " +
                  silkworm::to_hex(ByteView{hdr.state_root.bytes, sizeof hdr.state_root.bytes}) +
                  ", not ours";
        return rep;
    }

    // The records, a megabyte of them at a time, each inserted as it is read.
    // The unread bytes sit at [pos, filled) of the buffer; a record that runs
    // past the buffer's end is moved to the front and the buffer refilled
    // behind it, which happens once per megabyte, not once per record. A length
    // that runs past the payload desyncs the read; the size and the checksum
    // below catch it.
    std::vector<uint8_t> buf(kIoBuffer);
    size_t pos = 0, filled = 0;
    uint64_t payload_left = hdr.payload_bytes;
    uint64_t file_bytes = 0;
    uint32_t crc = 0xFFFFFFFFu;
    bool corrupt = false;
    std::vector<uint8_t> rec;
    rec.reserve(2 + kMaxKeyLen + 32 + 2 + kMaxRlpLen);
    for (uint64_t i = 0; !corrupt && i < hdr.count; ++i) {
        // The next n bytes of the payload, contiguously, or null at its end.
        const auto want = [&](size_t n) -> const uint8_t* {
            if (filled - pos < n) {
                std::memmove(buf.data(), buf.data() + pos, filled - pos);
                filled -= pos;
                pos = 0;
                const size_t room = buf.size() - filled;
                const size_t got =
                    static_cast<size_t>(std::min<uint64_t>(room, payload_left));
                if (got > 0) {
                    if (int err = read_exact(fd.fd, buf.data() + filled, got); err != 0) {
                        corrupt = true;
                        return nullptr;
                    }
                    payload_left -= got;
                    filled += got;
                }
                if (filled - pos < n) {
                    corrupt = true;
                    return nullptr;
                }
            }
            const uint8_t* p = buf.data() + pos;
            pos += n;
            return p;
        };
        rec.clear();
        const auto take = [&](size_t n) -> const uint8_t* {
            const uint8_t* p = want(n);
            if (p != nullptr) rec.insert(rec.end(), p, p + n);
            return p;
        };
        const uint8_t* p = take(2);
        if (p == nullptr) break;
        const size_t klen = get_le16(p);
        if (klen > kMaxKeyLen) {
            corrupt = true;
            break;
        }
        p = take(klen);
        if (p == nullptr) break;
        p = take(32);
        if (p == nullptr) break;
        const size_t hash_at = 2 + klen;
        p = take(2);
        if (p == nullptr) break;
        const size_t rlen = get_le16(rec.data() + hash_at + 32);
        if (rlen > kMaxRlpLen) {
            corrupt = true;
            break;
        }
        p = take(rlen);
        if (p == nullptr) break;
        crc = crc32_update(crc, rec.data(), rec.size());
        file_bytes += rec.size();
        evmc::bytes32 hash{};
        std::memcpy(hash.bytes, rec.data() + hash_at, 32);
        // The record's parts: u16 key length, key, hash, u16 rlp length, rlp --
        // the rlp starts past its own length field, at hash_at + 32 + 2.
        const size_t rlp_at = hash_at + 32 + 2;
        try {
            (void)cache.restore(std::string_view{reinterpret_cast<const char*>(rec.data()) + 2, klen}, hash,
                                ByteView{rec.data() + rlp_at, rlen});
        } catch (...) {
            corrupt = true;  // no memory for the entry: the load fails, and the cache goes back to cold below
            break;
        }
    }
    if (!corrupt && (payload_left != 0 || pos != filled)) corrupt = true;  // short, or unread payload
    // The file is the header and exactly the payload it names -- one byte more
    // is a write past the dump's own end, which no dump of this code leaves:
    // the reads above stop at payload_bytes, so only the size tells.
    if (!corrupt) {
        struct stat st{};
        corrupt = ::fstat(fd.fd, &st) != 0 || st.st_size < 0 ||
                  static_cast<uint64_t>(st.st_size) < kHeaderSize ||
                  static_cast<uint64_t>(st.st_size) - kHeaderSize != hdr.payload_bytes;
    }
    if (!corrupt && file_bytes != hdr.payload_bytes) corrupt = true;
    if (!corrupt && (crc ^ 0xFFFFFFFFu) != hdr.payload_crc) corrupt = true;
    if (corrupt) {
        // A load that failed part-way must not leave half of itself behind:
        // back to the tagged-empty state a cold start has. Nothing can have
        // read the cache yet (this runs at startup, before the engine is up),
        // so the drop is safe; the tag is the head this load was for.
        cache.invalidate();
        cache.bind(head_number, head_hash);
        rep.why = "damaged (a record, the size or the checksum is wrong)";
        rep.entries = 0;
        return rep;
    }
    remove_other_dumps(dir, file);
    rep.ok = true;
    // What the cache holds after the load, not what was offered to it: the
    // budget has evicted, and the dump's own duplicates went in once. At a
    // startup the cache was empty (bind() before this), so this is the load's.
    rep.entries = cache.entries();
    rep.bytes = static_cast<size_t>(file_bytes);
    rep.ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return rep;
}

}  // namespace zilkworm::host::cache_persist

// ---- a node dump's positions (--warm-refill): values skipped, every node re-read at the store's head ----
namespace zilkworm::host::cache_persist {

//! One encoded position (encode_mem_key: owner keccak ‖ packed path ‖ nibble count).
struct NodeKeyRow {
    std::array<uint8_t, kMemKeyMax> k{};
    uint8_t len{0};
    std::string_view key() const noexcept { return {reinterpret_cast<const char*>(k.data()), len}; }
    evmc::bytes32 owner() const noexcept {
        evmc::bytes32 o{};
        std::memcpy(o.bytes, k.data(), 32);
        return o;
    }
    uint8_t nibbles() const noexcept { return k[len - 1]; }
    //! The nibble path into `out`; its length.
    size_t path(uint8_t (&out)[64]) const noexcept {
        const size_t n = nibbles();
        for (size_t i = 0; i < n; ++i) {
            const uint8_t b = k[32 + i / 2];
            out[i] = (i % 2 == 0) ? static_cast<uint8_t>(b >> 4) : static_cast<uint8_t>(b & 0x0F);
        }
        return n;
    }
    //! A key encode_mem_key could have written.
    static bool well_formed(const uint8_t* p, size_t len) noexcept {
        if (len < 33 || len > kMemKeyMax) return false;
        const size_t n = p[len - 1];
        return n <= 64 && 32 + (n + 1) / 2 + 1 == len;
    }
};

//! The newest node dump of a dir and its header. `ok` false: none, or not one this code wrote.
struct NodeKeys {
    bool ok{false};
    std::filesystem::path file;
    uint64_t head{0};
    evmc::bytes32 head_hash{};
    evmc::bytes32 state_root{};
    uint64_t count{0};
    uint64_t kept{0};
    bool truncated{false};  //!< over max_rows: the deepest positions were left out
    std::string why;
};

inline NodeKeys node_dump_header(const std::filesystem::path& dir) {
    NodeKeys r;
    std::error_code ec;
    std::filesystem::directory_iterator it{dir, ec};
    if (ec) {
        r.why = "no dir";
        return r;
    }
    uint64_t best = 0;
    for (const auto& e : it) {
        const std::string name = e.path().filename().string();
        if (name.rfind("shared-nodes-", 0) != 0 || name.size() < 18 || name.compare(name.size() - 4, 4, ".dat") != 0) {
            continue;
        }
        uint64_t h = 0;
        bool digits = true;
        for (size_t i = 13; i + 4 < name.size(); ++i) {
            if (name[i] < '0' || name[i] > '9') digits = false;
            else h = h * 10 + static_cast<uint64_t>(name[i] - '0');
        }
        if (digits && (r.file.empty() || h > best)) {
            best = h;
            r.file = e.path();
        }
    }
    if (r.file.empty()) {
        r.why = "no node dump";
        return r;
    }
    const Fd fd{::open(r.file.c_str(), O_RDONLY | O_CLOEXEC)};
    uint8_t h[kHeaderSize];
    Header hdr{};
    if (fd.fd < 0 || read_exact(fd.fd, h, kHeaderSize) != 0 || !decode_header(h, hdr)) {
        r.why = "not a node dump this code wrote";
        return r;
    }
    r.head = hdr.head_number;
    r.head_hash = hdr.head_hash;
    r.state_root = hdr.state_root;
    r.count = hdr.count;
    r.ok = true;
    return r;
}

//! The newest node dump's positions, shallowest first, at most `max_rows` (past it the deepest are dropped). The whole file
//! streams through a megabyte of buffer; a malformed record, the size or the checksum refuses it (rows cleared).
inline NodeKeys read_node_keys(const std::filesystem::path& dir, std::vector<NodeKeyRow>& rows, size_t max_rows) {
    rows.clear();
    NodeKeys r = node_dump_header(dir);
    if (!r.ok) return r;
    r.ok = false;
    const Fd fd{::open(r.file.c_str(), O_RDONLY | O_CLOEXEC)};
    uint8_t h[kHeaderSize];
    Header hdr{};
    if (fd.fd < 0 || read_exact(fd.fd, h, kHeaderSize) != 0 || !decode_header(h, hdr)) {
        r.why = "not a node dump this code wrote";
        return r;
    }
    struct stat st{};
    if (::fstat(fd.fd, &st) != 0 || static_cast<uint64_t>(st.st_size) != kHeaderSize + hdr.payload_bytes) {
        r.why = "size";
        return r;
    }
    // By depth: past the cap the deepest bucket gives up its newest row.
    std::array<std::vector<NodeKeyRow>, 65> by_depth;
    size_t total = 0, deepest = 64;
    std::vector<uint8_t> buf(kIoBuffer);
    size_t pos = 0, filled = 0;
    uint64_t left = hdr.payload_bytes;
    uint32_t crc = 0xFFFFFFFFu;
    const auto want = [&](size_t n) -> const uint8_t* {
        if (filled - pos < n) {
            std::memmove(buf.data(), buf.data() + pos, filled - pos);
            filled -= pos;
            pos = 0;
            const size_t got = static_cast<size_t>(std::min<uint64_t>(buf.size() - filled, left));
            if (got > 0) {
                if (read_exact(fd.fd, buf.data() + filled, got) != 0) return nullptr;
                left -= got;
                filled += got;
            }
            if (filled - pos < n) return nullptr;
        }
        const uint8_t* p = buf.data() + pos;
        crc = crc32_update(crc, p, n);
        pos += n;
        return p;
    };
    try {
        for (uint64_t i = 0; i < hdr.count; ++i) {
            const uint8_t* p = want(2);
            if (p == nullptr) break;
            const size_t klen = get_le16(p);
            if (klen > kMaxKeyLen || (p = want(klen + 32)) == nullptr || !NodeKeyRow::well_formed(p, klen)) {
                r.why = "damaged";
                return r;
            }
            NodeKeyRow row;
            std::memcpy(row.k.data(), p, klen);
            row.len = static_cast<uint8_t>(klen);
            if ((p = want(2)) == nullptr) break;
            const size_t rlen = get_le16(p);
            if (rlen > kMaxRlpLen || want(rlen) == nullptr) {
                r.why = "damaged";
                return r;
            }
            const size_t d = row.nibbles();
            if (d > deepest) continue;
            by_depth[d].push_back(row);
            ++total;
            while (total > max_rows) {
                auto& deep = by_depth[deepest];
                if (!deep.empty()) {
                    deep.pop_back();
                    --total;
                    r.truncated = true;
                }
                if (deep.empty()) {
                    if (deepest == 0) break;
                    --deepest;
                }
            }
        }
    } catch (...) {
        r.why = "no memory";
        return r;
    }
    if (left != 0 || pos != filled || (crc ^ 0xFFFFFFFFu) != hdr.payload_crc) {
        r.why = "damaged";
        return r;
    }
    rows.reserve(total);
    for (auto& b : by_depth) rows.insert(rows.end(), b.begin(), b.end());
    r.kept = rows.size();
    r.ok = true;
    return r;
}

}  // namespace zilkworm::host::cache_persist

//! ---- the flat cache across restarts (--flat-cache-persist) ----
//! The same rule as the node cache's: loaded only if the node resumes at exactly the tagged head. One typed, length-prefixed record per entry:
//!    u8 kind (0 account, 1 slot, 2 code)
//!    account: 20 bytes address, u8 present, u16 row length, the encoded row (encode(AccountRow); none when present is 0)
//!    slot:    20 bytes address, 32 bytes slot, u8 present, u16 value length (32 or 0), the value
//!    code:    32 bytes hash, u16 length, the bytes
//! Absences go in the file: the cache answers them, and a row the next block does not read would otherwise be re-read.

namespace zilkworm::host::cache_persist {

// The format's own names, unqualified (the first block's using-declarations do
// not carry into this one).
using detail::Fd;
using detail::Header;
using detail::crc32;
using detail::crc32_update;
using detail::get_le16;
using detail::get_le32;
using detail::get_le64;
using detail::kHeaderCrcAt;
using detail::kHeaderSize;
using detail::kIoBuffer;
using detail::kVersion;
using detail::put_le16;
using detail::put_le32;
using detail::put_le64;
using detail::read_exact;
using detail::write_exact;

inline constexpr char kFlatMagic[8] = {'Z', '6', 'M', 'F', 'L', 'C', '1', 0};
inline constexpr size_t kFlatMaxCode = 1u << 16;
//! kind + address + present + u16 length: the shortest record there is.
inline constexpr size_t kFlatMinRecord = 1 + 20 + 1 + 2;
inline constexpr size_t kFlatMaxRecord = 1 + 32 + 2 + kFlatMaxCode;

//! The flat file of a head, and the only one a head loads (the node cache's
//! rule, under its own name).
inline std::filesystem::path flat_file_of(const std::filesystem::path& dir, uint64_t head) {
    return dir / ("flat-" + std::to_string(head) + ".dat");
}
inline bool flat_ours(const std::string& name) {
    if (name.rfind("flat-", 0) != 0) return false;
    return name.size() > 4 && (name.compare(name.size() - 4, 4, ".dat") == 0 ||
                               name.compare(name.size() - 4, 4, ".tmp") == 0);
}

//! Streams every entry `cache` holds into <dir>/flat-<head>.dat and deletes the
//! flat dumps of other heads (the node cache's files are another name and
//! stay). Never throws, never fails the caller; the previous dump stands on any
//! error.
inline Report dump_flat(const FlatCache& cache, const std::filesystem::path& dir,
                        uint64_t head_number, const evmc::bytes32& head_hash,
                        const evmc::bytes32& state_root) {
    const auto t0 = std::chrono::steady_clock::now();
    Report rep;
    rep.attempted = true;
    if (!cache.enabled()) {
        rep.why = "the flat cache is off";
        return rep;
    }
    const std::filesystem::path file = flat_file_of(dir, head_number);
    const std::filesystem::path tmp = file.string() + "." + std::to_string(::getpid()) + ".tmp";
    {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
    }
    int err = 0;
    uint64_t count = 0, payload_bytes = 0;
    {
        Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};
        if (fd.fd < 0) {
            rep.why = std::string{"cannot create "} + tmp.string() + ": " + std::strerror(errno);
            return rep;
        }
        uint8_t zero[kHeaderSize] = {};
        err = write_exact(fd.fd, zero, kHeaderSize);
        std::vector<uint8_t> buf;
        buf.reserve(kIoBuffer);
        uint32_t crc = 0xFFFFFFFFu;
        const auto flush_buf = [&]() -> bool {
            if (buf.empty() || err != 0) return err == 0;
            err = write_exact(fd.fd, buf.data(), buf.size());
            if (err != 0) return false;
            crc = crc32_update(crc, buf.data(), buf.size());
            payload_bytes += buf.size();
            buf.clear();
            return true;
        };
        std::vector<uint8_t> row(kAccountRowMaxEncoded);
        bool walked = false;
        try {
            walked = err == 0 && cache.for_each(
                                   [&](const evmc::address& a, bool present, const AccountRow& r) {
                                       size_t rlen = 0;
                                       if (present) rlen = encode(r, row.data());
                                       if (buf.size() + 1 + 20 + 1 + 2 + rlen > kIoBuffer && !flush_buf())
                                           return false;
                                       buf.push_back(0);
                                       buf.insert(buf.end(), a.bytes, a.bytes + sizeof a.bytes);
                                       buf.push_back(present ? 1 : 0);
                                       uint8_t len[2];
                                       put_le16(len, static_cast<uint16_t>(rlen));
                                       buf.insert(buf.end(), len, len + 2);
                                       if (present) buf.insert(buf.end(), row.data(), row.data() + rlen);
                                       ++count;
                                       return true;
                                   },
                                   [&](const evmc::address& a, const evmc::bytes32& slot, bool present,
                                       const evmc::bytes32& value) {
                                       if (buf.size() + 1 + 20 + 32 + 1 + 2 + (present ? 32 : 0) > kIoBuffer &&
                                           !flush_buf()) return false;
                                       buf.push_back(1);
                                       buf.insert(buf.end(), a.bytes, a.bytes + sizeof a.bytes);
                                       buf.insert(buf.end(), slot.bytes, slot.bytes + sizeof slot.bytes);
                                       buf.push_back(present ? 1 : 0);
                                       uint8_t len[2];
                                       put_le16(len, present ? 32 : 0);
                                       buf.insert(buf.end(), len, len + 2);
                                       if (present) buf.insert(buf.end(), value.bytes, value.bytes + sizeof value.bytes);
                                       ++count;
                                       return true;
                                   },
                                   [&](const evmc::bytes32& h, ByteView body) {
                                       // Not one of our records: the u16 length cannot name a
                                       // 64 KiB body, and a zero length would load an empty
                                       // one. Such an entry stays out of the dump, and a
                                       // restart reads it from mdbx.
                                       if (body.size() >= kFlatMaxCode) return true;
                                       if (buf.size() + 1 + 32 + 2 + body.size() > kIoBuffer && !flush_buf())
                                           return false;
                                       buf.push_back(2);
                                       buf.insert(buf.end(), h.bytes, h.bytes + sizeof h.bytes);
                                       uint8_t len[2];
                                       put_le16(len, static_cast<uint16_t>(body.size()));
                                       buf.insert(buf.end(), len, len + 2);
                                       buf.insert(buf.end(), body.begin(), body.end());
                                       ++count;
                                       return true;
                                   });
        } catch (...) {
            err = ENOMEM;
        }
        if (walked && flush_buf()) {
            uint8_t h[kHeaderSize];
            std::memset(h, 0, kHeaderSize);
            std::memcpy(h, kFlatMagic, sizeof kFlatMagic);
            put_le16(h + 8, kVersion);
            put_le32(h + 12, static_cast<uint32_t>(kHeaderSize));
            put_le64(h + 16, count);
            put_le64(h + 24, head_number);
            std::memcpy(h + 32, head_hash.bytes, 32);
            std::memcpy(h + 64, state_root.bytes, 32);
            put_le64(h + 96, payload_bytes);
            put_le32(h + 104, crc ^ 0xFFFFFFFFu);
            put_le32(h + 112, static_cast<uint32_t>(
                                  std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - t0).count()));
            put_le32(h + kHeaderCrcAt, crc32(h, kHeaderCrcAt));
            err = ::pwrite(fd.fd, h, kHeaderSize, 0) != static_cast<ssize_t>(kHeaderSize) ? EIO : 0;
        }
        if (err == 0) err = ::fsync(fd.fd) != 0 ? errno : 0;
        if (const int close_err = fd.close_now(); err == 0) err = close_err;
    }
    if (err != 0) {
        std::error_code ec;
        std::filesystem::remove(tmp, ec);
        rep.why = std::string{"dump write failed: "} + std::strerror(err);
        return rep;
    }
    std::error_code ec;
    std::filesystem::rename(tmp, file, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        rep.why = "dump rename failed: " + ec.message();
        return rep;
    }
    {
        const Fd d{::open(dir.c_str(), O_RDONLY | O_CLOEXEC)};
        if (d.fd >= 0) (void)!::fsync(d.fd);
    }
    {
        std::error_code ec2;
        std::filesystem::directory_iterator it{dir, ec2};
        if (!ec2) {
            for (const auto& e : it) {
                if (!flat_ours(e.path().filename().string()) || e.path() == file) continue;
                std::filesystem::remove(e.path(), ec2);
            }
        }
    }
    rep.ok = true;
    rep.entries = count;
    rep.bytes = static_cast<size_t>(payload_bytes);
    rep.ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return rep;
}

//! Loads <dir>/flat-<head_number>.dat into `cache` if it is tagged with exactly
//! this head. Entries go in as a fill would put them (restore_*), so the byte
//! budget and the eviction hold. Anything else leaves the cache as a cold start
//! left it and says why.
inline Report load_flat(FlatCache& cache, const std::filesystem::path& dir,
                        uint64_t head_number, const evmc::bytes32& head_hash,
                        const evmc::bytes32& state_root) {
    const auto t0 = std::chrono::steady_clock::now();
    Report rep;
    rep.attempted = true;
    if (!cache.enabled()) {
        rep.why = "the flat cache is off";
        return rep;
    }
    const std::filesystem::path file = flat_file_of(dir, head_number);
    const Fd fd{::open(file.c_str(), O_RDONLY | O_CLOEXEC)};
    if (fd.fd < 0) {
        rep.why = "no flat dump for head " + std::to_string(head_number) + " in " + dir.string();
        return rep;
    }
    uint8_t h[kHeaderSize];
    if (int err = read_exact(fd.fd, h, kHeaderSize); err != 0) {
        rep.why = std::string{"cannot read the header: "} + std::strerror(err);
        return rep;
    }
    Header hdr{};
    if (std::memcmp(h, kFlatMagic, sizeof kFlatMagic) != 0 || get_le16(h + 8) != kVersion ||
        get_le32(h + 12) != kHeaderSize || get_le32(h + kHeaderCrcAt) != crc32(h, kHeaderCrcAt)) {
        rep.why = "not a flat dump this code wrote";
        return rep;
    }
    hdr.count = get_le64(h + 16);
    hdr.head_number = get_le64(h + 24);
    std::memcpy(hdr.head_hash.bytes, h + 32, 32);
    std::memcpy(hdr.state_root.bytes, h + 64, 32);
    hdr.payload_bytes = get_le64(h + 96);
    hdr.payload_crc = get_le32(h + 104);
    hdr.dump_ms = get_le32(h + 112);
    rep.dump_ms = hdr.dump_ms;
    rep.entries_seen = hdr.count;
    if (hdr.head_number != head_number || hdr.head_hash != head_hash || hdr.state_root != state_root) {
        rep.why = "tagged with head " + std::to_string(hdr.head_number) + ", not ours";
        return rep;
    }
    if (hdr.payload_bytes / kFlatMinRecord < hdr.count) {
        rep.why = "the count cannot fit the payload it names";
        return rep;
    }

    // One record at a time into `rec`, a megabyte of reads at a time (the node
    // cache's loader, with the flat records' own shapes).
    std::vector<uint8_t> buf(kIoBuffer);
    size_t pos = 0, filled = 0;
    uint64_t payload_left = hdr.payload_bytes;
    uint32_t crc = 0xFFFFFFFFu;
    bool corrupt = false;
    const auto want = [&](size_t n) -> const uint8_t* {
        if (filled - pos < n) {
            std::memmove(buf.data(), buf.data() + pos, filled - pos);
            filled -= pos;
            pos = 0;
            const size_t room = buf.size() - filled;
            const size_t got = static_cast<size_t>(std::min<uint64_t>(room, payload_left));
            if (got > 0) {
                if (int err = read_exact(fd.fd, buf.data() + filled, got); err != 0) {
                    corrupt = true;
                    return nullptr;
                }
                payload_left -= got;
                filled += got;
            }
            if (filled - pos < n) {
                corrupt = true;
                return nullptr;
            }
        }
        const uint8_t* p = buf.data() + pos;
        pos += n;
        return p;
    };
    std::vector<uint8_t> rec;
    rec.reserve(kFlatMaxRecord);
    const auto take = [&](size_t n) -> const uint8_t* {
        const uint8_t* p = want(n);
        if (p != nullptr) rec.insert(rec.end(), p, p + n);
        return p;
    };
    std::vector<uint8_t> row(kAccountRowMaxEncoded);
    for (uint64_t i = 0; !corrupt && i < hdr.count; ++i) {
        rec.clear();
        const uint8_t* p = take(1);
        if (p == nullptr) break;
        const uint8_t kind = rec[0];
        if (kind == 0) {
            p = take(20 + 1 + 2);
            if (p == nullptr) break;
            const size_t rlen = get_le16(rec.data() + 22);
            if (rlen > kAccountRowMaxEncoded) {
                corrupt = true;
                break;
            }
            if (rlen > 0) {
                p = take(rlen);
                if (p == nullptr) break;
            }
            crc = crc32_update(crc, rec.data(), rec.size());  // the record's bytes, whatever we do with it
            evmc::address a{};
            std::memcpy(a.bytes, rec.data() + 1, sizeof a.bytes);
            const bool present = rec[21] != 0;
            try {
                if (present) {
                    const auto decoded = decode_account_row(ByteView{rec.data() + 24, rlen});
                    if (!decoded) {
                        corrupt = true;
                        break;
                    }
                    // An entry that does not fit the budget is skipped, not
                    // damage: the dump was written from a larger cache (or the
                    // budget shrank since). Only no memory fails the load.
                    if (!cache.restore_account(a, std::optional<AccountRow>{*decoded})) continue;
                } else {
                    if (!cache.restore_account(a, std::nullopt)) continue;
                }
            } catch (...) {
                corrupt = true;  // no memory for the entry: the load fails, the cache goes back to cold below
                break;
            }
        } else if (kind == 1) {
            p = take(20 + 32 + 1 + 2);
            if (p == nullptr) break;
            const size_t vlen = get_le16(rec.data() + 54);
            if (vlen != 0 && vlen != 32) {
                corrupt = true;
                break;
            }
            if (vlen > 0) {
                p = take(32);
                if (p == nullptr) break;
            }
            crc = crc32_update(crc, rec.data(), rec.size());
            evmc::address a{};
            std::memcpy(a.bytes, rec.data() + 1, sizeof a.bytes);
            evmc::bytes32 slot{};
            std::memcpy(slot.bytes, rec.data() + 21, 32);
            const bool present = rec[53] != 0;
            try {
                if (present) {
                    evmc::bytes32 value{};
                    std::memcpy(value.bytes, rec.data() + 56, 32);
                    if (!cache.restore_slot(a, slot, std::optional<evmc::bytes32>{value})) continue;
                } else {
                    if (!cache.restore_slot(a, slot, std::nullopt)) continue;
                }
            } catch (...) {
                corrupt = true;
                break;
            }
        } else if (kind == 2) {
            p = take(32 + 2);
            if (p == nullptr) break;
            const size_t clen = get_le16(rec.data() + 33);
            if (clen >= kFlatMaxCode) {
                corrupt = true;
                break;
            }
            if (clen > 0) {
                p = take(clen);
                if (p == nullptr) break;
            }
            crc = crc32_update(crc, rec.data(), rec.size());
            evmc::bytes32 hash{};
            std::memcpy(hash.bytes, rec.data() + 1, 32);
            try {
                if (!cache.restore_code(hash, ByteView{rec.data() + 35, clen})) continue;
            } catch (...) {
                corrupt = true;
                break;
            }
        } else {
            corrupt = true;
            break;
        }
    }
    if (!corrupt && (payload_left != 0 || pos != filled)) corrupt = true;
    if (!corrupt) {
        struct stat st{};
        corrupt = ::fstat(fd.fd, &st) != 0 || st.st_size < 0 ||
                  static_cast<uint64_t>(st.st_size) < kHeaderSize ||
                  static_cast<uint64_t>(st.st_size) - kHeaderSize != hdr.payload_bytes;
    }
    if (!corrupt && (crc ^ 0xFFFFFFFFu) != hdr.payload_crc) corrupt = true;
    if (corrupt) {
        // A load that failed part-way must not leave half of itself behind:
        // back to the tagged-empty state a cold start has. Nothing can have
        // read the cache yet (this runs at startup, before the engine is up).
        cache.invalidate();
        cache.bind(head_number, head_hash);
        rep.why = "damaged (a record, the size or the checksum is wrong)";
        rep.entries = 0;
        return rep;
    }
    rep.ok = true;
    rep.entries = cache.entries();
    rep.bytes = static_cast<size_t>(hdr.payload_bytes);
    rep.ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return rep;
}

//! A flat dump's key, whatever head it was taken at: the warm refill re-reads the value.
struct FlatKeyRow {
    uint8_t kind{0};      //!< 0 account, 1 slot, 2 code: the dump's record kinds
    evmc::address addr{};
    evmc::bytes32 word{};  //!< slot: the slot; code: the hash
};

//! What a flat dump's header says (flat_dump_header / read_flat_keys): the one dump in the dir
//! (dump_flat keeps one), its head, its key count. `ok` false: no dump, or a header this code did
//! not write, with `why` for the log line.
struct FlatKeys {
    bool ok{false};
    std::filesystem::path file;
    uint64_t head{0};
    evmc::bytes32 head_hash{};
    evmc::bytes32 state_root{};
    uint64_t count{0};
    uint64_t payload_bytes{0};
    uint32_t payload_crc{0};
    bool truncated{false};  //!< read_flat_keys stopped at max_rows: a prefix, its checksum not read
    std::string why;
};

//! The flat dump in `dir` and its header only: a few hundred bytes, so a caller can compare its
//! head with the store's before paying for a walk of the file.
inline FlatKeys flat_dump_header(const std::filesystem::path& dir) {
    FlatKeys rep;
    try {
        bool found = false;
        uint64_t best = 0;
        std::error_code ec;
        std::filesystem::directory_iterator it{dir, ec};
        if (ec) {
            rep.why = "no dump dir";
            return rep;
        }
        for (const auto& e : it) {
            const std::string name = e.path().filename().string();
            if (!flat_ours(name) || name.size() < 10 || name.compare(name.size() - 4, 4, ".dat") != 0) continue;
            uint64_t h = 0;
            bool digits = true;
            for (size_t i = 5; i + 4 < name.size(); ++i) {  // "flat-" then the head, then ".dat"
                const char c = name[i];
                if (c < '0' || c > '9') {
                    digits = false;
                    break;
                }
                h = h * 10 + static_cast<uint64_t>(c - '0');
            }
            if (!digits) continue;
            if (!found || h > best) {
                found = true;
                best = h;
                rep.head = h;
                rep.file = e.path();
            }
        }
        if (!found) {
            rep.why = "no flat dump";
            return rep;
        }
        const Fd fd{::open(rep.file.c_str(), O_RDONLY | O_CLOEXEC)};
        if (fd.fd < 0) {
            rep.why = "cannot open " + rep.file.string();
            return rep;
        }
        uint8_t h[kHeaderSize];
        if (int err = read_exact(fd.fd, h, kHeaderSize); err != 0) {
            rep.why = std::string{"cannot read the header: "} + std::strerror(err);
            return rep;
        }
        if (std::memcmp(h, kFlatMagic, sizeof kFlatMagic) != 0 || get_le16(h + 8) != kVersion ||
            get_le32(h + 12) != kHeaderSize || get_le32(h + kHeaderCrcAt) != crc32(h, kHeaderCrcAt)) {
            rep.why = "not a flat dump this code wrote";
            return rep;
        }
        rep.count = get_le64(h + 16);
        rep.head = get_le64(h + 24);
        std::memcpy(rep.head_hash.bytes, h + 32, 32);
        std::memcpy(rep.state_root.bytes, h + 64, 32);
        rep.payload_bytes = get_le64(h + 96);
        rep.payload_crc = get_le32(h + 104);
        if (rep.payload_bytes / kFlatMinRecord < rep.count) {
            rep.why = "the count cannot fit the payload it names";
            return rep;
        }
        struct stat st{};
        if (::fstat(fd.fd, &st) != 0 || st.st_size < 0 ||
            static_cast<uint64_t>(st.st_size) < kHeaderSize ||
            static_cast<uint64_t>(st.st_size) - kHeaderSize != rep.payload_bytes) {
            rep.why = "the file is not the size its header names";
            return rep;
        }
        rep.ok = true;
    } catch (...) {
        rep.why = "exception";
    }
    return rep;
}

//! A flat dump's keys, values skipped: the warm refill's tail when the dump's head is not this
//! store's. The file streams through a megabyte of buffer, so the cost is its size, not its
//! values' memory; a damaged record, size or checksum clears `rows` and refuses the file whole.
//! `max_rows`: stop after that many keys and say `truncated` (the checksum cannot be read
//! without walking the rest, so the prefix is validated record by record only).
inline FlatKeys read_flat_keys(const std::filesystem::path& dir, std::vector<FlatKeyRow>& rows,
                                 uint64_t max_rows = SIZE_MAX) {
    rows.clear();
    FlatKeys rep = flat_dump_header(dir);
    if (!rep.ok) return rep;
    try {
        const Fd fd{::open(rep.file.c_str(), O_RDONLY | O_CLOEXEC)};
        if (fd.fd < 0) {
            rep.why = "cannot open " + rep.file.string();
            rep.ok = false;
            return rep;
        }
        uint8_t h[kHeaderSize];
        if (int err = read_exact(fd.fd, h, kHeaderSize); err != 0) {
            rep.why = std::string{"cannot read the header: "} + std::strerror(err);
            rep.ok = false;
            return rep;
        }
        // One record at a time out of a megabyte of reads; a record's bytes are checksummed as
        // they pass, values skipped without a copy.
        std::vector<uint8_t> buf(kIoBuffer);
        size_t pos = 0, filled = 0;
        uint64_t payload_left = rep.payload_bytes;
        uint32_t crc = 0xFFFFFFFFu;
        bool corrupt = false;
        const auto want = [&](size_t n) -> const uint8_t* {
            if (filled - pos < n) {
                std::memmove(buf.data(), buf.data() + pos, filled - pos);
                filled -= pos;
                pos = 0;
                const size_t room = buf.size() - filled;
                const size_t got = static_cast<size_t>(std::min<uint64_t>(room, payload_left));
                if (got > 0) {
                    if (int err = read_exact(fd.fd, buf.data() + filled, got); err != 0) {
                        corrupt = true;
                        return nullptr;
                    }
                    payload_left -= got;
                    filled += got;
                }
                if (filled - pos < n) {
                    corrupt = true;
                    return nullptr;
                }
            }
            const uint8_t* p = buf.data() + pos;
            pos += n;
            return p;
        };
        std::vector<uint8_t> rec;
        rec.reserve(kFlatMaxRecord);
        const auto take = [&](size_t n) -> const uint8_t* {
            const uint8_t* p = want(n);
            if (p != nullptr) rec.insert(rec.end(), p, p + n);
            return p;
        };
        const bool bounded = rep.count > max_rows;
        const uint64_t want_rows = bounded ? max_rows : rep.count;
        rows.reserve(static_cast<size_t>(want_rows));
        for (uint64_t i = 0; !corrupt && i < want_rows; ++i) {
            rec.clear();
            if (take(1) == nullptr) break;
            const uint8_t kind = rec[0];
            if (kind == 0) {
                if (take(20 + 1 + 2) == nullptr) break;
                const size_t rlen = get_le16(rec.data() + 22);
                if (rlen > kAccountRowMaxEncoded) {
                    corrupt = true;
                    break;
                }
                if (rlen > 0 && take(rlen) == nullptr) break;
                crc = crc32_update(crc, rec.data(), rec.size());
                FlatKeyRow k{};
                k.kind = 0;
                std::memcpy(k.addr.bytes, rec.data() + 1, sizeof k.addr.bytes);
                rows.push_back(k);
            } else if (kind == 1) {
                if (take(20 + 32 + 1 + 2) == nullptr) break;
                const size_t vlen = get_le16(rec.data() + 54);
                if (vlen != 0 && vlen != 32) {
                    corrupt = true;
                    break;
                }
                if (vlen > 0 && take(vlen) == nullptr) break;
                crc = crc32_update(crc, rec.data(), rec.size());
                FlatKeyRow k{};
                k.kind = 1;
                std::memcpy(k.addr.bytes, rec.data() + 1, sizeof k.addr.bytes);
                std::memcpy(k.word.bytes, rec.data() + 21, sizeof k.word.bytes);
                rows.push_back(k);
            } else if (kind == 2) {
                if (take(32 + 2) == nullptr) break;
                const size_t clen = get_le16(rec.data() + 33);
                if (clen >= kFlatMaxCode) {
                    corrupt = true;
                    break;
                }
                if (clen > 0 && take(clen) == nullptr) break;
                crc = crc32_update(crc, rec.data(), rec.size());
                FlatKeyRow k{};
                k.kind = 2;
                std::memcpy(k.word.bytes, rec.data() + 1, sizeof k.word.bytes);
                rows.push_back(k);
            } else {
                corrupt = true;
                break;
            }
        }
        if (!bounded && !corrupt && (payload_left != 0 || pos != filled)) corrupt = true;
        if (!bounded && !corrupt && (crc ^ 0xFFFFFFFFu) != rep.payload_crc) corrupt = true;
        if (corrupt) {
            rows.clear();
            rep.why = "damaged (a record, the size or the checksum is wrong)";
            rep.ok = false;
            return rep;
        }
        rep.truncated = bounded;
        rep.count = rows.size();
    } catch (...) {
        rows.clear();
        rep.why = "exception";
        rep.ok = false;
    }
    return rep;
}

}  // namespace zilkworm::host::cache_persist

#endif  // HOST_EXEC
