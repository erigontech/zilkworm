// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "z6s.hpp"

#ifdef HOST_EXEC

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

namespace zilkworm::host::z6s {

// ---------------------------------------------------------------- SHA-256

namespace {

    constexpr uint32_t kK[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

    inline uint32_t rotr(uint32_t x, unsigned n) noexcept { return (x >> n) | (x << (32 - n)); }

}  // namespace

void Sha256::reset() noexcept {
    h_[0] = 0x6a09e667; h_[1] = 0xbb67ae85; h_[2] = 0x3c6ef372; h_[3] = 0xa54ff53a;
    h_[4] = 0x510e527f; h_[5] = 0x9b05688c; h_[6] = 0x1f83d9ab; h_[7] = 0x5be0cd19;
    buf_len_ = 0;
    total_ = 0;
}

void Sha256::block_(const uint8_t* p) noexcept {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t{p[4 * i]} << 24) | (uint32_t{p[4 * i + 1]} << 16) | (uint32_t{p[4 * i + 2]} << 8) |
               uint32_t{p[4 * i + 3]};
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = h + S1 + ch + kK[i] + w[i];
        const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
}

void Sha256::update(const uint8_t* p, size_t n) noexcept {
    total_ += n;
    if (buf_len_ != 0) {
        const size_t take = std::min(n, size_t{64} - buf_len_);
        std::memcpy(buf_ + buf_len_, p, take);
        buf_len_ += take;
        p += take;
        n -= take;
        if (buf_len_ < 64) return;
        block_(buf_);
        buf_len_ = 0;
    }
    while (n >= 64) {
        block_(p);
        p += 64;
        n -= 64;
    }
    if (n != 0) {
        std::memcpy(buf_, p, n);
        buf_len_ = n;
    }
}

void Sha256::finish(uint8_t out[32]) noexcept {
    const uint64_t bits = total_ * 8;
    uint8_t pad[72] = {0x80};
    const size_t pad_len = (buf_len_ < 56) ? (56 - buf_len_) : (120 - buf_len_);
    uint8_t len[8];
    for (int i = 0; i < 8; ++i) len[i] = static_cast<uint8_t>(bits >> (8 * (7 - i)));
    update(pad, pad_len);
    update(len, 8);
    for (int i = 0; i < 8; ++i) {
        out[4 * i] = static_cast<uint8_t>(h_[i] >> 24);
        out[4 * i + 1] = static_cast<uint8_t>(h_[i] >> 16);
        out[4 * i + 2] = static_cast<uint8_t>(h_[i] >> 8);
        out[4 * i + 3] = static_cast<uint8_t>(h_[i]);
    }
}

std::array<uint8_t, 32> Sha256::of(std::span<const uint8_t> data) noexcept {
    Sha256 s;
    s.update(data.data(), data.size());
    std::array<uint8_t, 32> out{};
    s.finish(out.data());
    return out;
}

// ---------------------------------------------------------------- header

namespace {

    void encode_header(const Header& h, uint32_t n_sections, const std::vector<SectionEntry>& entries,
                       uint64_t meta_off, uint32_t meta_len, uint8_t out[kHeaderBytes]) {
        std::memset(out, 0, kHeaderBytes);
        std::memcpy(out, h.magic.data(), 4);
        put_u32_le(kVersion, out + 4);
        put_u32_le(h.flags, out + 8);
        put_u64_le(h.chain_id, out + 12);
        put_u64_le(h.block_number, out + 20);
        put_u64_le(h.from_block, out + 28);
        put_u64_le(h.timestamp, out + 36);
        std::memcpy(out + 44, h.block_hash.bytes, 32);
        std::memcpy(out + 76, h.state_root.bytes, 32);
        put_u64_le(meta_off, out + 108);
        put_u32_le(meta_len, out + 116);
        put_u32_le(n_sections, out + 120);
        uint8_t* e = out + 124;
        for (size_t i = 0; i < entries.size() && i < kMaxSections; ++i, e += kEntryBytes) {
            std::memcpy(e, entries[i].kind.data(), 4);
            put_u64_le(entries[i].off, e + 4);
            put_u64_le(entries[i].len, e + 12);
            put_u64_le(entries[i].count, e + 20);
            std::memcpy(e + 28, entries[i].sha256.data(), 32);
        }
    }

}  // namespace

// ---------------------------------------------------------------- Writer

Writer::~Writer() {
    if (f_ != nullptr) {
        std::fclose(f_);
        if (!closed_) std::filesystem::remove(path_);  // a file that never closed is not a container
    }
}

Result<void> Writer::open(const std::filesystem::path& p, const Header& h) {
    if (f_ != nullptr) return std::unexpected(Error::kDbIo);
    f_ = std::fopen(p.c_str(), "wb");
    if (f_ == nullptr) return std::unexpected(Error::kDbIo);
    path_ = p;
    header_ = h;
    buf_.reserve(kFlush * 2);
    uint8_t hdr[kHeaderBytes];
    encode_header(header_, 0, {}, 0, 0, hdr);
    put(hdr, kHeaderBytes);
    return {};
}

bool Writer::flush_() {
    if (f_ == nullptr || buf_.empty()) return !failed_;
    if (std::fwrite(buf_.data(), 1, buf_.size(), f_) != buf_.size()) failed_ = true;
    buf_.clear();
    return !failed_;
}

bool Writer::write_at_(uint64_t off, const uint8_t* p, size_t n) {
    if (!flush_()) return false;
    if (std::fseek(f_, static_cast<long>(off), SEEK_SET) != 0) return failed_ = true, false;
    if (std::fwrite(p, 1, n, f_) != n) return failed_ = true, false;
    if (std::fseek(f_, static_cast<long>(pos_), SEEK_SET) != 0) return failed_ = true, false;
    return true;
}

bool Writer::pad_to_8_() {
    static constexpr uint8_t zeros[8] = {};
    const size_t pad = static_cast<size_t>((8 - (pos_ % 8)) % 8);
    if (pad != 0) {
        buf_.insert(buf_.end(), zeros, zeros + pad);
        pos_ += pad;
    }
    return true;
}

void Writer::put(const uint8_t* p, size_t n) {
    if (n == 0) return;
    if (in_section_) hash_.update(p, n);
    buf_.insert(buf_.end(), p, p + n);
    pos_ += n;
    if (buf_.size() >= kFlush) flush_();
}

Result<void> Writer::begin_section(std::string_view kind) {
    if (!ok() || in_section_ || kind.size() != 4) return std::unexpected(Error::kDbIo);
    if (entries_.size() >= kMaxSections) return std::unexpected(Error::kDbFull);
    pad_to_8_();
    SectionEntry e{};
    std::memcpy(e.kind.data(), kind.data(), 4);
    e.off = pos_;
    entries_.push_back(e);
    hash_.reset();
    section_start_ = pos_;
    in_section_ = true;
    return {};
}

Result<void> Writer::end_section(uint64_t count) {
    if (!ok() || !in_section_) return std::unexpected(Error::kDbIo);
    SectionEntry& e = entries_.back();
    e.len = pos_ - section_start_;
    e.count = count;
    hash_.finish(e.sha256.data());
    in_section_ = false;
    return {};
}

Result<void> Writer::close(std::string_view metadata) {
    if (!ok() || in_section_) return std::unexpected(Error::kDbIo);
    pad_to_8_();
    const uint64_t meta_off = pos_;
    put(reinterpret_cast<const uint8_t*>(metadata.data()), metadata.size());
    uint8_t hdr[kHeaderBytes];
    encode_header(header_, static_cast<uint32_t>(entries_.size()), entries_, meta_off,
                  static_cast<uint32_t>(metadata.size()), hdr);
    if (!write_at_(0, hdr, kHeaderBytes)) return std::unexpected(Error::kDbIo);
    if (!flush_()) return std::unexpected(Error::kDbIo);
    if (std::fflush(f_) != 0 || ::fsync(::fileno(f_)) != 0) return std::unexpected(Error::kDbIo);
    const bool closed = std::fclose(f_) == 0;
    f_ = nullptr;
    closed_ = closed;
    if (!closed) return std::unexpected(Error::kDbIo);
    return {};
}

// ---------------------------------------------------------------- Reader

Reader::~Reader() {
    if (map_ != nullptr) ::munmap(const_cast<uint8_t*>(map_), size_);
    if (fd_ >= 0) ::close(fd_);
}

Result<void> Reader::open(const std::filesystem::path& p) {
    if (map_ != nullptr || fd_ >= 0) return std::unexpected(Error::kDbIo);
    fd_ = ::open(p.c_str(), O_RDONLY);
    if (fd_ < 0) return std::unexpected(Error::kDbIo);
    struct stat st{};
    if (::fstat(fd_, &st) != 0 || st.st_size < static_cast<off_t>(kHeaderBytes)) {
        return std::unexpected(Error::kBadSnapshot);
    }
    size_ = static_cast<uint64_t>(st.st_size);
    void* m = ::mmap(nullptr, size_, PROT_READ, MAP_SHARED, fd_, 0);
    if (m == MAP_FAILED) return std::unexpected(Error::kDbIo);
    map_ = static_cast<const uint8_t*>(m);
    ::close(fd_);  // the mapping stays valid without it
    fd_ = -1;

    const uint8_t* h = map_;
    std::memcpy(header_.magic.data(), h, 4);
    if (!header_.is_checkpoint() && !header_.is_diff()) return std::unexpected(Error::kBadSnapshot);
    if (get_u32_le(h + 4) != kVersion) return std::unexpected(Error::kBadSnapshot);
    header_.flags = get_u32_le(h + 8);
    header_.chain_id = get_u64_le(h + 12);
    header_.block_number = get_u64_le(h + 20);
    header_.from_block = get_u64_le(h + 28);
    header_.timestamp = get_u64_le(h + 36);
    std::memcpy(header_.block_hash.bytes, h + 44, 32);
    std::memcpy(header_.state_root.bytes, h + 76, 32);
    const uint64_t meta_off = get_u64_le(h + 108);
    const uint32_t meta_len = get_u32_le(h + 116);
    const uint32_t n = get_u32_le(h + 120);
    if (n > kMaxSections) return std::unexpected(Error::kBadSnapshot);
    if (meta_off < kHeaderBytes || meta_off > size_ || meta_len > size_ - meta_off) {
        return std::unexpected(Error::kBadSnapshot);
    }
    meta_.assign(reinterpret_cast<const char*>(map_ + meta_off), meta_len);
    const uint8_t* e = h + 124;
    for (uint32_t i = 0; i < n; ++i, e += kEntryBytes) {
        SectionEntry s{};
        std::memcpy(s.kind.data(), e, 4);
        s.off = get_u64_le(e + 4);
        s.len = get_u64_le(e + 12);
        s.count = get_u64_le(e + 20);
        std::memcpy(s.sha256.data(), e + 28, 32);
        if (s.off < kHeaderBytes || s.off > size_ || s.len > size_ - s.off) {
            return std::unexpected(Error::kBadSnapshot);
        }
        entries_.push_back(s);
    }
    return {};
}

const SectionEntry* Reader::find(std::string_view kind) const noexcept {
    for (const auto& e : entries_) {
        if (e.kind_view() == kind) return &e;
    }
    return nullptr;
}

std::span<const uint8_t> Reader::body(const SectionEntry& e) const noexcept {
    if (map_ == nullptr || e.off > size_ || e.len > size_ - e.off) return {};
    return {map_ + e.off, static_cast<size_t>(e.len)};
}

bool Reader::verify(const SectionEntry& e) const noexcept {
    const auto b = body(e);
    if (b.size() != e.len) return false;
    return Sha256::of(b) == e.sha256;
}

std::optional<std::string> Reader::verify_all() const {
    for (const auto& e : entries_) {
        if (!verify(e)) return std::string{e.kind_view()};
    }
    return std::nullopt;
}

bool Reader::verify_file(const std::array<uint8_t, 32>& whole) const noexcept {
    if (map_ == nullptr) return false;
    Sha256 all;
    std::vector<Sha256> per(entries_.size());
    constexpr uint64_t kStep = 1u << 20;
    for (uint64_t pos = 0; pos < size_; pos += kStep) {
        const uint64_t end = std::min(size_, pos + kStep);
        all.update(map_ + pos, static_cast<size_t>(end - pos));
        for (size_t i = 0; i < entries_.size(); ++i) {
            const uint64_t lo = std::max(pos, entries_[i].off);
            const uint64_t hi = std::min(end, entries_[i].off + entries_[i].len);
            if (lo < hi) per[i].update(map_ + lo, static_cast<size_t>(hi - lo));
        }
    }
    std::array<uint8_t, 32> d{};
    all.finish(d.data());
    bool ok = d == whole;
    for (size_t i = 0; i < entries_.size(); ++i) {
        per[i].finish(d.data());
        if (d != entries_[i].sha256) ok = false;
    }
    return ok;
}

Result<std::array<uint8_t, 32>> sha256_file(const std::filesystem::path& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (f == nullptr) return std::unexpected(Error::kDbIo);
    std::vector<uint8_t> buf(1u << 20);
    Sha256 h;
    for (;;) {
        const size_t got = std::fread(buf.data(), 1, buf.size(), f);
        if (got != 0) h.update(buf.data(), got);
        if (got < buf.size()) break;
    }
    const bool bad = std::ferror(f) != 0;
    std::fclose(f);
    if (bad) return std::unexpected(Error::kDbIo);
    std::array<uint8_t, 32> out{};
    h.finish(out.data());
    return out;
}

// ---------------------------------------------------------------- records

std::optional<std::span<const uint8_t>> RecordCursor::next() noexcept {
    if (pos_ >= body_.size()) return std::nullopt;
    if (body_.size() - pos_ < 4) {
        truncated_ = true;
        return std::nullopt;
    }
    const uint32_t len = get_u32_le(body_.data() + pos_);
    if (body_.size() - pos_ - 4 < len) {
        truncated_ = true;
        return std::nullopt;
    }
    const auto rec = body_.subspan(static_cast<size_t>(pos_ + 4), len);
    pos_ += 4 + len;
    return rec;
}

}  // namespace zilkworm::host::z6s

#endif  // HOST_EXEC
