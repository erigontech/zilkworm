// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --exec-start-cap adapt|random|adapt-ab: the serial pass's release cap from a grid of levels, keyed by the block's
//! header gasUsed. Adapt learns one score per (gas bucket, level) from us.prewarm + us.exec; random draws a level per
//! block; adapt-ab draws per block between adapt's level and the fixed 2000 us control. All timing only: every cap
//! leaves the block's result the same.

#pragma once

#include <array>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <system_error>

#include <zilk_core/node/arm_draw.hpp>

namespace zilkworm::host {

//! --exec-start-cap: fixed (the ms/us cap, today's behaviour), random (a uniform draw from the levels),
//! adapt (a level learned per gas bucket), adapt-ab (per block a draw between adapt's level and the fixed 2000 us).
enum class CapMode : uint8_t { kFixed = 0, kRandom = 1, kAdapt = 2, kAdaptAb = 3 };

namespace cap_adapt_detail {

inline uint32_t crc32(const char* p, size_t n) noexcept {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= static_cast<uint8_t>(p[i]);
        for (unsigned k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

inline void put_u16(std::string& b, uint16_t v) {
    for (unsigned i = 0; i < 2; ++i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

inline void put_u32(std::string& b, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

inline void put_u64(std::string& b, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

inline void put_f64(std::string& b, double v) {
    uint64_t u = 0;
    std::memcpy(&u, &v, sizeof u);
    put_u64(b, u);
}

//! Bounded little-endian reads; every getter leaves `at` alone when it fails.
struct Reader {
    const char* p;
    size_t n;
    size_t at{0};

    bool u16(uint16_t& v) noexcept {
        if (n - at < 2) return false;
        v = static_cast<uint16_t>(static_cast<uint8_t>(p[at]) |
                                   static_cast<uint16_t>(static_cast<uint8_t>(p[at + 1])) << 8);
        at += 2;
        return true;
    }
    bool u32(uint32_t& v) noexcept {
        if (n - at < 4) return false;
        v = 0;
        for (unsigned i = 0; i < 4; ++i) v |= uint32_t{static_cast<uint8_t>(p[at + i])} << (8 * i);
        at += 4;
        return true;
    }
    bool u64(uint64_t& v) noexcept {
        if (n - at < 8) return false;
        v = 0;
        for (unsigned i = 0; i < 8; ++i) v |= uint64_t{static_cast<uint8_t>(p[at + i])} << (8 * i);
        at += 8;
        return true;
    }
    bool f64(double& v) noexcept {
        uint64_t u = 0;
        if (!u64(u)) return false;
        std::memcpy(&v, &u, sizeof v);
        return true;
    }
};

}  // namespace cap_adapt_detail

//! --exec-start-cap adapt: 4 cap levels; 8 log-spaced gas buckets over [8 Mi, 64 Mi) gas, interior cell edges at
//! 10.4/13.5/17.4/22.6/29.3/38.1/49.3 Mi (the design's 23/29/35 bands fall in cells 4/4/5); per bucket and level an
//! EWMA of us.prewarm + us.exec with a 200-block half-life. Bounded (8 x 4 cells), saved beside the --cache-persist
//! files every 100 blocks and at stop, loaded at start (a file that fails its version or sanity check is a fresh
//! start); an unseen bucket starts at 2000 us. It must see one block at a time (BlockPipeline's execute contract).
struct CapAdapt {
    static constexpr unsigned kBuckets = 8;
    static constexpr unsigned kLevels = 4;
    static constexpr uint32_t kLevelUs[kLevels] = {750, 1000, 1500, 2000};
    static constexpr uint64_t kHalfLife = 200;  // blocks
    static constexpr uint64_t kGasLow = 1ull << 23;   // 8 Mi gas, the grid's floor
    static constexpr uint64_t kGasHigh = 1ull << 26;  // 64 Mi gas, the grid's ceiling
    static constexpr uint16_t kTableVersion = 3;      // 2 was v2's state; a v2 table is a fresh start
    static constexpr char kTableMagic[8] = {'Z', '6', 'M', 'C', 'A', 'P', 'T', 'B'};
    static constexpr size_t kHeaderSize = 20;  // magic, version, reserved, payload length, payload crc32
    static constexpr size_t kPayloadSize = kBuckets * kLevels * (8 + 8 + 4);  // ewma, last block, seen

    static uint32_t level_us(unsigned level) noexcept { return kLevelUs[level < kLevels ? level : kLevels - 1]; }

    //! The block's gas bucket (0..7): 8 log-spaced cells over [8 Mi, 64 Mi) gas, clamped outside.
    static unsigned bucket(uint64_t gas) noexcept {
        if (gas <= kGasLow) return 0;
        constexpr double kOctaves = 3.0;  // log2(kGasHigh / kGasLow)
        const unsigned b = static_cast<unsigned>(std::log2(static_cast<double>(gas) / double(kGasLow)) *
                                               double(kBuckets) / kOctaves);
        return b < kBuckets ? b : kBuckets - 1;
    }

    //! The bucket's score for the level; unset until the level was observed.
    std::optional<double> score(unsigned b, unsigned level) const noexcept {
        const Cell& c = cells[b][level];
        if (!c.seen) return std::nullopt;
        return c.ewma;
    }

    //! The level for this block: the lowest score, every tenth coin a neighbour of it (so untried levels get tried);
    //! 2000 us until the bucket has a score.
    unsigned pick(uint64_t coin, unsigned b) const noexcept {
        unsigned best = kLevels - 1;
        bool any = false;
        for (unsigned level = 0; level < kLevels; ++level) {
            if (!cells[b][level].seen) continue;
            if (!any || cells[b][level].ewma < cells[b][best].ewma) best = level;
            any = true;
        }
        if (!any || coin % 10 != 0) return best;
        const bool up = ((coin >> 32) & 1) != 0;
        if (up) return best + 1 < kLevels ? best + 1 : best;
        return best > 0 ? best - 1 : best;
    }

    //! One block's observation of its level: an EWMA whose old score decays by half every kHalfLife blocks.
    void observe(unsigned b, unsigned level, uint64_t score_us, uint64_t number) noexcept {
        Cell& c = cells[b][level];
        const uint64_t delta = number > c.last ? number - c.last : 1;
        const double w = std::exp2(-double(delta) / double(kHalfLife));  // the old score's weight
        c.ewma = c.seen ? c.ewma * w + double(score_us) * (1.0 - w) : double(score_us);
        c.seen = true;
        c.last = number;
    }

    //! Write the table atomically (a .tmp then a rename). False + why on any I/O failure.
    bool save(const std::filesystem::path& file, std::string& why) const {
        std::string p;
        p.reserve(kPayloadSize);
        for (const auto& row : cells) {
            for (const Cell& c : row) {
                cap_adapt_detail::put_f64(p, c.ewma);
                cap_adapt_detail::put_u64(p, c.last);
                cap_adapt_detail::put_u32(p, c.seen ? 1u : 0u);
            }
        }
        std::string head{kTableMagic, sizeof kTableMagic};
        cap_adapt_detail::put_u16(head, kTableVersion);
        cap_adapt_detail::put_u16(head, 0);
        cap_adapt_detail::put_u32(head, static_cast<uint32_t>(p.size()));
        cap_adapt_detail::put_u32(head, cap_adapt_detail::crc32(p.data(), p.size()));
        const std::filesystem::path tmp = file.string() + ".tmp";
        std::FILE* f = std::fopen(tmp.string().c_str(), "wb");
        if (!f) {
            why = std::string{"open: "} + std::strerror(errno);
            return false;
        }
        const bool wrote = std::fwrite(head.data(), 1, head.size(), f) == head.size() &&
                           std::fwrite(p.data(), 1, p.size(), f) == p.size();
        const bool closed = std::fclose(f) == 0;
        if (!wrote || !closed) {
            why = std::string{"write: "} + std::strerror(errno);
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            return false;
        }
        std::error_code ec;
        std::filesystem::rename(tmp, file, ec);
        if (ec) {
            why = "rename: " + ec.message();
            std::filesystem::remove(tmp, ec);
            return false;
        }
        return true;
    }

    //! Loads a table saved by save(); on any mismatch *this is left fresh. A missing file is quiet (why stays empty).
    bool load(const std::filesystem::path& file, std::string& why) {
        std::error_code ec;
        const auto size = std::filesystem::file_size(file, ec);
        if (ec) {
            if (ec == std::errc::no_such_file_or_directory) return false;
            why = "file_size: " + ec.message();
            return false;
        }
        if (size < kHeaderSize) {
            *this = CapAdapt{};
            why = "size";
            return false;
        }
        std::FILE* f = std::fopen(file.string().c_str(), "rb");
        if (!f) {
            why = std::string{"open: "} + std::strerror(errno);
            return false;
        }
        std::string buf(kHeaderSize + kPayloadSize, '\0');
        // The header first: the version says whether the payload is ours to parse.
        const bool read_head = std::fread(buf.data(), 1, kHeaderSize, f) == kHeaderSize;
        const bool magic_ok = read_head && std::memcmp(buf.data(), kTableMagic, sizeof kTableMagic) == 0;
        uint16_t version = 0, reserved = 0;
        uint32_t len = 0, crc = 0;
        bool head_ok = magic_ok;
        if (head_ok) {
            cap_adapt_detail::Reader head{buf.data(), kHeaderSize};
            head.at = sizeof kTableMagic;
            head_ok = head.u16(version) && head.u16(reserved) && head.u32(len) && head.u32(crc);
        }
        bool read_payload = false;
        if (head_ok && version == kTableVersion && size == kHeaderSize + kPayloadSize && len == kPayloadSize) {
            read_payload = std::fread(buf.data() + kHeaderSize, 1, kPayloadSize, f) == kPayloadSize;
        }
        std::fclose(f);
        if (!head_ok) {
            *this = CapAdapt{};
            why = !read_head ? "short read" : !magic_ok ? "magic" : "header";
            return false;
        }
        if (version != kTableVersion) {
            *this = CapAdapt{};
            why = "version";
            return false;
        }
        if (size != kHeaderSize + kPayloadSize || len != kPayloadSize) {
            *this = CapAdapt{};
            why = "length";
            return false;
        }
        if (!read_payload) {
            *this = CapAdapt{};
            why = "short read";
            return false;
        }
        const char* payload = buf.data() + kHeaderSize;
        if (crc != cap_adapt_detail::crc32(payload, len)) {
            *this = CapAdapt{};
            why = "checksum";
            return false;
        }
        CapAdapt t;
        cap_adapt_detail::Reader r{payload, kPayloadSize};
        bool ok = true;
        for (size_t b = 0; ok && b < kBuckets; ++b) {
            for (size_t l = 0; ok && l < kLevels; ++l) {
                Cell& c = t.cells[b][l];
                uint32_t seen = 0;
                ok = r.f64(c.ewma) && r.u64(c.last) && r.u32(seen) && seen <= 1 && std::isfinite(c.ewma) &&
                     c.ewma >= 0.0 && c.ewma <= 1e9 && c.last < (1ull << 48);
                c.seen = seen != 0;
            }
        }
        if (!ok || r.at != kPayloadSize) {
            *this = CapAdapt{};
            why = "sanity";
            return false;
        }
        *this = t;
        return true;
    }

  private:
    struct Cell {
        double ewma{0};
        uint64_t last{0};
        bool seen{false};
    };
    std::array<std::array<Cell, kLevels>, kBuckets> cells{};
};

//! The cap fields a random/adapt/adapt-ab run leaves on the VALID line. us set: the block ran a grid level
//! (level is its index), adapt-ab's fixed arm included (the 2000 us control is level kLevels - 1).
struct ExecCapChoice {
    bool drew{false};
    std::optional<uint32_t> us;
    uint8_t arm{0};  // 1 random, 2 adapt (adapt-ab's adapt arm), 0 adapt-ab's fixed arm
    uint8_t level{0}, bucket{0};
};

//! The block's cap under --exec-start-cap random|adapt|adapt-ab; drew false under fixed (the ms/us path decides).
//! adapt-ab's fixed arm is the fixed 2000 us control, drawn per block; the learning table sees adapt-arm blocks alone,
//! so its scores are always for a grid level.
inline ExecCapChoice exec_cap_choice(CapMode mode, const CapAdapt& adapt, uint64_t number, uint64_t gas) noexcept {
    ExecCapChoice ch;
    if (mode == CapMode::kFixed) return ch;
    ch.drew = true;
    ch.bucket = static_cast<uint8_t>(CapAdapt::bucket(gas));
    switch (mode) {
        case CapMode::kRandom:
            ch.arm = 1;
            ch.level = static_cast<uint8_t>(exec_start_cap_arm(number, CapAdapt::kLevels));
            break;
        case CapMode::kAdapt:
            ch.arm = 2;
            ch.level = static_cast<uint8_t>(adapt.pick(cap_adapt_coin(number), ch.bucket));
            break;
        case CapMode::kAdaptAb:
            if (!cap_adapt_ab_arm(number)) {  // arm 0: the fixed 2000 us control
                ch.level = static_cast<uint8_t>(CapAdapt::kLevels - 1);
                ch.us = CapAdapt::kLevelUs[CapAdapt::kLevels - 1];
                return ch;
            }
            ch.arm = 2;
            ch.level = static_cast<uint8_t>(adapt.pick(cap_adapt_coin(number), ch.bucket));
            break;
        default:
            return ch;
    }
    ch.us = CapAdapt::level_us(ch.level);
    return ch;
}

}  // namespace zilkworm::host
