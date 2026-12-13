// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --exec-start-cap adapt|random|adapt-ab: the serial pass's release cap from a grid of levels, keyed by the block's
//! header gasUsed. Adapt learns one score per (gas bucket, level) from us.prewarm + us.exec; random draws a level per
//! block; adapt-ab draws per block between adapt's level and the fixed 2000 us control. All timing only: every cap
//! leaves the block's result the same.

#pragma once

#include <algorithm>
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

//! --exec-start-cap: fixed (the ms/us/choices cap, today's behaviour), random (a uniform draw from the levels),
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

//! --exec-start-cap adapt: 4 gas buckets whose interior edges are the running quartiles of the last 1000 blocks'
//! header gas, 5 levels 500/750/1000/1500/2000 us. A cell's score is the mean of its last 40 blocks' (us.prewarm
//! + us.exec - the bucket's mean), so a bucket's expensive mix does not favour the level that happened to run it.
//! The pick is the best score, every fourth coin (until both neighbours of the best hold 15 samples, then every
//! tenth) a neighbour of it. 2000 us (today's default) until a bucket has a score. Bounded (4 x 5 cells), one
//! block at a time (BlockPipeline's execute contract); saved beside the --cache-persist files every 100 blocks
//! and at stop, loaded at start, and a file that fails its version or sanity check is a fresh start.
struct CapAdapt {
    static constexpr unsigned kBuckets = 4;
    static constexpr unsigned kLevels = 5;
    static constexpr uint32_t kLevelUs[kLevels] = {500, 750, 1000, 1500, 2000};
    static constexpr unsigned kScoreWindow = 40;   // a score is the mean of the cell's last 40 blocks
    static constexpr unsigned kGasWindow = 1000;   // quartile edges over the last 1000 blocks' header gas
    static constexpr uint64_t kNeighbours = 15;    // samples each neighbour of the best needs before the 10% rate
    static constexpr uint32_t kExplorePct = 25;    // % while a neighbour of the best is short of samples
    static constexpr uint32_t kExploreSettledPct = 10;
    static constexpr uint64_t kMeanHalfLife = 200;  // the bucket mean's half-life, in blocks
    static constexpr uint16_t kTableVersion = 2;
    static constexpr char kTableMagic[8] = {'Z', '6', 'M', 'C', 'A', 'P', 'T', 'B'};
    static constexpr size_t kHeaderSize = 20;  // magic, version, reserved, payload length, payload crc32
    static constexpr size_t kPayloadSize = 8 + kGasWindow * 8 + kBuckets * (8 + 8 + 4) +
                                            kBuckets * kLevels * (8 + 4 + 4 + kScoreWindow * 8);

    static uint32_t level_us(unsigned level) noexcept { return kLevelUs[level < kLevels ? level : kLevels - 1]; }

    //! Feed one block's header gas into the quartile window: the oldest value leaves at 1000, the new one goes into
    //! the sorted copy (two memmoves of 8 KB), so the edges are the window's exact quartiles on every block. Every
    //! block of an adapt/adapt-ab run feeds it, both of adapt-ab's arms.
    void feed_gas(uint64_t gas) noexcept {
        size_t have = gas_count_;
        if (have == kGasWindow) {
            const uint64_t old = gas_ring_[gas_pos_];
            const auto it = std::lower_bound(sorted_.begin(), sorted_.begin() + have, old);
            std::copy(it + 1, sorted_.begin() + have, it);
            --have;
        }
        gas_ring_[gas_pos_] = gas;
        gas_pos_ = (gas_pos_ + 1) % kGasWindow;
        const auto at = std::lower_bound(sorted_.begin(), sorted_.begin() + have, gas);
        std::copy_backward(at, sorted_.begin() + have, sorted_.begin() + have + 1);
        *at = gas;
        gas_count_ = static_cast<uint32_t>(have + 1);
        set_edges();
    }

    //! The block's gas bucket (0..kBuckets-1): how many quartile edges sit below its gas.
    unsigned bucket(uint64_t gas) const noexcept {
        unsigned b = 0;
        for (const uint64_t e : edges_) b += e < gas;
        return b;
    }

    //! The bucket's score for the level; unset until the level has a block.
    std::optional<double> score(unsigned b, unsigned level) const noexcept {
        const Cell& c = cells_[b][level];
        if (c.n == 0) return std::nullopt;
        return window_mean(c);
    }

    //! The blocks the (bucket, level) cell has seen since the start (the explore rule's count).
    uint64_t samples(unsigned b, unsigned level) const noexcept { return cells_[b][level].samples; }

    //! The level for this block: the lowest score; every explore coin a neighbour of it -- the short side while
    //! one is short of kNeighbours samples, else either by the coin's bit 32. 2000 us until the bucket has a score.
    unsigned pick(uint64_t coin, unsigned b) const noexcept {
        unsigned best = kLevels - 1;
        bool any = false;
        for (unsigned level = 0; level < kLevels; ++level) {
            const Cell& c = cells_[b][level];
            if (c.n == 0) continue;
            if (!any || window_mean(c) < window_mean(cells_[b][best])) best = level;
            any = true;
        }
        if (!any) return best;
        const bool low_short = best > 0 && cells_[b][best - 1].samples < kNeighbours;
        const bool high_short = best + 1 < kLevels && cells_[b][best + 1].samples < kNeighbours;
        const uint32_t pct = (low_short || high_short) ? kExplorePct : kExploreSettledPct;
        if (coin % 100 >= pct) return best;
        bool up;
        if (low_short != high_short) {
            up = high_short;
        } else if (low_short) {
            const uint64_t low_n = cells_[b][best - 1].samples;
            const uint64_t high_n = cells_[b][best + 1].samples;
            up = high_n < low_n || (high_n == low_n && ((coin >> 32) & 1) != 0);
        } else {
            up = ((coin >> 32) & 1) != 0;
        }
        if (up) return best + 1 < kLevels ? best + 1 : best;
        return best > 0 ? best - 1 : best;
    }

    //! One block's observation of its level: the residual of us.prewarm + us.exec against the bucket's mean before
    //! the block, into that cell's last-40 window.
    void observe(unsigned b, unsigned level, uint64_t score_us, uint64_t number) noexcept {
        Mean& m = means_[b];
        const int64_t residual = m.seen ? int64_t(score_us) - static_cast<int64_t>(std::llround(m.ewma)) : 0;
        const uint64_t delta = number > m.last ? number - m.last : 1;
        const double w = std::exp2(-double(delta) / double(kMeanHalfLife));
        m.ewma = m.seen ? m.ewma * w + double(score_us) * (1.0 - w) : double(score_us);
        m.last = number;
        m.seen = true;
        Cell& c = cells_[b][level];
        push(c.window, c.n, c.pos, residual);
        ++c.samples;
    }

    //! Write the table atomically (a .tmp then a rename). False + why on any I/O failure.
    bool save(const std::filesystem::path& file, std::string& why) const {
        std::string p;
        p.reserve(kPayloadSize);
        cap_adapt_detail::put_u32(p, gas_count_);
        cap_adapt_detail::put_u32(p, gas_pos_);
        for (const uint64_t g : gas_ring_) cap_adapt_detail::put_u64(p, g);
        for (const Mean& m : means_) {
            cap_adapt_detail::put_f64(p, m.ewma);
            cap_adapt_detail::put_u64(p, m.last);
            cap_adapt_detail::put_u32(p, m.seen ? 1u : 0u);
        }
        for (const auto& row : cells_) {
            for (const Cell& c : row) {
                cap_adapt_detail::put_u64(p, c.samples);
                cap_adapt_detail::put_u32(p, c.n);
                cap_adapt_detail::put_u32(p, c.pos);
                for (const int64_t r : c.window) cap_adapt_detail::put_u64(p, static_cast<uint64_t>(r));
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
        if (size != kHeaderSize + kPayloadSize) {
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
        const bool read = std::fread(buf.data(), 1, buf.size(), f) == buf.size();
        std::fclose(f);
        if (!read) {
            *this = CapAdapt{};
            why = "short read";
            return false;
        }
        if (std::memcmp(buf.data(), kTableMagic, sizeof kTableMagic) != 0) {
            *this = CapAdapt{};
            why = "magic";
            return false;
        }
        cap_adapt_detail::Reader head{buf.data(), kHeaderSize};
        head.at = sizeof kTableMagic;
        uint16_t version = 0, reserved = 0;
        uint32_t len = 0, crc = 0;
        if (!head.u16(version) || !head.u16(reserved) || !head.u32(len) || !head.u32(crc)) {
            *this = CapAdapt{};
            why = "header";
            return false;
        }
        const char* payload = buf.data() + kHeaderSize;
        if (version != kTableVersion || len != kPayloadSize || crc != cap_adapt_detail::crc32(payload, len)) {
            *this = CapAdapt{};
            why = version != kTableVersion ? "version" : len != kPayloadSize ? "length" : "checksum";
            return false;
        }
        CapAdapt t;
        cap_adapt_detail::Reader r{payload, kPayloadSize};
        bool ok = r.u32(t.gas_count_) && r.u32(t.gas_pos_) && t.gas_count_ <= kGasWindow &&
                  t.gas_pos_ < kGasWindow && (t.gas_count_ == kGasWindow || t.gas_pos_ == t.gas_count_);
        for (size_t i = 0; ok && i < kGasWindow; ++i) ok = r.u64(t.gas_ring_[i]);
        for (size_t b = 0; ok && b < kBuckets; ++b) {
            Mean& m = t.means_[b];
            uint32_t seen = 0;
            ok = r.f64(m.ewma) && r.u64(m.last) && r.u32(seen) && seen <= 1 && std::isfinite(m.ewma) &&
                 m.ewma >= 0.0 && m.ewma <= 1e9 && m.last < (1ull << 48);
            m.seen = seen != 0;
        }
        for (size_t b = 0; ok && b < kBuckets; ++b) {
            for (size_t l = 0; ok && l < kLevels; ++l) {
                Cell& c = t.cells_[b][l];
                ok = r.u64(c.samples) && r.u32(c.n) && r.u32(c.pos) && c.n <= kScoreWindow &&
                     c.pos == c.n % kScoreWindow && c.samples >= c.n && c.samples < (1ull << 48);
                for (size_t i = 0; ok && i < kScoreWindow; ++i) {
                    uint64_t u = 0;
                    ok = r.u64(u);
                    const int64_t v = static_cast<int64_t>(u);
                    ok = ok && v > -1'000'000'000 && v < 1'000'000'000;
                    c.window[i] = v;
                }
            }
        }
        if (!ok || r.at != kPayloadSize) {
            *this = CapAdapt{};
            why = "sanity";
            return false;
        }
        std::copy_n(t.gas_ring_.begin(), t.gas_count_, t.sorted_.begin());
        std::sort(t.sorted_.begin(), t.sorted_.begin() + t.gas_count_);
        t.set_edges();
        *this = t;
        return true;
    }

  private:
    struct Cell {
        std::array<int64_t, kScoreWindow> window{};
        uint32_t n{0};   // the window's fill
        uint32_t pos{0};  // == n % kScoreWindow
        uint64_t samples{0};  // blocks since the start, for the explore rule
    };
    struct Mean {
        double ewma{0};
        uint64_t last{0};
        bool seen{false};
    };

    static double window_mean(const Cell& c) noexcept {
        int64_t sum = 0;
        for (uint32_t i = 0; i < c.n; ++i) sum += c.window[i];
        return c.n ? double(sum) / double(c.n) : 0.0;
    }

    static void push(std::array<int64_t, kScoreWindow>& w, uint32_t& n, uint32_t& pos, int64_t x) noexcept {
        w[pos] = x;
        pos = (pos + 1) % kScoreWindow;
        if (n < kScoreWindow) ++n;
    }

    //! The three interior quartiles of the gas window; all equal to the one value when the window holds one.
    void set_edges() noexcept {
        const size_t n = gas_count_;
        for (unsigned i = 0; i < kBuckets - 1; ++i) {
            const size_t at = (size_t(i + 1) * n) / kBuckets;
            edges_[i] = n ? sorted_[at < n ? at : n - 1] : 0;
        }
    }

    std::array<uint64_t, kGasWindow> gas_ring_{};
    std::array<uint64_t, kGasWindow> sorted_{};   // the ring's values, sorted: the quartiles and their O(n) upkeep
    uint32_t gas_count_{0};
    uint32_t gas_pos_{0};
    std::array<uint64_t, kBuckets - 1> edges_{};
    std::array<std::array<Cell, kLevels>, kBuckets> cells_{};
    std::array<Mean, kBuckets> means_{};
};

//! The cap fields a random/adapt/adapt-ab run leaves on the VALID line. us set: the block ran a grid level
//! (level is its index); us unset: adapt-ab's fixed arm only when its cap was not a grid level.
struct ExecCapChoice {
    bool drew{false};
    std::optional<uint32_t> us;
    uint8_t arm{0};  // 1 random, 2 adapt (adapt-ab's adapt arm), 0 adapt-ab's fixed arm
    uint8_t level{0}, bucket{0};
};

//! The block's cap under --exec-start-cap random|adapt|adapt-ab; drew false under fixed (the ms/us/choices path decides).
//! adapt-ab's fixed arm is the fixed 2000 us control: the learning table sees adapt-arm blocks alone, so its scores are
//! always for a grid level (the control cap is 2000 for every block, not any ms/us value).
inline ExecCapChoice exec_cap_choice(CapMode mode, CapAdapt& adapt, uint64_t number, uint64_t gas) noexcept {
    ExecCapChoice ch;
    if (mode == CapMode::kFixed) return ch;
    ch.drew = true;
    adapt.feed_gas(gas);  // the quartile edges see every block of an adapt run, both adapt-ab arms
    ch.bucket = static_cast<uint8_t>(adapt.bucket(gas));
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
