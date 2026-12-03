// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

// --hot-warm page accounting: which leaf pages of the state map the hot warmer
// read, and which of those block execution read afterwards (HostDb::get_storage).
// Two bitmaps over the map's 4 KiB pages; the warmer reports and prunes from them.

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

namespace zilkworm::host {

class PageTrack {
  public:
    static constexpr size_t kPage = 4096;
    static constexpr size_t kMaxPages = size_t{1} << 28;  // 1 TiB of map: 32 MiB per bitmap

    PageTrack(uintptr_t base, size_t len)
        : base_(base), pages_(std::min(len / kPage, kMaxPages)),
          warm_(new std::atomic<uint64_t>[(pages_ + 63) / 64]()),
          touch_(new std::atomic<uint64_t>[(pages_ + 63) / 64]()) {}

    //! The largest mapping of a file whose name ends in `suffix` (/proc/self/maps); null: none.
    static std::unique_ptr<PageTrack> for_map(const char* suffix) {
        FILE* f = std::fopen("/proc/self/maps", "r");
        if (f == nullptr) return nullptr;
        char line[4096];
        uintptr_t best_lo = 0, best_hi = 0, run_lo = 0, run_hi = 0;
        const size_t sl = std::strlen(suffix);
        while (std::fgets(line, sizeof line, f) != nullptr) {
            size_t n = std::strlen(line);
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == ' ')) line[--n] = 0;
            if (n < sl || std::strcmp(line + n - sl, suffix) != 0) continue;
            unsigned long lo = 0, hi = 0;
            if (std::sscanf(line, "%lx-%lx", &lo, &hi) != 2) continue;
            // the kernel splits one map at EOF into two lines: join contiguous lines of the file
            if (lo == run_hi) run_hi = hi;
            else run_lo = lo, run_hi = hi;
            if (run_hi - run_lo > best_hi - best_lo) best_lo = run_lo, best_hi = run_hi;
        }
        std::fclose(f);
        if (best_hi == best_lo) return nullptr;
        return std::make_unique<PageTrack>(best_lo, best_hi - best_lo);
    }

    bool covers(const void* p) const noexcept {
        const auto a = reinterpret_cast<uintptr_t>(p);
        return a >= base_ && (a - base_) / kPage < pages_;
    }
    uint32_t page_of(const void* p) const noexcept {
        return static_cast<uint32_t>((reinterpret_cast<uintptr_t>(p) - base_) / kPage);
    }
    void* addr_of(uint32_t pg) const noexcept { return reinterpret_cast<void*>(base_ + uintptr_t{pg} * kPage); }
    size_t pages() const noexcept { return pages_; }

    //! The warmer read page `pg` (pg < pages()); touched bits accumulate from the first warm.
    void warmed(uint32_t pg) noexcept { set(warm_.get(), pg); }
    //! Execution read the row at `p`: counted only on a warmed page.
    void touched(const void* p) noexcept {
        if (!covers(p)) return;
        const uint32_t pg = page_of(p);
        if (test(warm_.get(), pg) && !test(touch_.get(), pg)) set(touch_.get(), pg);
    }
    bool was_touched(uint32_t pg) const noexcept { return test(touch_.get(), pg); }

  private:
    static uint64_t bit(uint32_t pg) noexcept { return uint64_t{1} << (pg % 64); }
    static bool test(const std::atomic<uint64_t>* m, uint32_t pg) noexcept {
        return (m[pg / 64].load(std::memory_order_relaxed) & bit(pg)) != 0;
    }
    static void set(std::atomic<uint64_t>* m, uint32_t pg) noexcept {
        m[pg / 64].fetch_or(bit(pg), std::memory_order_relaxed);
    }

    const uintptr_t base_;
    const size_t pages_;
    std::unique_ptr<std::atomic<uint64_t>[]> warm_, touch_;
};

//! Process-wide hook HostDb::get_storage calls (null: --hot-warm off, one relaxed load).
inline std::atomic<PageTrack*> g_page_track{nullptr};
inline void page_touch(const void* p) noexcept {
    if (PageTrack* t = g_page_track.load(std::memory_order_relaxed)) t->touched(p);
}

}  // namespace zilkworm::host
