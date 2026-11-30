// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// memory_budget.hpp is the design and the rule; this file is the readers
// (meminfo, the cgroup limit, the process's RssAnon, the memory PSI) and the
// rate-limited cache the catch-up reads through.

#include "memory_budget.hpp"

#ifdef HOST_EXEC

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>

#include <algorithm>

namespace zilkworm::host {

namespace {

//! The rules' value of a field that could not be read: total 0, rss 0, psi 0.

bool read_file(const std::string& path, std::string& out) {
    std::FILE* f = std::fopen(path.c_str(), "r");
    if (f == nullptr) return false;
    char buf[4096];
    out.clear();
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    const bool ok = std::ferror(f) == 0;
    std::fclose(f);
    return ok;
}

//! "MemTotal:       197301880 kB" / "VmRSS:\t  2760396 kB": the number of the
//! line that starts with `key`, in bytes (the kernel's unit is kB). 0 if the
//! key is not there.
uint64_t parse_kb(const std::string& content, const char* key) {
    const size_t klen = std::strlen(key);
    size_t pos = 0;
    while ((pos = content.find(key, pos)) != std::string::npos) {
        // A line START, so "SwapTotal" does not answer for "Total".
        if (pos == 0 || content[pos - 1] == '\n') {
            size_t i = content.find(':', pos);
            if (i != std::string::npos && i - pos <= klen + 8) {
                ++i;
                while (i < content.size() && (content[i] == ' ' || content[i] == '\t')) ++i;
                uint64_t v = 0;
                int read = 0;
                while (i < content.size() && content[i] >= '0' && content[i] <= '9') {
                    v = v * 10 + static_cast<uint64_t>(content[i] - '0');
                    ++i;
                    ++read;
                }
                if (read > 0) return v * 1024;
            }
        }
        pos += klen;
    }
    return 0;
}

//! The cgroup memory limit that applies to this process, 0 when none does.
//! cgroup v2 (unified): /proc/self/cgroup says "0::<path>" and the limit is
//! <root>/sys/fs/cgroup<path>/memory.max ("max" = none). cgroup v1: a line
//! whose controller list has "memory", limit at
//! <root>/sys/fs/cgroup/memory<path>/memory.limit_in_bytes (a huge value =
//! none).
uint64_t cgroup_limit(const std::string& root) {
    std::string content;
    if (!read_file(root + "/proc/self/cgroup", content)) return 0;
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t eol = content.find('\n', pos);
        const std::string line =
            content.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        pos = eol == std::string::npos ? content.size() : eol + 1;
        const size_t c1 = line.find(':');
        if (c1 == std::string::npos) continue;
        const size_t c2 = line.find(':', c1 + 1);
        if (c2 == std::string::npos) continue;
        const std::string path = line.substr(c2 + 1);
        if (path.empty()) continue;
        if (line.compare(0, 3, "0::") == 0) {
            // v2 unified.
            std::string max_content;
            if (read_file(root + "/sys/fs/cgroup" + path + "/memory.max", max_content)) {
                if (max_content.compare(0, 3, "max") != 0) {
                    const uint64_t v = std::strtoull(max_content.c_str(), nullptr, 10);
                    if (v >= (1ull << 20)) return v;  // below 1 MiB is not a limit anyone set on purpose
                }
            }
        } else {
            // v1: the middle field is the controller list.
            const std::string controllers = line.substr(c1 + 1, c2 - c1 - 1);
            size_t b = 0;
            bool is_memory = false;
            while (b <= controllers.size()) {
                const size_t comma = controllers.find(',', b);
                const std::string one = controllers.substr(
                    b, comma == std::string::npos ? std::string::npos : comma - b);
                if (one == "memory") {
                    is_memory = true;
                    break;
                }
                if (comma == std::string::npos) break;
                b = comma + 1;
            }
            if (is_memory) {
                std::string lim_content;
                if (read_file(root + "/sys/fs/cgroup/memory" + path + "/memory.limit_in_bytes",
                              lim_content)) {
                    const uint64_t v = std::strtoull(lim_content.c_str(), nullptr, 10);
                    if (v < (1ull << 60)) return v;  // the kernel's "unlimited" is near 2^63
                }
            }
        }
    }
    return 0;
}

//! /proc/pressure/memory's first line: "some avg10=0.00 avg60=... total=...".
//! The avg10 as hundredths of a percent (0.00 -> 0, 1.00 -> 100). 0 when PSI
//! is not there (kernel without it, or psi=0).
uint32_t psi_some10(const std::string& content) {
    const size_t p = content.find("avg10=");
    if (p == std::string::npos) return 0;
    const char* s = content.c_str() + p + 6;
    char* end = nullptr;
    const double v = std::strtod(s, &end);
    if (end == s || v < 0) return 0;
    const double hundredths = v * 100.0 + 0.5;
    if (hundredths >= 4294967295.0) return 4294967295u;
    return static_cast<uint32_t>(hundredths);
}

}  // namespace

size_t auto_mem_budget(const MemSample& s) {
    int64_t b = static_cast<int64_t>(s.total / kAutoMemFrac) - static_cast<int64_t>(s.rss) -
                static_cast<int64_t>(kAutoMemReserve);
    // The kernel reports tasks stalled on memory: the machine is short right
    // now, whatever the static rule says -- land at the floor until it passes.
    // This is the SAMPLE rule; the catch-up reads it through MemoryBudget,
    // which adds the hysteresis (kAutoMemPressureSamples hot samples in a
    // row, then a walk down by halves) -- one hot sample, or a flicker, does
    // not move the bound there.
    if (s.psi_some10 >= kAutoMemPressure) b = static_cast<int64_t>(kAutoMemMin);
    if (b < static_cast<int64_t>(kAutoMemMin)) b = static_cast<int64_t>(kAutoMemMin);
    if (b > static_cast<int64_t>(kAutoMemMax)) b = static_cast<int64_t>(kAutoMemMax);
    return static_cast<size_t>(b);
}

MemSample read_mem_sample(const std::string& root) {
    MemSample s{};
    std::string content;
    if (read_file(root + "/proc/meminfo", content)) s.total = parse_kb(content, "MemTotal");
    content.clear();
    if (read_file(root + "/proc/self/status", content)) {
        // RssAnon, not VmRSS: the budget's cost model is what the process
        // holds that the kernel cannot drop -- the overlay's own growth is
        // anonymous, and so are the caches we size. VmRSS also counts the
        // mapped store pages (RssFile), which are the page cache the machine
        // reclaims freely -- a warm machine mapped more of the store, the
        // budget collapsed, and the bound fired a full-drain stall the
        // machine's memory did not ask for (seen on bench2, image d539ff90's
        // second auto arm: rss 43 GiB, budget 2 GiB, a 114 s drain wait).
        s.rss = parse_kb(content, "RssAnon");
        if (s.rss == 0) s.rss = parse_kb(content, "VmRSS");
    }
    const uint64_t cgl = cgroup_limit(root);
    if (cgl != 0 && (s.total == 0 || cgl < s.total)) s.total = cgl;
    content.clear();
    if (read_file(root + "/proc/pressure/memory", content)) s.psi_some10 = psi_some10(content);
    return s;
}

size_t MemoryBudget::bytes() {
    if (pinned_) return cached_budget_;
    const auto now = std::chrono::steady_clock::now();
    if (!have_budget_ || now - last_read_ >= period_) {
        const MemSample s = read_mem_sample(root_);
        cached_sample_ = s;
        have_sample_ = true;
        // The PSI rule with hysteresis (memory_budget.hpp): one hot sample
        // moves nothing; two in a row do, and the bound then walks down by
        // halves -- 32 GiB does not go to 256 MiB in one step, which would
        // land the whole backlog on the flush thread at once. A cool sample
        // resets the count and the static rule takes over again. The static
        // rule is derived with the sample's PSI zeroed: auto_mem_budget
        // floors on a hot sample by itself, and calling it with the raw
        // sample here would floor the bound on the FIRST hot sample -- the
        // hysteresis dead on arrival (seen in the smoke: the startup banner
        // printed the 0.2 GiB floor on a machine that only had a transient
        // PSI spike, and the bound fired a full-drain wait in the first 300
        // blocks).
        if (s.psi_some10 >= kAutoMemPressure) {
            if (psi_strikes_ < kAutoMemPressureSamples) ++psi_strikes_;
        } else {
            psi_strikes_ = 0;
        }
        if (psi_strikes_ >= kAutoMemPressureSamples) {
            cached_budget_ = std::max(kAutoMemMin, cached_budget_ / 2);
        } else {
            MemSample quiet = s;
            quiet.psi_some10 = 0;
            const size_t b = auto_mem_budget(quiet);
            // Downward hysteresis (kAutoMemDownStep): a wobble of a few
            // hundred MB of RSS must not move a bound that shapes ~250 MB
            // flushes. Up applies at once -- after a reclaim the trim returns
            // the overlay's pages, and the budget recovers instead of
            // ratcheting on memory that no longer belongs to anything live.
            if (!have_budget_ || b > cached_budget_ || cached_budget_ - b >= kAutoMemDownStep) {
                cached_budget_ = b;
            }
        }
        have_budget_ = true;
        last_read_ = now;
    }
    return cached_budget_;
}

const MemSample& MemoryBudget::sample() {
    (void)bytes();  // ensure the cache holds a read
    return cached_sample_;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC