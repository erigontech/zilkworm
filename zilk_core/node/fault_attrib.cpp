// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "fault_attrib.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

#ifdef __linux__
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#endif

namespace zilkworm::host {

namespace {
//! The decimal value that starts at or after `at`, skipping spaces.
uint64_t digits_from(std::string_view text, size_t at) noexcept {
    while (at < text.size() && text[at] == ' ') ++at;
    uint64_t v = 0;
    for (; at < text.size() && text[at] >= '0' && text[at] <= '9'; ++at) v = v * 10 + static_cast<uint64_t>(text[at] - '0');
    return v;
}

//! The line that starts with `key` plus a space, and includes it: its value's offset, else npos.
size_t key_in_line(std::string_view line, std::string_view key) noexcept {
    if (line.size() <= key.size() || line.compare(0, key.size(), key) != 0 || line[key.size()] != ' ') return std::string_view::npos;
    return key.size();
}

//! A thread's schedstat fd; -1 for a tid that is 0 or a file that cannot be opened.
int open_schedstat(int tid) noexcept {
#ifdef __linux__
    if (tid <= 0) return -1;
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/task/%d/schedstat", tid);
    return ::open(path, O_RDONLY | O_CLOEXEC);
#else
    (void)tid;
    return -1;
#endif
}

//! The fd's current run-queue wait, ns; 0 for a -1 fd or a gone thread (ESRCH).
uint64_t read_schedstat(int fd) noexcept {
#ifdef __linux__
    if (fd < 0) return 0;
    char buf[96];
    const ssize_t n = ::pread(fd, buf, sizeof buf - 1, 0);
    return n > 0 ? parse_schedstat_run_ns(std::string_view{buf, static_cast<size_t>(n)}) : 0;
#else
    (void)fd;
    return 0;
#endif
}

}  // namespace

void parse_io_stat(std::string_view text, uint64_t& rios, uint64_t& rbytes) noexcept {
    rios = 0;
    rbytes = 0;
    for (size_t pos = 0; pos < text.size();) {
        const size_t eol = text.find('\n', pos);
        const std::string_view line = text.substr(pos, eol == std::string_view::npos ? text.size() - pos : eol - pos);
        if (const auto p = line.find(" rbytes="); p != std::string_view::npos) rbytes += digits_from(line, p + 8);
        if (const auto p = line.find(" rios="); p != std::string_view::npos) rios += digits_from(line, p + 6);
        if (eol == std::string_view::npos) break;
        pos = eol + 1;
    }
}

void parse_memory_reclaim(std::string_view text, uint64_t& pgsteal, uint64_t& pgscan) noexcept {
    pgsteal = 0;
    pgscan = 0;
    for (size_t pos = 0; pos < text.size();) {
        const size_t eol = text.find('\n', pos);
        const std::string_view line = text.substr(pos, eol == std::string_view::npos ? text.size() - pos : eol - pos);
        if (const auto p = key_in_line(line, "pgsteal"); p != std::string_view::npos) pgsteal = digits_from(line, p);
        if (const auto p = key_in_line(line, "pgscan"); p != std::string_view::npos) pgscan = digits_from(line, p);
        if (eol == std::string_view::npos) break;
        pos = eol + 1;
    }
}

uint64_t parse_pressure_some_us(std::string_view text) noexcept {
    for (size_t pos = 0; pos < text.size();) {
        const size_t eol = text.find('\n', pos);
        const std::string_view line = text.substr(pos, eol == std::string_view::npos ? text.size() - pos : eol - pos);
        if (key_in_line(line, "some") != std::string_view::npos) {
            if (const auto p = line.find("total="); p != std::string_view::npos) return digits_from(line, p + 6);
            return 0;
        }
        if (eol == std::string_view::npos) break;
        pos = eol + 1;
    }
    return 0;
}

uint64_t parse_schedstat_run_ns(std::string_view text) noexcept {
    // "<on-cpu ns> <run-queue wait ns> <timeslices>"
    size_t i = 0;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') ++i;
    if (i == 0 || i == text.size() || text[i] != ' ') return 0;
    ++i;
    uint64_t v = 0;
    size_t d = 0;
    for (; i < text.size() && text[i] >= '0' && text[i] <= '9'; ++i, ++d) v = v * 10 + static_cast<uint64_t>(text[i] - '0');
    return d > 0 ? v : 0;
}

FaDevCounters parse_dev_stat(std::string_view text) noexcept {
    // 17 counters, proc_diskstats(5): reads, reads merged, sectors read, ms reading, writes, writes merged,
    // sectors written, ms writing, in progress, io ms, weighted io ms, discards, merged, sectors, ms,
    // flush requests, ms flushing.
    uint64_t v[17] = {};
    size_t i = 0;
    for (size_t k = 0; k < 17; ++k) {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n')) ++i;
        for (; i < text.size() && text[i] >= '0' && text[i] <= '9'; ++i) v[k] = v[k] * 10 + static_cast<uint64_t>(text[i] - '0');
    }
    FaDevCounters c;
    c.reads = v[0];
    c.read_ms = v[3];
    c.sectors_written = v[6];
    c.flush_n = v[15];
    c.flush_ms = v[16];
    return c;
}

#ifdef __linux__
namespace {

bool readable(const std::string& path) noexcept {
    return ::access(path.c_str(), R_OK) == 0;
}

//! The realpath of the sysfs node of the filesystem device holding `store_path`; empty when absent.
std::string store_dev_dir_at(const std::string& store_path, const std::string& sysfs_root) noexcept {
    try {
        struct stat st{};
        if (store_path.empty() || ::stat(store_path.c_str(), &st) != 0) return {};
        const std::string node = sysfs_root + "/dev/block/" + std::to_string(major(st.st_dev)) + ":" +
                                  std::to_string(minor(st.st_dev));
        char real[PATH_MAX];
        if (::realpath(node.c_str(), real) == nullptr) return {};  // /sys/dev/block absent (some containers, tmpfs)
        return std::string{real};
    } catch (...) {
        return {};
    }
}

}  // namespace
#endif

std::string resolve_cgroup_dir_at(std::string_view proc_cgroup, const std::string& root) noexcept {
#ifdef __linux__
    try {
        std::string v1;
        for (size_t pos = 0; pos < proc_cgroup.size();) {
            const size_t eol = proc_cgroup.find('\n', pos);
            const std::string line{proc_cgroup.substr(pos, eol == std::string_view::npos ? proc_cgroup.size() - pos : eol - pos)};
            pos = eol == std::string_view::npos ? proc_cgroup.size() : eol + 1;
            const auto p1 = line.find(':');
            if (p1 == std::string::npos) continue;
            const auto p2 = line.find(':', p1 + 1);
            if (p2 == std::string::npos) continue;
            if (p1 == 1 && line[0] == '0' && line[p1 + 1] == ':') {  // v2 unified: "0::<path>"
                const std::string path = root + line.substr(p2 + 1);
                if (readable(path + "/memory.stat")) return path;
                continue;
            }
            if (v1.empty() && line.substr(p1 + 1, p2 - p1 - 1).find("memory") != std::string::npos)
                v1 = root + "/memory" + line.substr(p2 + 1);
        }
        if (!v1.empty() && readable(v1 + "/memory.stat")) return v1;
    } catch (...) {
    }
    return {};  // no host-root fallback: the root would meter every process on the host
#else
    (void)proc_cgroup;
    (void)root;
    return {};
#endif
}

std::string resolve_cgroup_dir() noexcept {
#ifdef __linux__
    try {
        std::ifstream f{"/proc/self/cgroup"};
        const std::string text{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
        return resolve_cgroup_dir_at(text, "/sys/fs/cgroup");
    } catch (...) {
        return {};
    }
#else
    return {};
#endif
}

std::string store_dev_stat_path_at(const std::string& store_path, const std::string& sysfs_root) noexcept {
#ifdef __linux__
    try {
        const std::string path = store_dev_dir_at(store_path, sysfs_root);
        if (path.empty()) return {};
        // A partition's sysfs node sits in its disk's directory: the disk's stat has the flush counters,
        // a partition's are always 0 (proc_diskstats(5)).
        const size_t slash = path.rfind('/');
        if (slash != std::string::npos && slash > 0) {
            const std::string parent = path.substr(0, slash);
            if (readable(parent + "/stat")) return parent + "/stat";
        }
        return path + "/stat";
    } catch (...) {
        return {};
    }
#else
    (void)store_path;
    (void)sysfs_root;
    return {};
#endif
}

std::string store_dev_inflight_path_at(const std::string& store_path, const std::string& sysfs_root) noexcept {
#ifdef __linux__
    try {
        const std::string dir = store_dev_dir_at(store_path, sysfs_root);
        if (dir.empty()) return {};
        if (readable(dir + "/inflight")) return dir + "/inflight";
        const size_t slash = dir.rfind('/');
        if (slash != std::string::npos && slash > 0) {
            const std::string parent = dir.substr(0, slash);
            if (readable(parent + "/inflight")) return parent + "/inflight";
        }
        return {};
    } catch (...) {
        return {};
    }
#else
    (void)store_path;
    (void)sysfs_root;
    return {};
#endif
}

std::string store_dev_stat_path(const std::string& store_path) noexcept {
    return store_dev_stat_path_at(store_path, "/sys");
}

std::string store_dev_inflight_path(const std::string& store_path) noexcept {
    return store_dev_inflight_path_at(store_path, "/sys");
}

FaDevReader::~FaDevReader() {
#ifdef __linux__
    if (fd_ >= 0) ::close(fd_);
#endif
}

void FaDevReader::open_stat(const std::string& path) noexcept {
#ifdef __linux__
    if (fd_ >= 0 || path.empty()) return;
    try {
        fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    } catch (...) {
    }
#else
    (void)path;
#endif
}

FaDevCounters FaDevReader::read() noexcept {
    FaDevCounters c;
#ifdef __linux__
    if (fd_ < 0) return c;
    const ssize_t n = ::pread(fd_, buf_, sizeof buf_, 0);
    if (n > 0) c = parse_dev_stat(std::string_view{buf_, static_cast<size_t>(n)});
#endif
    return c;
}

FaCgroupReader::~FaCgroupReader() {
#ifdef __linux__
    for (const int fd : fds_)
        if (fd >= 0) ::close(fd);
#endif
}

void FaCgroupReader::open(const std::string& dir) noexcept {
#ifdef __linux__
    if (open_()) return;
    try {
        dir_ = dir.empty() ? resolve_cgroup_dir() : dir;
        if (dir_.empty()) return;
        const char* const names[3] = {"memory.stat", "memory.pressure", "io.stat"};
        for (size_t i = 0; i < 3; ++i) {
            const std::string path = dir_ + "/" + names[i];
            fds_[i] = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        }
    } catch (...) {
    }
#else
    (void)dir;
#endif
}

FaCounters FaCgroupReader::read() noexcept {
    FaCounters c;
#ifdef __linux__
    // The files are rewritten in place by the kernel, so an offset-0 pread on a kept fd is the fresh reading.
    if (fds_[0] >= 0) {
        const ssize_t n = ::pread(fds_[0], buf_, sizeof buf_, 0);
        if (n > 0) parse_memory_reclaim(std::string_view{buf_, static_cast<size_t>(n)}, c.pgsteal, c.pgscan);
    }
    if (fds_[1] >= 0) {
        const ssize_t n = ::pread(fds_[1], buf_, sizeof buf_, 0);
        if (n > 0) c.psi_some_us = parse_pressure_some_us(std::string_view{buf_, static_cast<size_t>(n)});
    }
    if (fds_[2] >= 0) {
        const ssize_t n = ::pread(fds_[2], buf_, sizeof buf_, 0);
        if (n > 0) parse_io_stat(std::string_view{buf_, static_cast<size_t>(n)}, c.rios, c.rbytes);
    }
#endif
    return c;
}

void FaMeter::start() noexcept {
    first_ = cg_.read();
    dev_first_ = dev_.read();
}

FaMeter::~FaMeter() {
#ifdef __linux__
    for (const int fd : fds_)
        if (fd >= 0) ::close(fd);
#endif
}

FaDeltas FaMeter::finish(const std::vector<int>& tids) noexcept {
    FaDeltas d;
    const FaCounters last = cg_.read();
    const auto sub = [](uint64_t b, uint64_t a) noexcept { return b >= a ? b - a : 0; };
    d.rios = sub(last.rios, first_.rios);
    d.rbytes = sub(last.rbytes, first_.rbytes);
    d.steal = sub(last.pgsteal, first_.pgsteal);
    d.scan = sub(last.pgscan, first_.pgscan);
    d.psi_some_us = sub(last.psi_some_us, first_.psi_some_us);
    {
        const FaDevCounters dev_last = dev_.read();
        const uint64_t dr = sub(dev_last.reads, dev_first_.reads);
        d.dev_r = dr;
        d.dev_r_us = dr != 0 ? sub(dev_last.read_ms, dev_first_.read_ms) * 1000 / dr : 0;
        d.dev_w_mib = sub(dev_last.sectors_written, dev_first_.sectors_written) * 512 / (uint64_t{1} << 20);
        const uint64_t dn = sub(dev_last.flush_n, dev_first_.flush_n);
        d.dev_flush = dn != 0 ? sub(dev_last.flush_ms, dev_first_.flush_ms) / dn : 0;
    }
    if (tids != tids_) {  // first block, or the pool changed: a fresh set has no previous reading
        try {
            tids_ = tids;
            for (const int fd : fds_)
                if (fd >= 0) ::close(fd);
            fds_.assign(tids.size(), -1);
            prev_.assign(tids.size(), 0);
        } catch (...) {
            tids_.clear();  // the next block retries the fresh set, never indexing a stale fd list
            return d;
        }
        for (size_t i = 0; i < tids.size(); ++i) {
            fds_[i] = open_schedstat(tids[i]);
            prev_[i] = read_schedstat(fds_[i]);  // the new set's reading now: the next block deltas from it, not from zero
        }
        return d;
    }
    uint64_t rq_ns = 0;
    for (size_t i = 0; i < tids.size(); ++i) {
        const uint64_t v = read_schedstat(fds_[i]);
        rq_ns += v >= prev_[i] ? v - prev_[i] : 0;
        prev_[i] = v;
    }
    d.rq_us = rq_ns / 1000;
    return d;
}

}  // namespace zilkworm::host
