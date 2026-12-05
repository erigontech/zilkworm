// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "pipeline_util.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#ifdef __linux__
#include <fcntl.h>
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#endif

#include <zilk_core/node/thread_pool.hpp>  // cpus::startup

namespace zilkworm::host {

#ifdef __linux__
namespace {

//! The process's start CPUs less the engine's (not every online CPU: a taskset).
cpu_set_t helper_cpus(int engine_cpu) {
    cpu_set_t set = cpus::startup();
    if (CPU_COUNT(&set) == 0) {  // the kernel would not say: every online CPU
        const long n = sysconf(_SC_NPROCESSORS_ONLN);
        for (long c = 0; c < n && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<size_t>(c), &set);
    }
    if (engine_cpu >= 0 && CPU_COUNT(&set) > 1) CPU_CLR(static_cast<size_t>(engine_cpu), &set);
    return set;
}

}  // namespace

void leave_engine_cpu(int engine_cpu) noexcept {
    if (engine_cpu < 0) return;
    try {
        const cpu_set_t set = helper_cpus(engine_cpu);
        (void)sched_setaffinity(0, sizeof(set), &set);
    } catch (...) {
    }
}
#else
void leave_engine_cpu(int) noexcept {}
#endif

uint64_t major_faults(bool whole_process) noexcept {
#ifdef __linux__
    struct rusage ru;
    if (getrusage(whole_process ? RUSAGE_SELF : RUSAGE_THREAD, &ru) == 0 && ru.ru_majflt > 0) {
        return static_cast<uint64_t>(ru.ru_majflt);
    }
#else
    (void)whole_process;
#endif
    return 0;
}

uint32_t faults_between(uint64_t from, uint64_t to) noexcept {
    return static_cast<uint32_t>(std::min<uint64_t>(to >= from ? to - from : 0, UINT32_MAX));
}

std::optional<uint64_t> parse_read_bytes(std::string_view io_text) noexcept {
    constexpr std::string_view kKey = "read_bytes:";
    for (size_t at = io_text.find(kKey); at != std::string_view::npos; at = io_text.find(kKey, at + 1)) {
        if (at != 0 && io_text[at - 1] != '\n') continue;  // not cancelled_write_bytes etc.
        size_t i = at + kKey.size();
        while (i < io_text.size() && io_text[i] == ' ') ++i;
        if (i == io_text.size() || io_text[i] < '0' || io_text[i] > '9') return std::nullopt;
        uint64_t v = 0;
        for (; i < io_text.size() && io_text[i] >= '0' && io_text[i] <= '9'; ++i) v = v * 10 + uint64_t(io_text[i] - '0');
        return v;
    }
    return std::nullopt;
}

std::optional<uint64_t> proc_read_bytes() noexcept {
#ifdef __linux__
    static const int fd = ::open("/proc/self/io", O_RDONLY | O_CLOEXEC);  // kept for the process's life
    if (fd < 0) return std::nullopt;
    char buf[512];
    const ssize_t n = ::pread(fd, buf, sizeof(buf), 0);
    if (n <= 0) return std::nullopt;
    return parse_read_bytes(std::string_view{buf, static_cast<size_t>(n)});
#else
    return std::nullopt;
#endif
}

uint32_t phase_us(const std::chrono::steady_clock::time_point& a, const std::chrono::steady_clock::time_point& b) {
    return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
}

void lower_io_priority() noexcept {
#ifdef __linux__
    constexpr int kIoprioWhoProcess = 1;
    constexpr int kIoprioClassIdle = 3;
    constexpr int kIoprioClassShift = 13;
    (void)syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, kIoprioClassIdle << kIoprioClassShift);
#endif
}

#ifdef __linux__
namespace {

//! This process's cgroup dir (v2 "0::/path", else v1 memory controller), once; empty if unknown.
std::string cgroup_base() {
    std::ifstream f("/proc/self/cgroup");
    if (!f) return {};
    std::string line;
    std::string v1;
    while (std::getline(f, line)) {
        const auto p1 = line.find(':');
        if (p1 == std::string::npos) continue;
        const auto p2 = line.find(':', p1 + 1);
        if (p2 == std::string::npos) continue;
        if (p1 == 1 && line[0] == '0' && line[p1 + 1] == ':')  // v2 unified: "0::/path"
            return std::string{"/sys/fs/cgroup"} + line.substr(p2 + 1);
        if (v1.empty() && line.substr(p1 + 1, p2 - p1 - 1).find("memory") != std::string::npos)
            v1 = std::string{"/sys/fs/cgroup/memory"} + line.substr(p2 + 1);
    }
    return v1;
}

//! One "key value" pair out of a memory.stat line; true when the key matched.
bool stat_field(const std::string& line, const char* key, uint64_t& out) {
    const size_t klen = std::strlen(key);
    if (line.size() > klen && line.compare(0, klen, key) == 0 && line[klen] == ' ') {
        out = std::strtoull(line.c_str() + klen, nullptr, 10);
        return true;
    }
    return false;
}

//! One pressure file's "some" and "full" lines' total= (the stalls' running sums, in
//! microseconds); 0 for a line the file lacks.
void pressure_totals(const std::string& path, uint64_t& some, uint64_t& full) {
    std::ifstream f(path);
    std::string line;
    while (f && std::getline(f, line)) {
        const auto t = line.find("total=");
        if (t == std::string::npos) continue;
        if (line.compare(0, 5, "some ") == 0) some = std::strtoull(line.c_str() + t + 6, nullptr, 10);
        if (line.compare(0, 5, "full ") == 0) full = std::strtoull(line.c_str() + t + 6, nullptr, 10);
    }
}

}  // namespace
#endif

CgroupSample read_cgroup_counters() noexcept {
#ifdef __linux__
    try {
        // The static init allocates (cgroup_base reads /proc/self/cgroup); bad_alloc must not leave noexcept.
        static const std::string base = cgroup_base();  // the process never changes cgroup
        if (base.empty()) return {};
        return read_cgroup_counters_at(base);
    } catch (...) {
        return {};
    }
#else
    return {};
#endif
}

CgroupSample read_cgroup_counters_at(const std::string& base) noexcept {
    CgroupSample s;
#ifdef __linux__
    try {
        std::string line;
        bool v2 = false;  // a v1 memory.stat (cache/mapped_file/total_*) has no v2 key: !ok, not zeros
        {
            std::ifstream f(base + "/memory.stat");
            if (!f) return s;
            while (std::getline(f, line)) {
                if (stat_field(line, "workingset_refault_file", s.workingset_refault_file)) v2 = true;
                if (stat_field(line, "pgsteal", s.pgsteal)) v2 = true;
                if (stat_field(line, "file", s.file)) v2 = true;
                if (stat_field(line, "anon", s.anon)) v2 = true;
                stat_field(line, "pgmajfault", s.pgmajfault);  // v1 has this key too: no ok signal
                if (stat_field(line, "file_mapped", s.file_mapped)) v2 = true;
                if (stat_field(line, "pagetables", s.pagetables)) v2 = true;
            }
        }
        {
            // "some avg10=... total=123456" / "full avg10=... total=N": the stalls' running
            // sums are in microseconds. A missing io.pressure (no io controller) leaves 0.
            pressure_totals(base + "/io.pressure", s.io_some_us, s.io_full_us);
            // memory.pressure (v2): the cgroup's own reclaim stalls.
            pressure_totals(base + "/memory.pressure", s.mem_some_us, s.mem_full_us);
        }
        {
            // A missing file leaves max_b/cur_b 0; "max" (no limit) is UINT64_MAX.
            std::ifstream f(base + "/memory.max");
            if (f && std::getline(f, line)) {
                s.max_b = line.compare(0, 3, "max") == 0 ? UINT64_MAX : std::strtoull(line.c_str(), nullptr, 10);
            }
        }
        {
            std::ifstream f(base + "/memory.current");
            if (f && std::getline(f, line)) s.cur_b = std::strtoull(line.c_str(), nullptr, 10);
        }
        {
            // "MAJ:MIN rbytes=N wbytes=N rios=N wios=N ..." per device
            std::ifstream f(base + "/io.stat");
            while (f && std::getline(f, line)) {
                if (const auto p = line.find(" rbytes="); p != std::string::npos)
                    s.rbytes += std::strtoull(line.c_str() + p + 8, nullptr, 10);
                if (const auto p = line.find(" rios="); p != std::string::npos)
                    s.rios += std::strtoull(line.c_str() + p + 6, nullptr, 10);
            }
        }
        {
            std::ifstream f(base + "/memory.events");
            while (f && std::getline(f, line)) {
                stat_field(line, "high", s.ev_high);
                stat_field(line, "max", s.ev_max);
                stat_field(line, "oom_kill", s.ev_oom_kill);
            }
        }
        s.ok = v2;
    } catch (...) {
    }
#else
    (void)base;
#endif
    return s;
}

namespace {
uint64_t parse_run_delay(char* buf, ssize_t n) noexcept {
    if (n <= 0) return 0;
    buf[n] = 0;
    // "<on-cpu ns> <run-queue wait ns> <timeslices>"
    char* end = nullptr;
    (void)std::strtoull(buf, &end, 10);
    return end != nullptr ? std::strtoull(end, nullptr, 10) : 0;
}
int open_schedstat(int tid) noexcept {
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/task/%d/schedstat", tid);
    return ::open(path, O_RDONLY | O_CLOEXEC);
}
}  // namespace

uint64_t run_delay_ns(int tid) noexcept {
#ifdef __linux__
    if (tid <= 0) return 0;
    const int fd = open_schedstat(tid);
    if (fd < 0) return 0;
    char buf[96];
    const ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    return parse_run_delay(buf, n);
#else
    (void)tid;
    return 0;
#endif
}

RunDelayReader::~RunDelayReader() {
#ifdef __linux__
    for (const auto& [t, fd] : fds_) ::close(fd);
#endif
}

uint64_t RunDelayReader::read(int tid) noexcept {
#ifdef __linux__
    if (tid <= 0) return 0;
    int fd = -1;
    for (const auto& [t, f] : fds_) {
        if (t == tid) {
            fd = f;
            break;
        }
    }
    if (fd < 0) {
        fd = open_schedstat(tid);
        if (fd < 0) return 0;
        try {
            fds_.emplace_back(tid, fd);
        } catch (...) {
            ::close(fd);
            return 0;
        }
    }
    char buf[96];
    const ssize_t n = ::pread(fd, buf, sizeof buf - 1, 0);
    return parse_run_delay(buf, n);  // a gone thread's fd reads ESRCH: 0
#else
    (void)tid;
    return 0;
#endif
}

int this_tid() noexcept {
#ifdef __linux__
    thread_local const int tid = static_cast<int>(::syscall(SYS_gettid));
    return tid;
#else
    return 0;
#endif
}

}  // namespace zilkworm::host
