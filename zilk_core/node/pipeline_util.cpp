// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "pipeline_util.hpp"

#include <algorithm>

#ifdef __linux__
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <zilk_core/node/thread_pool.hpp>  // cpus::startup

namespace zilkworm::host {

#ifdef __linux__
namespace {

//! The CPUs for a thread that must not share the engine thread's core: the
//! ones the process was started with, less the engine's (every online CPU
//! would step outside a taskset).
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

//! A thread the engine thread started has the engine's one-CPU mask (see
//! thread_pool.hpp): the commit and the speculation launcher move off it.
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

//! Major page faults (ru_majflt) taken so far by the whole process, or by the
//! calling thread alone. The database is read through mmap, so a read that
//! misses the page cache is one of these: it is what a cold read costs a block
//! (~0.3 ms, ~3 ms while the QLC drive is in a slow state). RUSAGE_SELF adds up
//! every thread (~1 us with the node's 75, 3.5 us with 160), so a block takes a
//! handful of samples and never one per transaction. 0 where it is not counted.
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

//! The faults between two samples. The counter only grows (a thread's count joins the
//! process's when it exits), but a figure on the VALID line must never wrap.
uint32_t faults_between(uint64_t from, uint64_t to) noexcept {
    return static_cast<uint32_t>(std::min<uint64_t>(to >= from ? to - from : 0, UINT32_MAX));
}

//! Microseconds between two readings of the commit thread's clock, for the phase figures
//! (Outcome::Micros::commit_*), which are cut the way execute() cuts its own.
uint32_t phase_us(const std::chrono::steady_clock::time_point& a, const std::chrono::steady_clock::time_point& b) {
    return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
}

//! Put the calling thread's IO in the idle class, so the kernel serves the
//! critical path's reads (speculation, prefetch) before the commit's page
//! writes. Every window showed prefetch outliers of 1-2 s coinciding with
//! the previous block's commit. Best effort: ignored where unsupported.
void lower_io_priority() noexcept {
#ifdef __linux__
    constexpr int kIoprioWhoProcess = 1;
    constexpr int kIoprioClassIdle = 3;
    constexpr int kIoprioClassShift = 13;
    (void)syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, kIoprioClassIdle << kIoprioClassShift);
#endif
}

}  // namespace zilkworm::host
