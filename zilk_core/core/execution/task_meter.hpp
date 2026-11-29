// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The measurement meter of redesign-r2-io.md §1.7.1: per thread class, per block,
//! the class's own major page faults and its off-CPU time (wall minus
//! CLOCK_THREAD_CPUTIME_ID), taken as one sample pair per task boundary and summed
//! into per-block per-class atomics. Everything behind --log-detail: a meter whose
//! owner passes no class costs a null check, nothing is sampled and nothing is
//! computed. Task = one unit of the class's work (a transaction run, a warming
//! chunk, one fold task); the classes are the executing workers' first run, the
//! re-speculation and the race, the warming, the fold, and the engine thread.

#pragma once

#include <atomic>
#include <cstdint>

#ifdef __linux__
#include <sys/resource.h>
#include <time.h>
#endif

namespace zilkworm::host {

//! The calling thread's own CPU time so far (CLOCK_THREAD_CPUTIME_ID), in ns; 0
//! where the kernel does not answer.
inline uint64_t thread_cpu_ns() noexcept {
#ifdef __linux__
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0) return 0;
    return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000u + static_cast<uint64_t>(ts.tv_nsec);
#else
    return 0;
#endif
}

//! Wall time so far (steady_clock), in ns, as a raw count (only differences are used).
inline uint64_t steady_wall_ns() noexcept {
#ifdef __linux__
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000u + static_cast<uint64_t>(ts.tv_nsec);
#else
    return 0;
#endif
}

//! The calling thread's own major page faults so far -- the same reading
//! pipeline_util.hpp's major_faults(false) takes; this header stays free of the
//! node's includes, so the reading is made here.
inline uint64_t thread_major_faults() noexcept {
#ifdef __linux__
    struct rusage ru;
    if (getrusage(RUSAGE_THREAD, &ru) == 0) return static_cast<uint64_t>(ru.ru_majflt);
#endif
    return 0;
}

//! Test seam for the read meter (DbHostBackend::MissMeter): when set, called by every
//! metered read's end between the read's bracket close and the fault sample's own wall
//! reading -- exactly where the meter's own cost sits -- so a test can stand a slow
//! meter there and check the reported figures do not charge it. Null in production;
//! the null check is one pointer load per sampled read. Only tests set it.
inline void (*meter_slow_hook_for_test)() = nullptr;

//! One boundary sample: the calling thread's majflt, wall and CPU. A task takes
//! two of these (enter, leave); the difference is the task's own faults and its
//! off-CPU time (wall - CPU).
struct TaskSample {
    uint64_t mf{0}, wall{0}, cpu{0};
    static TaskSample take() noexcept { return {thread_major_faults(), steady_wall_ns(), thread_cpu_ns()}; }
};

//! One thread class's per-block sums. Relaxed: only sums are read, and only after
//! every thread of the class has been joined. Off-CPU is clipped per task (wall >=
//! CPU holds for one thread's interval, and the clocks are monotonic), so the sums
//! never see a negative.
struct ClassMeter {
    std::atomic<uint64_t> mf{0}, off_ns{0};
    void add(const TaskSample& a, const TaskSample& b) noexcept {
        const uint64_t mf_d = b.mf >= a.mf ? b.mf - a.mf : 0;
        const uint64_t wall = b.wall >= a.wall ? b.wall - a.wall : 0;
        const uint64_t cpu = b.cpu >= a.cpu ? b.cpu - a.cpu : 0;
        mf.fetch_add(mf_d, std::memory_order_relaxed);
        off_ns.fetch_add(wall >= cpu ? wall - cpu : 0, std::memory_order_relaxed);
    }
};

//! The meter around one task. Null class: nothing sampled (the --log-detail-off
//! path costs the two null checks and no syscall).
struct TaskMeter {
    ClassMeter* const c;
    const TaskSample a;
    explicit TaskMeter(ClassMeter* c_) noexcept : c(c_), a(c_ != nullptr ? TaskSample::take() : TaskSample{}) {}
    ~TaskMeter() {
        if (c != nullptr) c->add(a, TaskSample::take());
    }
    TaskMeter(const TaskMeter&) = delete;
    TaskMeter& operator=(const TaskMeter&) = delete;
};

}  // namespace zilkworm::host