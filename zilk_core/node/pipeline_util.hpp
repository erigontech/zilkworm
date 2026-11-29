// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The small helpers execute() and the commit run on: which CPUs a helper thread
//! may use, what major page faults the process has taken, how long a phase took,
//! and how the commit's own writes step out of the engine's way. Moved out of
//! block_pipeline.cpp (pure move).

#pragma once

#include <chrono>
#include <cstdint>

namespace zilkworm::host {

//! Microseconds between two readings of the commit thread's clock, for the phase figures
//! (Outcome::Micros::commit_*), which are cut the way execute() cuts its own.
uint32_t phase_us(const std::chrono::steady_clock::time_point& a, const std::chrono::steady_clock::time_point& b);

//! A thread the engine thread started has the engine's one-CPU mask (see
//! thread_pool.hpp): the commit and the speculation launcher move off it.
void leave_engine_cpu(int engine_cpu) noexcept;

//! Major page faults (ru_majflt) taken so far by the whole process, or by the
//! calling thread alone. The database is read through mmap, so a read that
//! misses the page cache is one of these: it is what a cold read costs a block
//! (~0.3 ms, ~3 ms while the QLC drive is in a slow state). RUSAGE_SELF adds up
//! every thread (~1 us with the node's 75, 3.5 us with 160), so a block takes a
//! handful of samples and never one per transaction. 0 where it is not counted.
uint64_t major_faults(bool whole_process) noexcept;

//! The faults between two samples. The counter only grows (a thread's count joins the
//! process's when it exits), but a figure on the VALID line must never wrap.
uint32_t faults_between(uint64_t from, uint64_t to) noexcept;

//! Put the calling thread's IO in the idle class, so the kernel serves the
//! critical path's reads (speculation, prefetch) before the commit's page
//! writes. Every window showed prefetch outliers of 1-2 s coinciding with
//! the previous block's commit. Best effort: ignored where unsupported.
void lower_io_priority() noexcept;

//! --log-detail (redesign-r2-io.md §1.7.4): one reading of the process's own
//! cgroup's memory.stat and io.pressure -- the eviction and pressure the node's
//! own page-cache use puts on it. ok is false (and the fields meaningless) when
//! the cgroup path cannot be made out or a file cannot be read.
struct CgroupSample {
    bool ok{false};
    uint64_t workingset_refault_file{0}, pgsteal{0}, file{0}, pgmajfault{0};
    uint64_t io_some_us{0};  //!< io.pressure's "some total=", the stall's running sum
};

CgroupSample read_cgroup_counters() noexcept;

}  // namespace zilkworm::host
