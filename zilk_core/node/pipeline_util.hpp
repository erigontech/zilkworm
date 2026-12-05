// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! Helpers of execute() and the commit: CPU mask, major faults, phase timing, IO priority.

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace zilkworm::host {

//! Microseconds a -> b, for Outcome::Micros::commit_*.
uint32_t phase_us(const std::chrono::steady_clock::time_point& a, const std::chrono::steady_clock::time_point& b);

//! A thread the engine thread started inherits its one-CPU mask (thread_pool.hpp); move off it.
void leave_engine_cpu(int engine_cpu) noexcept;

//! Major page faults (ru_majflt) of the process or the calling thread; 0 where not counted. Per-block samples only: RUSAGE_SELF costs ~1-3 us.
uint64_t major_faults(bool whole_process) noexcept;

//! Faults between two samples, clamped so the VALID-line figure never wraps.
uint32_t faults_between(uint64_t from, uint64_t to) noexcept;

//! /proc/self/io read_bytes: storage bytes the process caused to be read (faults, readahead). nullopt without /proc.
std::optional<uint64_t> proc_read_bytes() noexcept;
//! The read_bytes field of a /proc/<pid>/io text.
std::optional<uint64_t> parse_read_bytes(std::string_view io_text) noexcept;

//! Calling thread's IO to the idle class, so critical-path reads beat commit writes. Best effort.
void lower_io_priority() noexcept;

//! --log-detail: one reading of the process's cgroup memory.stat and pressure files; !ok = fields meaningless.
struct CgroupSample {
    bool ok{false};
    uint64_t workingset_refault_file{0}, pgsteal{0}, file{0}, pgmajfault{0};
    //! The pressure files' stall running sums in microseconds: io.pressure's "some" (a missing
    //! io controller leaves 0) and "full"; memory.pressure's "some" and "full" (v2 files: 0 on v1).
    uint64_t io_some_us{0}, io_full_us{0}, mem_some_us{0}, mem_full_us{0};
    //! Levels in bytes (memory.max is UINT64_MAX when "max") and memory.events counters.
    uint64_t max_b{0}, cur_b{0}, anon{0}, file_mapped{0}, pagetables{0};
    uint64_t ev_high{0}, ev_max{0}, ev_oom_kill{0};
    //! io.stat's rios/rbytes summed over its devices (0 without an io controller).
    uint64_t rios{0}, rbytes{0};
};

CgroupSample read_cgroup_counters() noexcept;
//! The same reading from an explicit cgroup directory (the fixture tests' entry).
CgroupSample read_cgroup_counters_at(const std::string& dir) noexcept;

//! /proc/self/task/<tid>/schedstat's 2nd field (run-queue wait, ns); 0 for a gone thread.
uint64_t run_delay_ns(int tid) noexcept;
//! The same through a per-tid fd kept open (pread at 0); one owner thread.
class RunDelayReader {
  public:
    RunDelayReader() = default;
    ~RunDelayReader();
    RunDelayReader(const RunDelayReader&) = delete;
    RunDelayReader& operator=(const RunDelayReader&) = delete;
    uint64_t read(int tid) noexcept;

  private:
    std::vector<std::pair<int, int>> fds_;  //!< (tid, fd)
};
//! The calling thread's id (cached per thread).
int this_tid() noexcept;

}  // namespace zilkworm::host
