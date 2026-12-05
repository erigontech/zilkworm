// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --log-detail's fault attribution (plan 4 item 7): one block's worker run-queue wait,
//! the container cgroup's io.stat reads and memory.stat reclaim, and its memory.pressure
//! stall time. Nothing is read with the flag off.

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace zilkworm::host {

//! One reading of the three cgroup files the fa meter deltas.
struct FaCounters {
    uint64_t rios{0}, rbytes{0};     //!< io.stat, summed over its device lines
    uint64_t pgsteal{0}, pgscan{0};  //!< memory.stat pages (not the _kswapd/_direct splits)
    uint64_t psi_some_us{0};         //!< memory.pressure "some" total, microseconds
};

//! io.stat's rios and rbytes summed over its devices ("MAJ:MIN rbytes=N ... rios=N ...").
void parse_io_stat(std::string_view text, uint64_t& rios, uint64_t& rbytes) noexcept;
//! memory.stat's pgsteal and pgscan.
void parse_memory_reclaim(std::string_view text, uint64_t& pgsteal, uint64_t& pgscan) noexcept;
//! memory.pressure's "some" line total (microseconds); 0 without that line.
uint64_t parse_pressure_some_us(std::string_view text) noexcept;
//! schedstat's second field, the run-queue wait in ns; 0 for a reading without it.
uint64_t parse_schedstat_run_ns(std::string_view text) noexcept;

//! The three cgroup files behind one set of kept fds. An empty dir resolves the process's
//! own cgroup: the path /proc/self/cgroup names under /sys/fs/cgroup, else the v1 memory
//! controller; with neither, nothing opens (the host root is never a fallback).
class FaCgroupReader {
  public:
    FaCgroupReader() = default;
    explicit FaCgroupReader(std::string dir) { open(dir); }  //!< tests' entry
    ~FaCgroupReader();
    FaCgroupReader(const FaCgroupReader&) = delete;
    FaCgroupReader& operator=(const FaCgroupReader&) = delete;

    //! Once; a later call is a no-op.
    void open(const std::string& dir) noexcept;
    bool open_() const noexcept { return fds_[0] >= 0 || fds_[1] >= 0 || fds_[2] >= 0; }
    const std::string& dir() const noexcept { return dir_; }
    //! The current reading; a file without a fd leaves its fields 0.
    FaCounters read() noexcept;

  private:
    std::string dir_;
    int fds_[3]{-1, -1, -1};  //!< memory.stat, memory.pressure, io.stat
    char buf_[8192];
};

//! One block's fa deltas.
struct FaDeltas {
    uint64_t rq_us{0};                 //!< the threads' run-queue wait since the previous block's reading
    uint64_t rios{0}, rbytes{0};       //!< io.stat deltas
    uint64_t steal{0}, scan{0};        //!< memory.stat reclaim deltas, pages
    uint64_t psi_some_us{0};           //!< memory.pressure "some" delta
};

//! The fa meter: a cgroup reading at the block's start and end, each worker thread's schedstat
//! at the block's end against its reading at the previous block's end. One owner thread; the
//! tids are handed in the same order every block, so the fds are indexed by their place.
class FaMeter {
  public:
    FaMeter() = default;
    ~FaMeter();
    FaMeter(const FaMeter&) = delete;
    FaMeter& operator=(const FaMeter&) = delete;

    //! Once; an empty dir resolves the process's cgroup.
    void open(const std::string& dir) noexcept { cg_.open(dir); }
    bool open_() const noexcept { return cg_.open_(); }
    //! The block's first cgroup reading.
    void start() noexcept;
    //! The block's second reading and the threads' schedstat deltas; 0 on the first block and
    //! on the block a thread set changes (there the new set's readings seed the next block).
    FaDeltas finish(const std::vector<int>& tids) noexcept;
    //! A window opens: true only for the outermost one, so a fallback re-run inside execute()
    //! does not restart the block's window. One owner thread.
    bool enter() noexcept { return depth_++ == 0; }
    void leave() noexcept { --depth_; }

  private:
    FaCgroupReader cg_;
    FaCounters first_{};
    std::vector<int> tids_;           //!< the tids the fds belong to, in the caller's order
    std::vector<int> fds_;            //!< their kept schedstat fds (-1: not opened)
    std::vector<uint64_t> prev_;      //!< their schedstat at the previous finish
    unsigned depth_{0};               //!< open fa windows: one owner thread, no atomics
};

}  // namespace zilkworm::host
