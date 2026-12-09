// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --log-detail's fault attribution (plan 4 item 7, plan 5 idea 0): one block's worker run-queue
//! wait, the container cgroup's io.stat reads and memory.stat reclaim, its memory.pressure stall
//! time, and the store device's disk statistics. Nothing is read with the flag off.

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

//! One reading of a device's /sys/dev/block/<maj:min>/stat: the fields of proc_diskstats(5) the
//! dev meter needs (sectors are 512-byte units).
struct FaDevCounters {
    uint64_t reads{0}, read_ms{0};     //!< fields 1 and 4
    uint64_t sectors_written{0};       //!< field 7
    uint64_t flush_n{0}, flush_ms{0};  //!< fields 16 and 17 (a partition reports 0)
};

//! The stat file's 17 counters; a missing or malformed field reads 0.
FaDevCounters parse_dev_stat(std::string_view text) noexcept;

//! /sys/dev/block/<maj:min>/stat of the filesystem device holding `store_path`; the parent
//! disk's file when that device is a partition (partitions report no flush counters). Empty
//! when the device or /sys/dev/block is absent (some containers, tmpfs).
std::string store_dev_stat_path(const std::string& store_path) noexcept;

//! store_dev_stat_path over a given sysfs root ("/sys" in production; tests use a fake tree).
std::string store_dev_stat_path_at(const std::string& store_path, const std::string& sysfs_root) noexcept;
//! The same resolution for the device's inflight counter: /sys/dev/block/<maj:min>/inflight,
//! the parent disk's file when the partition has none. Empty when absent (containers, tmpfs).
std::string store_dev_inflight_path(const std::string& store_path) noexcept;
std::string store_dev_inflight_path_at(const std::string& store_path, const std::string& sysfs_root) noexcept;
//! resolve_cgroup_dir's core over a /proc/self/cgroup text and a cgroup sysfs root (tests use a fake tree).
std::string resolve_cgroup_dir_at(std::string_view proc_cgroup, const std::string& root) noexcept;

//! The device stat file behind one kept fd; one pread at offset 0 per reading, like the cgroup files.
class FaDevReader {
  public:
    FaDevReader() = default;
    explicit FaDevReader(std::string stat_path) { open_stat(stat_path); }  //!< tests' entry
    ~FaDevReader();
    FaDevReader(const FaDevReader&) = delete;
    FaDevReader& operator=(const FaDevReader&) = delete;

    //! Once; an empty or absent path leaves it closed.
    void open_stat(const std::string& path) noexcept;
    void open_for_store(const std::string& store_path) noexcept {
        if (fd_ >= 0 || store_path.empty()) return;
        open_stat(store_dev_stat_path(store_path));
    }
    bool open_() const noexcept { return fd_ >= 0; }
    //! The current reading; a closed reader reads zeros.
    FaDevCounters read() noexcept;

  private:
    int fd_{-1};
    char buf_[512];
};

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
    uint64_t dev_r{0};                 //!< store device reads completed
    uint64_t dev_r_us{0};              //!< mean read await, microseconds (0 without reads)
    uint64_t dev_w_mib{0};             //!< sectors written x 512, MiB
    uint64_t dev_flush{0};             //!< mean flush time per flush, milliseconds (0 without flushes)
};

//! The fa meter: a cgroup reading at the block's start and end, each worker thread's schedstat
//! at the block's end against its reading at the previous block's end, and the store device's
//! stat read at the same two moments. One owner thread; the tids are handed in the same order
//! every block, so the fds are indexed by their place.
class FaMeter {
  public:
    FaMeter() = default;
    ~FaMeter();
    FaMeter(const FaMeter&) = delete;
    FaMeter& operator=(const FaMeter&) = delete;

    //! Once; an empty dir resolves the process's cgroup.
    void open(const std::string& dir) noexcept { cg_.open(dir); }
    bool open_() const noexcept { return cg_.open_(); }
    //! Once; the store's device stat file (or, in tests, a stat file by path).
    void open_dev(const std::string& store_path) noexcept { dev_.open_for_store(store_path); }
    void open_dev_stat(const std::string& path) noexcept { dev_.open_stat(path); }
    bool dev_open_() const noexcept { return dev_.open_(); }
    //! The block's first cgroup and device readings.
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
    FaDevReader dev_;
    FaCounters first_{};
    FaDevCounters dev_first_{};
    std::vector<int> tids_;           //!< the tids the fds belong to, in the caller's order
    std::vector<int> fds_;            //!< their kept schedstat fds (-1: not opened)
    std::vector<uint64_t> prev_;      //!< their schedstat at the previous finish
    unsigned depth_{0};               //!< open fa windows: one owner thread, no atomics
};

}  // namespace zilkworm::host
