// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// CritReadGate's device meter: the store device's /sys inflight counter, resolved once
// and read at one in sixteen of the engine's database lookups (crit_read_gate.hpp).

#include "crit_read_gate.hpp"

#include <algorithm>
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

bool readable_(const std::string& path) noexcept {
#ifdef __linux__
    return ::access(path.c_str(), R_OK) == 0;
#else
    (void)path;
    return false;
#endif
}

//! /sys/dev/block/<maj:min>/inflight of the filesystem device holding `store_path`;
//! the parent disk's file when the device is a partition without one. Empty when absent.
std::string store_dev_inflight_path(const std::string& store_path) noexcept {
#ifdef __linux__
    try {
        struct stat st{};
        if (store_path.empty() || ::stat(store_path.c_str(), &st) != 0) return {};
        const std::string node = "/sys/dev/block/" + std::to_string(major(st.st_dev)) + ":" + std::to_string(minor(st.st_dev));
        char real[PATH_MAX];
        if (::realpath(node.c_str(), real) == nullptr) return {};  // /sys/dev/block absent (some containers, tmpfs)
        const std::string dir{real};
        if (readable_(dir + "/inflight")) return dir + "/inflight";
        const size_t slash = dir.rfind('/');
        if (slash != std::string::npos && slash > 0) {
            const std::string parent = dir.substr(0, slash);
            if (readable_(parent + "/inflight")) return parent + "/inflight";
        }
        return {};
    } catch (...) {
        return {};
    }
#else
    (void)store_path;
    return {};
#endif
}

}  // namespace

CritReadGate::~CritReadGate() {
#ifdef __linux__
    if (meter_fd_ >= 0) ::close(meter_fd_);
#endif
}

void CritReadGate::open_meter(const std::string& path, const std::string& store_path) noexcept {
    if (meter_fd_ >= 0) return;
    const std::string p = path.empty() ? store_dev_inflight_path(store_path) : path;
    if (p.empty()) return;
#ifdef __linux__
    try {
        meter_fd_ = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    } catch (...) {
    }
#else
    (void)p;
#endif
}

void CritReadGate::sample_() noexcept {
    if (meter_fd_ < 0 && test_inflight_.load(std::memory_order_relaxed) < 0) return;
    if ((sample_n_.fetch_add(1, std::memory_order_relaxed) & 15u) != 0) return;  // at most 1 in 16
    unsigned v = 0;
    const int t = test_inflight_.load(std::memory_order_relaxed);
    if (t >= 0) {
        v = static_cast<unsigned>(t);
    } else {
#ifdef __linux__
        char buf[64];
        const ssize_t k = ::pread(meter_fd_, buf, sizeof buf - 1, 0);
        if (k <= 0) return;
        size_t i = 0;
        while (i < static_cast<size_t>(k) && (buf[i] < '0' || buf[i] > '9')) ++i;
        if (i == static_cast<size_t>(k)) return;
        for (; i < static_cast<size_t>(k) && buf[i] >= '0' && buf[i] <= '9'; ++i) {
            v = std::min(v * 10 + static_cast<unsigned>(buf[i] - '0'), 1'000'000u);
        }
#else
        return;
#endif
    }
    samples_.fetch_add(1, std::memory_order_relaxed);
    inflight_h_[bucket_(v)].fetch_add(1, std::memory_order_relaxed);
}

}  // namespace zilkworm::host
