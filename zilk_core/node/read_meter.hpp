// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// ReadMeter: the store device's /sys inflight counter (fault_attrib's
// store_dev_inflight_path), read at one in sixteen of the engine's database
// lookups, so the VALID line can show how deep the drive's read queue ran.

#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <string>

namespace zilkworm::host {

class ReadMeter {
  public:
    static constexpr unsigned kBuckets = 8;  // 0, 1-2, 3-4, 5-8, 9-16, 17-32, 33-64, 65+

    ReadMeter() = default;
    ReadMeter(const ReadMeter&) = delete;
    ReadMeter& operator=(const ReadMeter&) = delete;
    ~ReadMeter();

    //! The store device's inflight file, resolved once: `path` when given (a test's), else
    //! from `store_path`'s block device. Unreadable or not Linux: nothing is sampled.
    void open_meter(const std::string& path, const std::string& store_path) noexcept;

    struct Meters {
        uint64_t samples{0};                     //!< engine lookups that sampled the device
        std::array<uint64_t, kBuckets> inflight{};  //!< the samples' reads in flight, by bucket
    };
    Meters meters() const noexcept {
        Meters m;
        m.samples = samples_.load(std::memory_order_relaxed);
        for (unsigned k = 0; k < kBuckets; ++k) m.inflight[k] = inflight_h_[k].load(std::memory_order_relaxed);
        return m;
    }

    //! One engine lookup: at most one in sixteen reads the device.
    void sample() noexcept;

    //! Test: the next inflight reading (-1: read the device file).
    void set_inflight_for_test(int v) noexcept { test_inflight_.store(v, std::memory_order_relaxed); }

  private:
    static unsigned bucket_(unsigned v) noexcept {
        return v == 0 ? 0 : v <= 2 ? 1 : v <= 4 ? 2 : v <= 8 ? 3 : v <= 16 ? 4 : v <= 32 ? 5 : v <= 64 ? 6 : 7;
    }

    std::atomic<uint32_t> sample_n_{0};
    std::atomic<uint64_t> samples_{0};
    std::atomic<uint64_t> inflight_h_[kBuckets]{};
    std::atomic<int> test_inflight_{-1};
    int meter_fd_{-1};
};

}  // namespace zilkworm::host
