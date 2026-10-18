// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// At most one log line per key per interval, and a count of the ones refused in between.
//
// A node that is stuck has to say so, and not a thousand times. On 2026-10-17 the --catchup-cl thread logged one line and
// then nothing for fourteen hours (its stall() printed only when the reason changed), and before that repeated another line
// every two seconds for eighteen minutes. The Engine API's SYNCING and ACCEPTED answers had no line at all. One key per kind of
// line, a minute between the lines of a kind, and the number that were left out printed with the next one: a stuck node is
// then visible in the log without the log filling up.

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace zilkworm::host {

class RateLimiter {
  public:
    using Clock = std::chrono::steady_clock;
    //! The clock, so that a test can move time by hand. Empty: steady_clock.
    using NowFn = std::function<Clock::time_point()>;

    explicit RateLimiter(std::chrono::milliseconds interval, NowFn now = {})
        : interval_{interval}, now_{std::move(now)} {}

    void set_interval(std::chrono::milliseconds interval) {
        std::lock_guard lk{mu_};
        interval_ = interval;
    }

    //! True when a line under `key` may be written now: the first one, or one at least `interval` after the last that was.
    //! Then `*dropped` is how many lines of that key were refused since the previous one that was written (they are not
    //! written anywhere: the caller prints the number). False counts the refusal. An interval of zero allows every line.
    //! Keys are a handful of fixed names, never data: the table has no bound.
    bool allow(std::string_view key, uint64_t* dropped = nullptr) {
        std::lock_guard lk{mu_};
        const auto now = now_ ? now_() : Clock::now();
        auto it = slots_.find(key);
        if (it == slots_.end()) {
            slots_.emplace(std::string{key}, Slot{now, 0});
            if (dropped != nullptr) *dropped = 0;
            return true;
        }
        Slot& s = it->second;
        if (now - s.last >= interval_) {
            if (dropped != nullptr) *dropped = s.dropped;
            s.last = now;
            s.dropped = 0;
            return true;
        }
        ++s.dropped;
        return false;
    }

  private:
    struct Slot {
        Clock::time_point last;
        uint64_t dropped;
    };
    std::mutex mu_;
    std::chrono::milliseconds interval_;
    NowFn now_;
    std::map<std::string, Slot, std::less<>> slots_;
};

}  // namespace zilkworm::host
