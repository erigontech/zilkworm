// SPDX-License-Identifier: Apache-2.0
// Resident ZisK prover: `z6m_prover_zisk resident`, one JSON job per line over pipes.
#pragma once

#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <expected>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "result.hpp"

namespace zilk::rollup {

struct ResidentReply {
    bool ok = false;
    uint64_t ms = 0;
    std::optional<uint64_t> prove_ms, steps;
    std::string error;
    uint64_t start_ms = 0;  // spawn to ready line, when this job started the resident
};

enum class ResidentFailure { job, unavailable };

struct ResidentError {
    ResidentFailure kind = ResidentFailure::job;
    std::string message;
};

struct ResidentTimings {
    std::chrono::milliseconds start{300000}, retry_start{60000};  // ready line wait, first and later starts
    std::chrono::milliseconds grace{30000}, start_max{900000};  // extensions while the log grows
    std::chrono::milliseconds retry_min{30000}, retry_max{600000};
    unsigned max_start_failures = 3;  // consecutive, then disabled
};

// Spawned on the first job, stopped (stdin closed) after `idle` with no job.
class ZiskResidentClient {
public:
    ZiskResidentClient(std::vector<std::string> argv, std::vector<std::string> env, std::chrono::seconds idle,
                       std::filesystem::path log, std::string zisk_version, ResidentTimings timings = {});
    ~ZiskResidentClient();
    ZiskResidentClient(const ZiskResidentClient&) = delete;
    ZiskResidentClient& operator=(const ZiskResidentClient&) = delete;

    // unavailable: the caller falls back to one-shot.
    std::expected<ResidentReply, ResidentError> run(const nlohmann::json& job, std::chrono::seconds timeout,
                                                    const std::function<bool()>& stop);
    void stop();
    // Lock-free: health must not wait behind a job.
    std::optional<pid_t> pid() const;
    uint64_t spawns() const;
    bool disabled() const { return disabled_.load(); }
    std::string start_error() const;
    // Spawn and exit hooks, under the client lock.
    void set_lifecycle(std::function<void()> spawned, std::function<void()> exited);

    static constexpr size_t kMaxLine = size_t{1} << 20;

private:
    enum class StartFault { interrupted, transient, fatal };
    struct StartError {
        StartFault fault;
        std::string message;
    };
    enum class ReadEnd { interrupted, timed_out, poll_failed, eof, too_long, send_failed };
    static std::string_view to_string(ReadEnd e);
    std::expected<void, StartError> spawn_locked(std::chrono::seconds timeout, const std::function<bool()>& stop);
    void stop_locked(bool graceful = true);
    std::expected<std::string, ReadEnd> read_line_locked(std::chrono::steady_clock::time_point deadline,
                                                         const std::function<bool()>& stop);
    void idle_loop();

    std::vector<std::string> argv_, env_;
    std::chrono::seconds idle_;
    std::filesystem::path log_;
    std::string version_;
    ResidentTimings t_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    pid_t pid_ = -1;
    std::atomic<pid_t> live_pid_{-1};
    int in_fd_ = -1, out_fd_ = -1;
    std::string buf_;
    bool busy_ = false, quit_ = false;
    std::atomic<uint64_t> spawns_{0};
    std::atomic<bool> disabled_{false};
    std::chrono::steady_clock::time_point retry_at_{};
    std::chrono::milliseconds backoff_{0};
    unsigned start_failures_ = 0;
    mutable std::mutex err_mu_;
    std::string start_error_;
    std::chrono::steady_clock::time_point last_{};
    std::function<void()> on_spawn_, on_exit_;
    std::thread idle_thread_;
};

}  // namespace zilk::rollup
