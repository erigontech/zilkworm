// SPDX-License-Identifier: Apache-2.0
// Resident Airbender prover: `z6m_prover_airbender prove-dir` or `prove-range-dir`, inputs in a spool dir, one event line each.
#pragma once

#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

namespace zilk::rollup {

// Spawned on the first block, stopped (SIGTERM) after `idle` with no block.
class AirbenderResident {
public:
    AirbenderResident(std::vector<std::string> argv, std::vector<std::string> env, std::chrono::seconds idle,
                      std::filesystem::path in_dir, std::filesystem::path out_dir, std::filesystem::path log);
    ~AirbenderResident();
    AirbenderResident(const AirbenderResident&) = delete;
    AirbenderResident& operator=(const AirbenderResident&) = delete;

    // The event line of this block from events.jsonl; its proof is out_dir()/<block>/proof.bin.
    std::expected<nlohmann::json, std::string> run(uint64_t block, const std::filesystem::path& mfbd,
                                                   std::chrono::seconds timeout, const std::function<bool()>& stop);
    // Range prover (prove-range-dir): stages <job>.<ext> ("range" or "batch"), returns the event line whose "job" is `job`.
    // prev: the batch job a second batch aggregates with, written as <job>.prev before the input.
    std::expected<nlohmann::json, std::string> run_job(const std::string& job, const std::filesystem::path& input,
                                                       std::chrono::seconds timeout, const std::function<bool()>& stop,
                                                       const std::string& ext = "range", const std::string& prev = "");
    void stop();
    std::optional<pid_t> pid() const;
    uint64_t spawns() const { return spawns_.load(); }
    const std::filesystem::path& out_dir() const { return out_; }
    // Spawn and exit hooks, under the client lock.
    void set_lifecycle(std::function<void()> spawned, std::function<void()> exited);

private:
    std::expected<nlohmann::json, std::string> run_staged(const std::string& name, const std::filesystem::path& input,
                                                          const std::function<bool(const nlohmann::json&)>& match,
                                                          const std::string& what, std::chrono::seconds timeout,
                                                          const std::function<bool()>& stop,
                                                          const std::pair<std::string, std::string>& sidecar = {});
    bool spawn_locked(std::string& why);
    void stop_locked(bool graceful = true);
    void idle_loop();

    std::vector<std::string> argv_, env_;
    std::chrono::seconds idle_;
    std::filesystem::path in_, out_, log_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    pid_t pid_ = -1;
    std::atomic<pid_t> live_pid_{-1};
    bool busy_ = false, quit_ = false;
    std::atomic<uint64_t> spawns_{0};
    std::chrono::steady_clock::time_point last_{};
    std::function<void()> on_spawn_, on_exit_;
    std::thread idle_thread_;
};

}  // namespace zilk::rollup
