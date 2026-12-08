// SPDX-License-Identifier: Apache-2.0
// GPU cards shared through flock files, as ~/locks/gpu_run.sh: docs/rollup/proving_api.md.
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "result.hpp"

namespace zilk::rollup {

struct GpuPoolOptions {
    std::vector<int> gpus;               // preference order
    std::filesystem::path lock_dir;      // gpu<N>.lock; empty: cards are not shared with other processes
    std::vector<std::string> mem_cmd;    // prints MiB in use; "{gpu}" is replaced; empty: no check
    uint64_t free_mib = 2000;            // a card is free below this
    std::chrono::milliseconds poll{3000};
    std::filesystem::path work_dir;      // mem check logs
};

// One card per worker; residents keep their lock.
class GpuPool {
public:
    explicit GpuPool(GpuPoolOptions o);
    ~GpuPool();
    GpuPool(const GpuPool&) = delete;
    GpuPool& operator=(const GpuPool&) = delete;

    struct Lease {
        int gpu = -1;
        uint64_t wait_ms = 0;
    };
    // Blocks until a card is free; a warm card is taken only by the prover that holds it. `only`: these cards, empty all.
    Result<Lease> take(const std::function<bool()>& stop, const std::string& prover = "", const std::vector<int>& only = {});
    void give_back(int gpu);
    // A resident prover holds the card from spawn to exit.
    void hold(int gpu, const std::string& prover = "");
    void unhold(int gpu);
    const std::vector<int>& gpus() const { return o_.gpus; }
    bool shared() const { return !o_.lock_dir.empty(); }
    nlohmann::json stats() const;

private:
    struct Card {
        int fd = -1;
        unsigned holds = 0;
        bool busy = false;
        std::string owner;
        uint64_t leases = 0, waits = 0, wait_ms = 0, last_wait_ms = 0, last_mib = 0;
        std::string last_refusal;
    };
    bool try_lock_locked(int gpu, Card& c);
    void drop_locked(Card& c);
    std::optional<uint64_t> mem_used(int gpu);

    GpuPoolOptions o_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::map<int, Card> cards_;
    unsigned waiting_ = 0;
};

}  // namespace zilk::rollup
