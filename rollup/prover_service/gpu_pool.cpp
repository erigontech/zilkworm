// SPDX-License-Identifier: Apache-2.0
#include "gpu_pool.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <fstream>
#include <iterator>

#include "subprocess.hpp"

namespace zilk::rollup {

namespace {

std::optional<std::string> slurp(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return std::nullopt;
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

uint64_t ms_since(std::chrono::steady_clock::time_point t) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t).count());
}

}  // namespace

GpuPool::GpuPool(GpuPoolOptions o) : o_(std::move(o)) {
    for (int g : o_.gpus) cards_[g];
    std::error_code ec;
    if (!o_.lock_dir.empty()) std::filesystem::create_directories(o_.lock_dir, ec);
    if (!o_.work_dir.empty()) std::filesystem::create_directories(o_.work_dir, ec);
}

GpuPool::~GpuPool() {
    std::lock_guard lock(mu_);
    for (auto& [g, c] : cards_) drop_locked(c);
}

std::optional<uint64_t> GpuPool::mem_used(int gpu) {
    if (o_.mem_cmd.empty()) return 0;
    std::vector<std::string> argv = o_.mem_cmd;
    for (auto& a : argv)
        for (size_t p = a.find("{gpu}"); p != std::string::npos; p = a.find("{gpu}")) a.replace(p, 5, std::to_string(gpu));
    const std::filesystem::path out = o_.work_dir / ("mem-gpu" + std::to_string(gpu) + ".txt");
    auto ran = run_command(argv, o_.work_dir / ("mem-gpu" + std::to_string(gpu) + ".log"), std::chrono::seconds(30), out);
    if (!ran) return std::nullopt;
    auto text = slurp(out);
    if (!text) return std::nullopt;
    std::string digits;
    for (char ch : *text)
        if (std::isdigit(static_cast<unsigned char>(ch))) digits += ch;
        else if (ch == '\n' && !digits.empty()) break;
    if (digits.empty() || digits.size() > 12) return std::nullopt;
    return std::stoull(digits);
}

// Caller holds mu_; the card is not leased.
bool GpuPool::try_lock_locked(int gpu, Card& c) {
    if (o_.lock_dir.empty()) return true;
    const std::filesystem::path p = o_.lock_dir / ("gpu" + std::to_string(gpu) + ".lock");
    const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) {
        c.last_refusal = "cannot open " + p.string();
        return false;
    }
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd);
        c.last_refusal = "lock held by another process";
        return false;
    }
    // Unlocked use by others also counts.
    const auto used = mem_used(gpu);
    if (!used || *used >= o_.free_mib) {
        ::flock(fd, LOCK_UN);
        ::close(fd);
        c.last_mib = used.value_or(0);
        c.last_refusal = used ? std::to_string(*used) + " MiB in use" : "memory check failed";
        return false;
    }
    c.last_mib = *used;
    c.last_refusal.clear();
    c.fd = fd;
    return true;
}

void GpuPool::drop_locked(Card& c) {
    if (c.fd >= 0) {
        ::flock(c.fd, LOCK_UN);
        ::close(c.fd);
    }
    c.fd = -1;
    c.holds = 0;
    c.owner.clear();
}

Result<GpuPool::Lease> GpuPool::take(const std::function<bool()>& stop, const std::string& prover) {
    const auto t0 = std::chrono::steady_clock::now();
    std::unique_lock lock(mu_);
    ++waiting_;
    struct Leave {
        unsigned& n;
        ~Leave() { --n; }
    } leave{waiting_};
    bool waited = false;
    for (;;) {
        if (stop && stop()) return fail("interrupted");
        // Warm first: cards this process already locks.
        for (int g : o_.gpus) {
            Card& c = cards_.at(g);
            if (!c.busy && c.holds > 0 && c.owner == prover) {
                c.busy = true;
                ++c.holds;
                ++c.leases;
                const uint64_t w = ms_since(t0);
                c.last_wait_ms = w;
                if (waited) {
                    ++c.waits;
                    c.wait_ms += w;
                }
                return Lease{g, w};
            }
        }
        for (int g : o_.gpus) {
            Card& c = cards_.at(g);
            if (c.busy || c.holds > 0) continue;
            if (!try_lock_locked(g, c)) continue;
            c.busy = true;
            c.holds = 1;
            c.owner = prover;
            ++c.leases;
            const uint64_t w = ms_since(t0);
            c.last_wait_ms = w;
            if (waited) {
                ++c.waits;
                c.wait_ms += w;
            }
            return Lease{g, w};
        }
        waited = true;
        // Local give_back wakes now; others next poll.
        cv_.wait_for(lock, o_.lock_dir.empty() ? std::chrono::milliseconds(500) : o_.poll);
    }
}

void GpuPool::give_back(int gpu) {
    {
        std::lock_guard lock(mu_);
        Card& c = cards_.at(gpu);
        c.busy = false;
        if (c.holds > 0 && --c.holds == 0) drop_locked(c);
    }
    cv_.notify_all();
}

void GpuPool::hold(int gpu, const std::string& prover) {
    std::lock_guard lock(mu_);
    Card& c = cards_.at(gpu);
    if (c.holds++ == 0) c.owner = prover;
}

void GpuPool::unhold(int gpu) {
    {
        std::lock_guard lock(mu_);
        Card& c = cards_.at(gpu);
        if (c.holds > 0 && --c.holds == 0) drop_locked(c);
    }
    cv_.notify_all();
}

nlohmann::json GpuPool::stats() const {
    std::lock_guard lock(mu_);
    nlohmann::json cards = nlohmann::json::array();
    for (int g : o_.gpus) {
        const Card& c = cards_.at(g);
        cards.push_back({{"gpu", g},
                         {"locked", o_.lock_dir.empty() ? c.busy || c.holds > 0 : c.fd >= 0},
                         {"busy", c.busy},
                         {"holds", c.holds},
                         {"heldBy", c.owner.empty() ? nlohmann::json(nullptr) : nlohmann::json(c.owner)},
                         {"leases", c.leases},
                         {"lockWaits", c.waits},
                         {"lockWaitMs", c.wait_ms},
                         {"lastLockWaitMs", c.last_wait_ms},
                         {"lastMemUsedMiB", c.last_mib},
                         {"lastRefusal", c.last_refusal.empty() ? nlohmann::json(nullptr) : nlohmann::json(c.last_refusal)}});
    }
    return {{"lockDir", o_.lock_dir.empty() ? nlohmann::json(nullptr) : nlohmann::json(o_.lock_dir.string())},
            {"freeMiB", o_.free_mib},
            {"pollMs", o_.poll.count()},
            {"memCheck", !o_.mem_cmd.empty()},
            {"waitingWorkers", waiting_},
            {"cards", cards}};
}

}  // namespace zilk::rollup
