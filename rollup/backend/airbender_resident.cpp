// SPDX-License-Identifier: Apache-2.0
#include "airbender_resident.hpp"
#include "utf8.hpp"

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>

extern char** environ;

namespace zilk::rollup {

using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;

namespace {

bool exited(pid_t pid, std::string* how = nullptr) {
    siginfo_t info{};
    if (waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT) != 0) return errno != EINTR;
    if (info.si_pid != pid) return false;
    if (how != nullptr)
        *how = std::string(info.si_code == CLD_EXITED ? "exit " : "signal ") + std::to_string(info.si_status);
    return true;
}

// Complete lines of path past `offset`; offset moves past them.
std::vector<std::string> new_lines(const fs::path& path, std::uintmax_t& offset) {
    std::vector<std::string> lines;
    std::ifstream in(path, std::ios::binary);
    if (!in) return lines;
    in.seekg(static_cast<std::streamoff>(offset));
    std::string chunk((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    size_t from = 0;
    for (size_t nl; (nl = chunk.find('\n', from)) != std::string::npos; from = nl + 1) lines.push_back(chunk.substr(from, nl - from));
    offset += from;
    return lines;
}

std::string log_tail(const fs::path& log) {
    std::ifstream in(log, std::ios::binary | std::ios::ate);
    if (!in) return "";
    const auto size = static_cast<std::streamoff>(in.tellg());
    in.seekg(std::max<std::streamoff>(0, size - 400));
    std::string t((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    while (!t.empty() && (t.back() == '\n' || t.back() == ' ')) t.pop_back();
    const auto nl = t.rfind('\n');
    return utf8_clean(nl == std::string::npos ? t : t.substr(nl + 1));
}

}  // namespace

AirbenderResident::AirbenderResident(std::vector<std::string> argv, std::vector<std::string> env, std::chrono::seconds idle,
                                     fs::path in_dir, fs::path out_dir, fs::path log)
    : argv_(std::move(argv)), env_(std::move(env)), idle_(idle), in_(std::move(in_dir)), out_(std::move(out_dir)), log_(std::move(log)) {
    idle_thread_ = std::thread([this] { idle_loop(); });
}

AirbenderResident::~AirbenderResident() {
    {
        std::lock_guard lock(mu_);
        quit_ = true;
    }
    cv_.notify_all();
    if (idle_thread_.joinable()) idle_thread_.join();
    std::lock_guard lock(mu_);
    stop_locked();
}

void AirbenderResident::idle_loop() {
    std::unique_lock lock(mu_);
    while (!quit_) {
        cv_.wait_for(lock, std::chrono::milliseconds(200));
        if (pid_ > 0 && !busy_ && Clock::now() - last_ >= idle_) stop_locked();
    }
}

std::optional<pid_t> AirbenderResident::pid() const {
    const pid_t p = live_pid_.load();
    return p > 0 ? std::optional<pid_t>(p) : std::nullopt;
}

void AirbenderResident::set_lifecycle(std::function<void()> spawned, std::function<void()> exited_cb) {
    std::lock_guard lock(mu_);
    on_spawn_ = std::move(spawned);
    on_exit_ = std::move(exited_cb);
}

void AirbenderResident::stop() {
    std::lock_guard lock(mu_);
    stop_locked();
}

void AirbenderResident::stop_locked(bool graceful) {
    if (pid_ <= 0) return;
    // SIGTERM: prove-dir finishes its block, flushes the event, exits.
    if (graceful) kill(pid_, SIGTERM);
    const auto deadline = Clock::now() + (graceful ? std::chrono::seconds(30) : std::chrono::seconds(0));
    while (Clock::now() < deadline && !exited(pid_)) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    kill(-pid_, SIGKILL);
    kill(pid_, SIGKILL);
    int status = 0;
    while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
    pid_ = -1;
    live_pid_.store(-1);
    if (on_exit_) on_exit_();
}

bool AirbenderResident::spawn_locked(std::string& why) {
    std::error_code ec;
    fs::create_directories(in_, ec);
    fs::create_directories(out_, ec);
    if (log_.has_parent_path()) fs::create_directories(log_.parent_path(), ec);
    for (fs::directory_iterator it(in_, ec), end; !ec && it != end; it.increment(ec)) fs::remove_all(it->path(), ec);
    std::vector<std::string> env_copy;
    for (char** e = environ; *e != nullptr; ++e) {
        const std::string_view kv(*e);
        const auto eq = kv.find('=');
        const bool replaced = std::any_of(env_.begin(), env_.end(), [&](const std::string& o) {
            return eq != std::string_view::npos && o.size() > eq && o.compare(0, eq + 1, kv.substr(0, eq + 1)) == 0;
        });
        if (!replaced) env_copy.emplace_back(kv);
    }
    env_copy.insert(env_copy.end(), env_.begin(), env_.end());
    std::vector<char*> cenv, cargv;
    for (auto& e : env_copy) cenv.push_back(e.data());
    cenv.push_back(nullptr);
    std::vector<std::string> args = argv_;
    for (auto& a : args) cargv.push_back(a.data());
    cargv.push_back(nullptr);
    const pid_t parent = getpid();
    const pid_t pid = fork();
    if (pid < 0) {
        why = std::string("fork: ") + std::strerror(errno);
        return false;
    }
    if (pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent) _exit(127);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, nullptr);
        const int null = open("/dev/null", O_RDONLY);
        const int lg = open(log_.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (null < 0 || lg < 0 || dup2(null, 0) < 0 || dup2(lg, 1) < 0 || dup2(lg, 2) < 0) _exit(127);
        close_range(3, ~0U, 0);
        execvpe(cargv[0], cargv.data(), cenv.data());
        dprintf(2, "exec %s: %s\n", cargv[0], std::strerror(errno));
        _exit(127);
    }
    setpgid(pid, pid);
    pid_ = pid;
    live_pid_.store(pid);
    ++spawns_;
    if (on_spawn_) on_spawn_();
    return true;
}

std::expected<nlohmann::json, std::string> AirbenderResident::run(uint64_t block, const fs::path& mfbd,
                                                                  std::chrono::seconds timeout,
                                                                  const std::function<bool()>& stop) {
    return run_staged("flatWitnessBundle" + std::to_string(block) + ".mfbd", mfbd,
                      [block](const nlohmann::json& j) {
                          return j.contains("block") && j["block"].is_number_unsigned() && j["block"].get<uint64_t>() == block;
                      },
                      "block " + std::to_string(block), timeout, stop);
}

std::expected<nlohmann::json, std::string> AirbenderResident::run_job(const std::string& job, const fs::path& input,
                                                                      std::chrono::seconds timeout,
                                                                      const std::function<bool()>& stop, const std::string& ext,
                                                                      const std::string& prev) {
    return run_staged(job + "." + ext, input,
                      [&job](const nlohmann::json& j) { return j.contains("job") && j["job"].is_string() && j["job"].get<std::string>() == job; },
                      "job " + job, timeout, stop,
                      prev.empty() ? std::pair<std::string, std::string>{} : std::pair{job + ".prev", prev});
}

std::expected<nlohmann::json, std::string> AirbenderResident::run_staged(const std::string& name, const fs::path& input,
                                                                         const std::function<bool(const nlohmann::json&)>& match,
                                                                         const std::string& what, std::chrono::seconds timeout,
                                                                         const std::function<bool()>& stop,
                                                                         const std::pair<std::string, std::string>& sidecar) {
    std::lock_guard lock(mu_);
    busy_ = true;
    struct Done {
        AirbenderResident* c;
        ~Done() {
            c->busy_ = false;
            c->last_ = Clock::now();
            if (c->idle_.count() == 0) c->stop_locked();
            c->cv_.notify_all();
        }
    } done{this};
    const fs::path events = out_ / "events.jsonl";
    std::string why;
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (pid_ > 0 && exited(pid_)) stop_locked(false);
        if (pid_ <= 0 && !spawn_locked(why)) return std::unexpected("airbender prover did not start: " + why);
        std::error_code ec;
        std::uintmax_t offset = fs::exists(events, ec) ? fs::file_size(events, ec) : 0;
        const fs::path part = in_ / ("." + name + ".part");
        fs::remove(in_ / name, ec);
        if (!sidecar.first.empty()) {
            const fs::path side_part = in_ / ("." + sidecar.first + ".part");
            std::ofstream(side_part, std::ios::binary | std::ios::trunc) << sidecar.second;
            fs::rename(side_part, in_ / sidecar.first, ec);
            if (ec) return std::unexpected("cannot stage " + sidecar.first + " for the airbender prover: " + ec.message());
        }
        fs::copy_file(input, part, fs::copy_options::overwrite_existing, ec);
        if (!ec) fs::rename(part, in_ / name, ec);
        if (ec) return std::unexpected("cannot stage " + input.string() + " for the airbender prover: " + ec.message());
        const auto deadline = Clock::now() + timeout;
        for (;;) {
            for (const auto& line : new_lines(events, offset)) {
                auto j = nlohmann::json::parse(line, nullptr, false);
                if (j.is_object() && match(j)) return j;
            }
            if (stop && stop()) {
                stop_locked(false);
                return std::unexpected("interrupted");
            }
            if (std::string how; exited(pid_, &how)) {
                why = "airbender prover died (" + how + "), log " + log_.string() + ": " + log_tail(log_);
                stop_locked(false);
                break;
            }
            if (Clock::now() >= deadline) {
                stop_locked(false);
                return std::unexpected("airbender prover timed out on " + what + ", log " + log_.string());
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    return std::unexpected(why);
}

}  // namespace zilk::rollup
