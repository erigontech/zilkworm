// SPDX-License-Identifier: Apache-2.0
#include "zisk_resident.hpp"
#include "utf8.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>
#include <thread>

extern char** environ;

namespace zilk::rollup {

using Clock = std::chrono::steady_clock;

namespace {

// Exit code or signal, if it ended.
std::string exit_note(pid_t pid, std::chrono::milliseconds wait) {
    const auto deadline = Clock::now() + wait;
    for (;;) {
        siginfo_t info{};
        if (waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT) != 0 && errno != EINTR) return "";
        if (info.si_pid == pid)
            return std::string(info.si_code == CLD_EXITED ? " (exit " : " (signal ") + std::to_string(info.si_status) + ")";
        if (Clock::now() >= deadline) return " (still running)";
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

// This start's first error line, else last.
std::string log_note(const std::filesystem::path& log, std::uintmax_t from) {
    std::ifstream in(log);
    std::error_code ec;
    const auto size = std::filesystem::file_size(log, ec);
    if (!ec && size > from + (1u << 20)) from = size - (64u << 10);
    in.seekg(static_cast<std::streamoff>(from));
    std::string line, err, last;
    bool more = false;
    while (std::getline(in, line)) {
        const size_t text = line.find_first_not_of(" \t");
        if (text == std::string::npos) {
            more = false;
            continue;
        }
        if (more && text > 0) {
            err += " " + line.substr(text);
            continue;
        }
        more = false;
        if (err.empty() && (line.starts_with("error") || line.starts_with("Error"))) {
            err = line;
            more = true;
        }
        last = line;
    }
    std::string note = err.empty() ? last : err;
    if (note.empty()) return "; the log is empty";
    if (note.size() > 300) note = note.substr(0, 300) + "...";
    return ": " + utf8_clean(note);
}

}  // namespace

ZiskResidentClient::ZiskResidentClient(std::vector<std::string> argv, std::vector<std::string> env,
                                       std::chrono::seconds idle, std::filesystem::path log, std::string zisk_version,
                                       ResidentTimings timings)
    : argv_(std::move(argv)), env_(std::move(env)), idle_(idle), log_(std::move(log)), version_(std::move(zisk_version)),
      t_(timings) {
    idle_thread_ = std::thread([this] { idle_loop(); });
}

ZiskResidentClient::~ZiskResidentClient() {
    {
        std::lock_guard lock(mu_);
        quit_ = true;
    }
    cv_.notify_all();
    if (idle_thread_.joinable()) idle_thread_.join();
    std::lock_guard lock(mu_);
    stop_locked();
}

void ZiskResidentClient::idle_loop() {
    std::unique_lock lock(mu_);
    while (!quit_) {
        cv_.wait_for(lock, std::chrono::milliseconds(200));
        if (pid_ > 0 && !busy_ && Clock::now() - last_ >= idle_) stop_locked();
    }
}

std::optional<pid_t> ZiskResidentClient::pid() const {
    const pid_t p = live_pid_.load();
    return p > 0 ? std::optional<pid_t>(p) : std::nullopt;
}

uint64_t ZiskResidentClient::spawns() const { return spawns_.load(); }

void ZiskResidentClient::set_lifecycle(std::function<void()> spawned, std::function<void()> exited) {
    std::lock_guard lock(mu_);
    on_spawn_ = std::move(spawned);
    on_exit_ = std::move(exited);
}

void ZiskResidentClient::stop() {
    std::lock_guard lock(mu_);
    stop_locked();
}

void ZiskResidentClient::stop_locked(bool graceful) {
    if (pid_ <= 0) return;
    // EOF on its stdin ends the resident loop.
    ::shutdown(in_fd_, SHUT_WR);
    const auto deadline = Clock::now() + (graceful ? std::chrono::seconds(10) : std::chrono::seconds(0));
    while (Clock::now() < deadline) {
        siginfo_t info{};
        // WNOWAIT keeps the zombie, so the group id cannot be reused yet.
        if (waitid(P_PID, static_cast<id_t>(pid_), &info, WEXITED | WNOHANG | WNOWAIT) != 0 && errno != EINTR) break;
        if (info.si_pid == pid_) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    kill(-pid_, SIGKILL);
    kill(pid_, SIGKILL);
    int status = 0;
    while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
    ::close(in_fd_);
    in_fd_ = out_fd_ = -1;
    pid_ = -1;
    live_pid_.store(-1);
    buf_.clear();
    if (on_exit_) on_exit_();
}

std::string_view ZiskResidentClient::to_string(ReadEnd e) {
    switch (e) {
        case ReadEnd::interrupted: return "interrupted";
        case ReadEnd::timed_out: return "timed out";
        case ReadEnd::poll_failed: return "poll failed";
        case ReadEnd::eof: return "eof";
        case ReadEnd::too_long: return "line over 1 MiB";
        case ReadEnd::send_failed: return "send failed";
    }
    return "unknown";
}

std::expected<std::string, ZiskResidentClient::ReadEnd> ZiskResidentClient::read_line_locked(Clock::time_point deadline,
                                                                                            const std::function<bool()>& stop) {
    for (;;) {
        if (const auto nl = buf_.find('\n'); nl != std::string::npos) {
            std::string line = buf_.substr(0, nl);
            buf_.erase(0, nl + 1);
            return line;
        }
        if (buf_.size() > kMaxLine) return std::unexpected(ReadEnd::too_long);
        if (stop && stop()) return std::unexpected(ReadEnd::interrupted);
        if (Clock::now() >= deadline) return std::unexpected(ReadEnd::timed_out);
        pollfd p{out_fd_, POLLIN, 0};
        const int r = ::poll(&p, 1, 100);
        if (r < 0 && errno != EINTR) return std::unexpected(ReadEnd::poll_failed);
        if (r <= 0) continue;
        char tmp[4096];
        const ssize_t n = ::recv(out_fd_, tmp, sizeof tmp, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return std::unexpected(ReadEnd::eof);
        buf_.append(tmp, static_cast<size_t>(n));
    }
}

std::string ZiskResidentClient::start_error() const {
    std::lock_guard lock(err_mu_);
    return start_error_;
}

std::expected<void, ZiskResidentClient::StartError> ZiskResidentClient::spawn_locked(std::chrono::seconds timeout,
                                                                                     const std::function<bool()>& stop) {
    auto bad = [](StartFault f, std::string m) { return std::unexpected(StartError{f, std::move(m)}); };
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        return bad(StartFault::transient, std::string("socketpair: ") + std::strerror(errno));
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
    std::error_code ec;
    if (log_.has_parent_path()) std::filesystem::create_directories(log_.parent_path(), ec);
    const auto log_from = std::filesystem::exists(log_, ec) ? std::filesystem::file_size(log_, ec) : std::uintmax_t{0};
    const pid_t parent = getpid();
    const pid_t pid = fork();
    if (pid < 0) {
        ::close(sv[0]);
        ::close(sv[1]);
        return bad(StartFault::transient, std::string("fork: ") + std::strerror(errno));
    }
    if (pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent) _exit(127);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, nullptr);
        const int err = open(log_.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (err < 0 || dup2(sv[1], 0) < 0 || dup2(sv[1], 1) < 0 || dup2(err, 2) < 0) _exit(127);
        close_range(3, ~0U, 0);
        execvpe(cargv[0], cargv.data(), cenv.data());
        dprintf(2, "exec %s: %s\n", cargv[0], std::strerror(errno));
        _exit(127);
    }
    setpgid(pid, pid);
    ::close(sv[1]);
    pid_ = pid;
    live_pid_.store(pid);
    if (on_spawn_) on_spawn_();
    in_fd_ = out_fd_ = sv[0];
    buf_.clear();
    ++spawns_;
    auto log_size = [this] {
        std::error_code e;
        const auto n = std::filesystem::file_size(log_, e);
        return e ? std::uintmax_t{0} : n;
    };
    const auto cap = Clock::now() + std::min<Clock::duration>(timeout, t_.start_max);
    auto until = std::min(cap, Clock::now() + (start_failures_ == 0 ? t_.start : t_.retry_start));
    auto seen = log_size();
    auto line = read_line_locked(until, stop);
    // A logging start is slow, not hung.
    while (!line && line.error() == ReadEnd::timed_out && until < cap && log_size() != seen) {
        seen = log_size();
        until = std::min(cap, Clock::now() + t_.grace);
        line = read_line_locked(until, stop);
    }
    if (!line) {
        const ReadEnd e = line.error();
        const std::string how = e == ReadEnd::eof ? exit_note(pid, std::chrono::seconds(2)) : "";
        stop_locked(false);
        const StartFault f = e == ReadEnd::interrupted ? StartFault::interrupted
                             : e == ReadEnd::too_long  ? StartFault::fatal
                                                       : StartFault::transient;
        return bad(f, "resident prover did not start: " + std::string(to_string(e)) + how + ", log " + log_.string() +
                          log_note(log_, log_from));
    }
    auto j = nlohmann::json::parse(*line, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("ready") || j["ready"] != true) {
        stop_locked(false);
        return bad(StartFault::fatal, "resident prover sent no ready line, log " + log_.string());
    }
    auto bare = [](std::string v) { return v.starts_with('v') || v.starts_with('V') ? v.substr(1) : v; };
    const std::string got = j.contains("zisk") && j["zisk"].is_string() ? j["zisk"].get<std::string>() : "";
    if (bare(got) != bare(version_)) {
        stop_locked(false);
        return bad(StartFault::fatal, "resident prover is ZisK '" + got + "', want " + version_ + ", log " + log_.string());
    }
    return {};
}

std::expected<ResidentReply, ResidentError> ZiskResidentClient::run(const nlohmann::json& job, std::chrono::seconds timeout,
                                                                    const std::function<bool()>& stop) {
    std::unique_lock lock(mu_);
    busy_ = true;
    struct Done {
        ZiskResidentClient* c;
        ~Done() {
            c->busy_ = false;
            c->last_ = Clock::now();
            if (c->idle_.count() == 0) c->stop_locked();
            c->cv_.notify_all();
        }
    } done{this};
    std::string text;
    try {
        text = job.dump(-1, ' ', false, nlohmann::json::error_handler_t::strict) + "\n";
    } catch (const nlohmann::json::exception& e) {
        return std::unexpected(ResidentError{ResidentFailure::job, std::string("resident job is not valid UTF-8: ") + e.what()});
    }
    std::string why;
    uint64_t start_ms = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (pid_ <= 0) {
            if (disabled_.load()) return std::unexpected(ResidentError{ResidentFailure::unavailable, "resident prover disabled after a failed start"});
            if (Clock::now() < retry_at_)
                return std::unexpected(ResidentError{ResidentFailure::unavailable, "resident prover start backs off: " + start_error()});
            const auto s0 = Clock::now();
            if (auto s = spawn_locked(timeout, stop); !s) {
                if (s.error().fault == StartFault::interrupted)
                    return std::unexpected(ResidentError{ResidentFailure::job, s.error().message});
                {
                    std::lock_guard el(err_mu_);
                    start_error_ = s.error().message;
                }
                if (s.error().fault == StartFault::fatal || ++start_failures_ >= t_.max_start_failures) {
                    disabled_.store(true);
                    return std::unexpected(ResidentError{ResidentFailure::unavailable, s.error().message + " (resident disabled)"});
                }
                backoff_ = std::clamp(backoff_ * 2, t_.retry_min, t_.retry_max);
                retry_at_ = Clock::now() + backoff_;
                return std::unexpected(ResidentError{ResidentFailure::unavailable, s.error().message + " (retry in " +
                                                                                       std::to_string(backoff_.count() / 1000) + " s)"});
            }
            start_failures_ = 0;
            backoff_ = std::chrono::milliseconds(0);
            // A start under 1 ms still counts.
            start_ms += std::max<uint64_t>(1, static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - s0).count()));
        }
        bool sent = true;
        for (size_t off = 0; off < text.size();) {
            const ssize_t n = ::send(in_fd_, text.data() + off, text.size() - off, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                sent = false;
                break;
            }
            off += static_cast<size_t>(n);
        }
        auto line = sent ? read_line_locked(Clock::now() + timeout, stop) : std::unexpected(ReadEnd::send_failed);
        if (line) {
            auto j = nlohmann::json::parse(*line, nullptr, false);
            if (j.is_discarded() || !j.is_object() || !j.contains("ok") || !j["ok"].is_boolean()) {
                stop_locked(false);
                return std::unexpected(ResidentError{ResidentFailure::job, "resident prover sent a bad reply: " + utf8_clean(*line)});
            }
            if (!buf_.empty()) {
                stop_locked(false);
                return std::unexpected(ResidentError{ResidentFailure::job, "resident prover sent more than one reply line"});
            }
            ResidentReply r;
            r.start_ms = start_ms;
            r.ok = j["ok"].get<bool>();
            if (j.contains("ms") && j["ms"].is_number_unsigned()) r.ms = j["ms"].get<uint64_t>();
            if (j.contains("proveMs") && j["proveMs"].is_number_unsigned()) r.prove_ms = j["proveMs"].get<uint64_t>();
            if (j.contains("steps") && j["steps"].is_number_unsigned()) r.steps = j["steps"].get<uint64_t>();
            if (j.contains("error") && j["error"].is_string()) r.error = j["error"].get<std::string>();
            return r;
        }
        const ReadEnd e = line.error();
        const std::string m(to_string(e));
        stop_locked(false);
        if (e == ReadEnd::interrupted || e == ReadEnd::timed_out || e == ReadEnd::too_long)
            return std::unexpected(ResidentError{ResidentFailure::job, "resident prover job " + m + ", log " + log_.string()});
        why = "resident prover died (" + m + "), log " + log_.string();
    }
    return std::unexpected(ResidentError{ResidentFailure::unavailable, why});
}

}  // namespace zilk::rollup
