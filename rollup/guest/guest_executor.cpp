// SPDX-License-Identifier: Apache-2.0
#include "guest_executor.hpp"

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <optional>
#include <vector>
#include <iterator>
#include <cstring>
#include <fstream>

extern char** environ;

namespace zilk::rollup {

std::string_view to_string(GuestErrorKind k) {
    switch (k) {
        case GuestErrorKind::spawn_failed: return "spawn_failed";
        case GuestErrorKind::exit_nonzero: return "exit_nonzero";
        case GuestErrorKind::timeout: return "timeout";
        case GuestErrorKind::no_output: return "no_output";
        case GuestErrorKind::wrong_size: return "wrong_size";
        case GuestErrorKind::all_zero: return "all_zero";
        case GuestErrorKind::decode_failed: return "decode_failed";
        case GuestErrorKind::io_failed: return "io_failed";
        case GuestErrorKind::fake_untagged: return "fake_untagged";
        case GuestErrorKind::interrupted: return "interrupted";
    }
    return "unknown";
}

namespace {

std::unexpected<GuestError> err(GuestErrorKind k, std::string msg, std::string tail = {}, int code = -1) {
    return std::unexpected(GuestError{k, std::move(msg), code, std::move(tail)});
}

std::atomic<bool> g_stop{false};
std::atomic<int> g_stop_sig{0};
std::atomic<pid_t> g_guest_pgid{0};
std::atomic<int> g_killing{0};
std::atomic<unsigned> g_tmp_seq{0};
static_assert(std::atomic<pid_t>::is_always_lock_free && std::atomic<int>::is_always_lock_free);

void on_stop_signal(int sig) {
    int none = 0;
    g_stop_sig.compare_exchange_strong(none, sig);
    g_stop.store(true);
    g_killing.fetch_add(1);
    if (const pid_t g = g_guest_pgid.exchange(0); g > 0) kill(-g, SIGKILL);
    g_killing.fetch_sub(1);
}

// Marks every fd above 2 close-on-exec; the exec-error pipe stays usable until exec.
void cloexec_from_3() {
    constexpr unsigned kCloseRangeCloexec = 4;
    if (syscall(SYS_close_range, 3U, ~0U, kCloseRangeCloexec) == 0) return;
    const long max = std::min<long>(sysconf(_SC_OPEN_MAX), 65536);
    for (long fd = 3; fd < max; ++fd) fcntl(static_cast<int>(fd), F_SETFD, FD_CLOEXEC);
}

constexpr std::string_view kFakeBanner = "FAKE GUEST: proves nothing";
constexpr std::string_view kStepsPrefix = "z6m_zisk_guest: steps ";

std::optional<uint64_t> parse_steps(const std::string& out) {
    std::optional<uint64_t> found;
    for (size_t pos = 0; pos < out.size();) {
        size_t end = out.find('\n', pos);
        if (end == std::string::npos) end = out.size();
        const std::string_view line(out.data() + pos, end - pos);
        pos = end + 1;
        if (!line.starts_with(kStepsPrefix)) continue;
        const std::string_view num = line.substr(kStepsPrefix.size());
        uint64_t v = 0;
        const auto [p, ec] = std::from_chars(num.data(), num.data() + num.size(), v);
        if (ec == std::errc() && p == num.data() + num.size()) found = v;
    }
    return found;
}

}  // namespace

std::string resolve_command(const std::string& name) {
    auto runnable = [](const std::string& p) {
        std::error_code ec;
        return access(p.c_str(), X_OK) == 0 && std::filesystem::is_regular_file(p, ec);
    };
    if (name.find('/') != std::string::npos) return runnable(name) ? name : std::string();
    const char* path = getenv("PATH");
    const std::string dirs = path != nullptr ? path : "/usr/bin:/bin";
    size_t pos = 0;
    while (pos <= dirs.size()) {
        const size_t end = std::min(dirs.find(':', pos), dirs.size());
        const std::string dir = end == pos ? "." : dirs.substr(pos, end - pos);
        const std::string cand = dir + "/" + name;
        if (runnable(cand)) return cand;
        pos = end + 1;
    }
    return {};
}

struct ScopedStopHandlers::Saved {
    static constexpr int kSignals[3] = {SIGINT, SIGTERM, SIGHUP};
    struct sigaction old[3] {};
    bool installed[3] = {false, false, false};
};

ScopedStopHandlers::ScopedStopHandlers() : saved_(new Saved) {
    g_stop.store(false);
    g_stop_sig.store(0);
    for (int i = 0; i < 3; ++i) {
        struct sigaction cur {};
        sigaction(Saved::kSignals[i], nullptr, &cur);
        if (cur.sa_handler == SIG_IGN) continue;  // nohup and background jobs keep their disposition
        struct sigaction sa {};
        sa.sa_handler = on_stop_signal;
        sigemptyset(&sa.sa_mask);
        sigaction(Saved::kSignals[i], &sa, &saved_->old[i]);
        saved_->installed[i] = true;
    }
}

ScopedStopHandlers::~ScopedStopHandlers() {
    for (int i = 0; i < 3; ++i)
        if (saved_->installed[i]) sigaction(Saved::kSignals[i], &saved_->old[i], nullptr);
    g_stop.store(false);
    g_stop_sig.store(0);
    delete saved_;
}

void ensure_sigchld_default() {
    struct sigaction cur {};
    sigaction(SIGCHLD, nullptr, &cur);
    if (cur.sa_handler == SIG_IGN) signal(SIGCHLD, SIG_DFL);  // an ignored SIGCHLD makes waitid fail with ECHILD
}

bool ScopedStopHandlers::stop_requested() { return g_stop.load(); }
int ScopedStopHandlers::stop_signal() { return g_stop_sig.load(); }
void ScopedStopHandlers::clear() {
    g_stop.store(false);
    g_stop_sig.store(0);
}

std::expected<Stream256, GuestError> ExternalCommandGuestExecutor::run(const GuestRun& job) {
    if (opt_.argv.empty()) return err(GuestErrorKind::spawn_failed, "empty command");

    if (g_stop.load()) return err(GuestErrorKind::interrupted, "driver interrupted before the guest started");
    ensure_sigchld_default();
    const std::filesystem::path tmp =
        job.out.string() + ".guest.tmp." + std::to_string(getpid()) + "." + std::to_string(g_tmp_seq++);
    std::error_code ec;
    std::filesystem::remove(tmp, ec);
    std::filesystem::remove(job.out, ec);  // no stale result after a failed rerun

    std::vector<std::string> args = opt_.argv;
    args.insert(args.end(), {"--mfbd", job.mfbd.string(), "--witness-json", job.witness_json.string(), "--out",
                             tmp.string(), "--chain-id", std::to_string(job.chain_id)});
    std::vector<const char*> cargv;
    for (auto& a : args) cargv.push_back(a.c_str());
    cargv.push_back(nullptr);

    const std::string program = resolve_command(args[0]);
    if (program.empty()) return err(GuestErrorKind::spawn_failed, "exec " + args[0] + ": not found or not executable");
    cargv[0] = program.data();
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0) return err(GuestErrorKind::spawn_failed, std::string("pipe2: ") + strerror(errno));

    int ep[2];
    if (pipe2(ep, O_CLOEXEC) != 0) {
        const int e = errno;
        close(fds[0]);
        close(fds[1]);
        return err(GuestErrorKind::spawn_failed, std::string("pipe2: ") + strerror(e));
    }
    const pid_t parent = getpid();
    // Other threads may run: child is async-signal-safe.
    const pid_t pid = fork();
    if (pid < 0) {
        const int e = errno;
        for (const int fd : {fds[0], fds[1], ep[0], ep[1]}) close(fd);
        return err(GuestErrorKind::spawn_failed, std::string("fork: ") + strerror(e));
    }
    if (pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent) _exit(127);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, nullptr);  // the ahead thread blocks stop signals
        const int null = open("/dev/null", O_RDONLY);
        if (null < 0 || dup2(null, 0) < 0 || dup2(fds[1], 1) < 0 || dup2(fds[1], 2) < 0) _exit(127);
        cloexec_from_3();
        execv(cargv[0], const_cast<char* const*>(cargv.data()));
        const int e = errno;
        if (write(ep[1], &e, sizeof e) < 0) _exit(127);
        _exit(127);
    }
    close(ep[1]);
    int exec_errno = 0;
    const bool exec_failed = [&] {
        ssize_t n;
        while ((n = read(ep[0], &exec_errno, sizeof exec_errno)) < 0 && errno == EINTR) {}
        return n == static_cast<ssize_t>(sizeof exec_errno);
    }();
    close(ep[0]);
    if (exec_failed) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        close(fds[0]);
        close(fds[1]);
        return err(GuestErrorKind::spawn_failed, "exec " + args[0] + ": " + strerror(exec_errno));
    }
    setpgid(pid, pid);  // also set by the child; whichever runs first wins
    g_guest_pgid.store(pid);
    if (g_stop.load()) kill(-pid, SIGKILL);  // a signal between the check and the store
    close(fds[1]);

    fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK);
    std::string captured;
    int out_fd = fds[0];  // -1 once the guest closed its output
    auto drain = [&] {
        char buf[4096];
        while (out_fd >= 0) {
            const ssize_t n = read(out_fd, buf, sizeof buf);
            if (n > 0) {
                if (captured.size() < opt_.max_capture)
                    captured.append(buf, std::min(static_cast<size_t>(n), opt_.max_capture - captured.size()));
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && errno == EAGAIN) {
                return;
            } else {
                out_fd = -1;  // EOF or error: never poll it again
            }
        }
    };
    const int pidfd = static_cast<int>(syscall(SYS_pidfd_open, pid, 0));

    const auto deadline = std::chrono::steady_clock::now() + opt_.timeout;
    bool timed_out = false, cancelled = false;
    int wait_errno = 0;
    for (;;) {
        siginfo_t info{};
        const int w = waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT);
        if (w == 0 && info.si_pid == pid) break;
        if (w < 0 && errno != EINTR) {
            wait_errno = errno;
            break;
        }
        if (job.cancel && job.cancel->load()) {
            cancelled = true;
            break;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        const int left_ms = static_cast<int>(std::min<long long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count() + 1, job.cancel ? 250 : 1000));
        pollfd p[2] = {{out_fd, POLLIN, 0}, {pidfd, POLLIN, 0}};
        if (pidfd >= 0) poll(p, 2, left_ms);
        else if (out_fd >= 0) poll(p, 1, 50);
        else poll(nullptr, 0, 50);
        drain();
    }
    drain();
    kill(-pid, SIGKILL);  // stray descendants must not outlive the job
    if (pidfd >= 0) close(pidfd);
    int status = 0;
    // Unreaped, the group id stays ours until no handler holds it.
    g_guest_pgid.exchange(0);
    while (g_killing.load() != 0) sched_yield();
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    close(fds[0]);

    auto drop = [&] { std::filesystem::remove(tmp, ec); };
    if (g_stop.load() || cancelled) {
        drop();
        return err(GuestErrorKind::interrupted, "driver interrupted; guest executor killed", std::move(captured));
    }
    if (wait_errno != 0) {
        drop();
        return err(GuestErrorKind::io_failed, std::string("waiting for the guest failed: ") + strerror(wait_errno), std::move(captured));
    }
    if (timed_out) {
        drop();
        return err(GuestErrorKind::timeout, "guest executor exceeded " + std::to_string(opt_.timeout.count()) + " s",
                   std::move(captured));
    }
    if (WIFSIGNALED(status)) {
        drop();
        return err(GuestErrorKind::exit_nonzero, "guest executor killed by signal " + std::to_string(WTERMSIG(status)),
                   std::move(captured), 128 + WTERMSIG(status));
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        drop();
        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        return err(GuestErrorKind::exit_nonzero, "guest executor exit code " + std::to_string(code), std::move(captured),
                   code);
    }

    if (opt_.guest_tag != "fake" && captured.find(kFakeBanner) != std::string::npos) {
        drop();
        return err(GuestErrorKind::fake_untagged, "guest output carries the fake-guest banner but the guest tag is not fake",
                   std::move(captured));
    }
    const auto size = std::filesystem::file_size(tmp, ec);
    if (ec) return err(GuestErrorKind::no_output, "no output file " + tmp.string(), std::move(captured));
    if (size != kStreamBytes) {
        drop();
        return err(GuestErrorKind::wrong_size, "output is " + std::to_string(size) + " bytes, want 256",
                   std::move(captured));
    }
    std::vector<uint8_t> data(kStreamBytes);
    {
        std::ifstream in(tmp, std::ios::binary);
        in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!in || in.gcount() != static_cast<std::streamsize>(kStreamBytes)) {
            drop();
            return err(GuestErrorKind::wrong_size, "short read of output", std::move(captured));
        }
    }
    if (std::all_of(data.begin(), data.end(), [](uint8_t b) { return b == 0; })) {
        drop();
        return err(GuestErrorKind::all_zero, "output stream is all zero", std::move(captured));
    }
    if (auto d = decode(data, job.chain_id); !d) {
        drop();
        return err(GuestErrorKind::decode_failed, "decode: " + std::string(to_string(d.error())), std::move(captured));
    }
    Stream s;
    std::copy(data.begin(), data.end(), s.begin());
    if (job.steps != nullptr) *job.steps = parse_steps(captured);

    if (const int fd = open(tmp.c_str(), O_RDONLY | O_CLOEXEC); fd >= 0) {
        fsync(fd);
        close(fd);
    }
    std::filesystem::rename(tmp, job.out, ec);
    if (ec) {
        drop();
        return err(GuestErrorKind::io_failed, "cannot move output to " + job.out.string() + ": " + ec.message(),
                   std::move(captured));
    }
    const std::filesystem::path dir = job.out.has_parent_path() ? job.out.parent_path() : std::filesystem::path(".");
    if (const int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return s;
}

}  // namespace zilk::rollup
