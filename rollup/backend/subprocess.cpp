// SPDX-License-Identifier: Apache-2.0
#include "subprocess.hpp"

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <thread>

extern char** environ;

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;

std::string joined(const std::vector<std::string>& argv) {
    std::string s;
    for (const auto& a : argv) s += (s.empty() ? "" : " ") + a;
    return s;
}

}  // namespace

bool is_executable_command(const std::string& name) {
    if (name.empty()) return false;
    auto ok = [](const fs::path& p) {
        std::error_code ec;
        return fs::is_regular_file(p, ec) && ::access(p.c_str(), X_OK) == 0;
    };
    if (name.find('/') != std::string::npos) return ok(name);
    const char* path = std::getenv("PATH");
    std::string_view rest = path ? path : "";
    while (!rest.empty()) {
        const auto colon = rest.find(':');
        const std::string_view dir = rest.substr(0, colon);
        if (!dir.empty() && ok(fs::path(dir) / name)) return true;
        if (colon == std::string_view::npos) break;
        rest.remove_prefix(colon + 1);
    }
    return false;
}

Result<CommandRun> run_command(const std::vector<std::string>& argv, const fs::path& log, std::chrono::seconds timeout,
                               const fs::path& stdout_file, const std::function<bool()>& stop) {
    return run_command_env(argv, log, timeout, stdout_file, stop, {});
}

Result<CommandRun> run_command_env(const std::vector<std::string>& argv, const fs::path& log, std::chrono::seconds timeout,
                                   const fs::path& stdout_file, const std::function<bool()>& stop,
                                   const std::vector<std::string>& env) {
    if (argv.empty()) return fail("empty command");
    std::error_code ec;
    if (log.has_parent_path()) fs::create_directories(log.parent_path(), ec);
    {
        std::ofstream head(log, std::ios::app);
        head << "$ " << joined(argv) << "\n";
        if (!head) return fail("cannot write log " + log.string());
    }
    std::vector<char*> cargv;
    std::vector<std::string> copy = argv;
    for (auto& a : copy) cargv.push_back(a.data());
    cargv.push_back(nullptr);
    std::vector<std::string> env_copy;
    for (char** e = environ; *e != nullptr; ++e) {
        const std::string_view kv(*e);
        const auto eq = kv.find('=');
        const bool replaced = std::any_of(env.begin(), env.end(), [&](const std::string& o) {
            return eq != std::string_view::npos && o.size() > eq && o.compare(0, eq + 1, kv.substr(0, eq + 1)) == 0;
        });
        if (!replaced) env_copy.emplace_back(kv);
    }
    env_copy.insert(env_copy.end(), env.begin(), env.end());
    std::vector<char*> cenv;
    for (auto& e : env_copy) cenv.push_back(e.data());
    cenv.push_back(nullptr);
    const std::string out_path = stdout_file.empty() ? log.string() : stdout_file.string();
    const int out_flags = O_WRONLY | O_CREAT | (stdout_file.empty() ? O_APPEND : O_TRUNC);

    const auto start = std::chrono::steady_clock::now();
    const pid_t parent = getpid();
    const pid_t pid = fork();
    if (pid < 0) return fail(std::string("fork: ") + std::strerror(errno));
    if (pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent) _exit(127);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, nullptr);
        const int in = open("/dev/null", O_RDONLY);
        const int err = open(log.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        const int out = open(out_path.c_str(), out_flags, 0644);
        if (in < 0 || err < 0 || out < 0 || dup2(in, 0) < 0 || dup2(out, 1) < 0 || dup2(err, 2) < 0) _exit(127);
        close_range(3, ~0U, 0);
        execvpe(cargv[0], cargv.data(), cenv.data());
        dprintf(2, "exec %s: %s\n", cargv[0], std::strerror(errno));
        _exit(127);
    }
    setpgid(pid, pid);
    const auto deadline = start + timeout;
    int status = 0;
    auto kill_and_reap = [&] {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    };
    for (;;) {
        // WNOWAIT keeps the zombie, so the group id stays ours.
        siginfo_t info{};
        const int w = waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT);
        if (w < 0 && errno != EINTR) return fail("waitid failed for " + argv[0]);
        if (w == 0 && info.si_pid == pid) {
            kill(-pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            break;
        }
        if (stop && stop()) {
            kill_and_reap();
            return fail(argv[0] + " interrupted, log " + log.string());
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            kill_and_reap();
            return fail(argv[0] + " timed out after " + std::to_string(timeout.count()) + " s, log " + log.string());
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    if (WIFSIGNALED(status))
        return fail(argv[0] + " killed by signal " + std::to_string(WTERMSIG(status)) + ", log " + log.string());
    if (WEXITSTATUS(status) != 0)
        return fail(argv[0] + " exited " + std::to_string(WEXITSTATUS(status)) + ", log " + log.string());
    return CommandRun{static_cast<uint64_t>(ms.count())};
}

}  // namespace zilk::rollup
