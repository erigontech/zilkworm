// SPDX-License-Identifier: Apache-2.0
#include "circom_witness.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <fstream>
#include <iterator>
#include <thread>

#include <nlohmann/json.hpp>

extern char** environ;

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;

constexpr uint64_t kGoldilocks = 0xFFFFFFFF00000001ull;
// circom C++ runtime text printed before it aborts on a failed constraint
constexpr std::string_view kAssertText = "Failed assert";

uint64_t le(const uint8_t* p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

struct ScratchDir {
    fs::path path;
    ~ScratchDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

std::string read_log(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::string excerpt(const std::string& s) { return s.size() > 300 ? s.substr(0, 300) + "..." : s; }

}  // namespace

Result<std::vector<uint64_t>> read_wtns(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) return fail("cannot read " + file.string());
    const std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (b.size() < 12 || std::string_view(reinterpret_cast<const char*>(b.data()), 4) != "wtns")
        return fail("not a wtns file");
    const uint8_t* header = nullptr;
    const uint8_t* values = nullptr;
    size_t header_len = 0, values_len = 0;
    size_t pos = 12;
    while (pos + 12 <= b.size()) {
        const uint32_t type = static_cast<uint32_t>(le(&b[pos], 4));
        const uint64_t len = le(&b[pos + 4], 8);
        if (len > b.size() - pos - 12) return fail("truncated wtns section");
        if (type == 1) { header = &b[pos + 12]; header_len = len; }
        if (type == 2) { values = &b[pos + 12]; values_len = len; }
        pos += 12 + len;
    }
    if (!header || !values || header_len < 16) return fail("wtns sections missing");
    const uint32_t n8 = static_cast<uint32_t>(le(header, 4));
    if (n8 != 8 || header_len < 4 + n8 + 4) return fail("wtns field is not 8 bytes");
    if (le(header + 4, 8) != kGoldilocks) return fail("wtns prime is not Goldilocks");
    const uint32_t n = static_cast<uint32_t>(le(header + 4 + n8, 4));
    if (values_len != static_cast<size_t>(n) * 8) return fail("wtns value section size mismatch");
    std::vector<uint64_t> out(n);
    for (uint32_t i = 0; i < n; ++i) out[i] = le(values + 8 * i, 8);
    return out;
}

Result<std::optional<Slots>> run_fold_witness(const fs::path& generator, const fs::path& scratch_dir,
                                              std::span<const uint64_t> a, std::span<const uint64_t> b,
                                              std::chrono::seconds timeout) {
    if (a.size() != kSlotCount || b.size() != kSlotCount) return fail("fold witness needs 64 slots per side");
    std::error_code ec;
    if (!fs::is_regular_file(generator, ec)) return fail("circom witness generator not found: " + generator.string());
    static std::atomic<unsigned> counter{0};
    ScratchDir scratch{scratch_dir / ("circom-" + std::to_string(getpid()) + "-" + std::to_string(counter++))};
    fs::create_directories(scratch.path, ec);
    if (ec) return fail("cannot create " + scratch.path.string() + ": " + ec.message());
    const fs::path input = scratch.path / "input.json", output = scratch.path / "witness.wtns",
                   log = scratch.path / "generator.log";

    nlohmann::json j;
    auto& ja = j["a_publics"] = nlohmann::json::array();
    auto& jb = j["b_publics"] = nlohmann::json::array();
    for (uint64_t v : a) ja.push_back(std::to_string(v));
    for (uint64_t v : b) jb.push_back(std::to_string(v));
    {
        std::ofstream f(input);
        f << j.dump();
        if (!f) return fail("cannot write " + input.string());
    }

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    posix_spawn_file_actions_addclosefrom_np(&fa, 3);
    const std::string gen = generator.string(), in = input.string(), out = output.string();
    char* argv[] = {const_cast<char*>(gen.c_str()), const_cast<char*>(in.c_str()), const_cast<char*>(out.c_str()), nullptr};
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    sigset_t none;
    sigemptyset(&none);
    posix_spawnattr_setsigmask(&attr, &none);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
    pid_t pid = 0;
    const int rc = posix_spawn(&pid, gen.c_str(), &fa, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return fail("cannot run " + gen + ": errno " + std::to_string(rc));

    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        if (w < 0) return fail("waitpid failed");
        if (std::chrono::steady_clock::now() >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            return fail("witness generator timed out after " + std::to_string(timeout.count()) + " s");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    const std::string text = read_log(log);
    const bool assert_seen = text.find(kAssertText) != std::string::npos;
    const bool aborted = WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
    const bool nonzero_exit = WIFEXITED(status) && WEXITSTATUS(status) != 0;
    if (assert_seen && (aborted || nonzero_exit)) return std::optional<Slots>{};
    if (WIFSIGNALED(status))
        return fail("witness generator killed by signal " + std::to_string(WTERMSIG(status)) + ": " + excerpt(text));
    if (nonzero_exit)
        return fail("witness generator failed with exit " + std::to_string(WEXITSTATUS(status)) +
                    " and no assert: " + excerpt(text));
    if (!fs::exists(output)) return fail("witness generator exited 0 without writing a witness: " + excerpt(text));

    auto w = read_wtns(output);
    if (!w) return std::unexpected(w.error());
    if (w->size() < 1 + kSlotCount) return fail("witness has fewer than 65 values");
    Slots s{};
    for (size_t k = 0; k < kSlotCount; ++k) {
        if ((*w)[1 + k] > UINT32_MAX) return fail("circuit output slot out of u32 range");
        s[k] = static_cast<uint32_t>((*w)[1 + k]);
    }
    return std::optional<Slots>{s};
}

}  // namespace zilk::rollup
