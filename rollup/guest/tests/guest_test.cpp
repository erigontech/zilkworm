// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <optional>
#include <cstdlib>
#include <vector>
#include <fstream>
#include <map>
#include <nlohmann/json.hpp>
#include <sstream>
#include <thread>

#include "guest_executor.hpp"

using namespace zilk::rollup;
namespace fs = std::filesystem;
using nlohmann::json;

namespace {

constexpr const char* kFlag = "--fake-guest-i-understand-this-proves-nothing";

fs::path samples_dir() {
    const char* e = std::getenv("ROLLUP_SAMPLES_DIR");
    fs::path p = (e && *e) ? e : ROLLUP_GUEST_SAMPLES;
    if (p.empty() || !fs::is_directory(p))
        FAIL("Set -DZILK_ROLLUP_SAMPLES_DIR=<dir> or env ROLLUP_SAMPLES_DIR to a directory of Chiado samples "
             "<n>/{block,witness}.json (see temp/runtime/gnosis/L4/samples)");
    return p;
}

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

fs::path tmp_dir() {
    fs::path d = ROLLUP_GUEST_TMP;
    fs::create_directories(d);
    return d;
}

// First 5-run of consecutive block numbers under the samples dir.
std::vector<uint64_t> consecutive_samples(size_t want) {
    std::vector<uint64_t> nums;
    for (const auto& e : fs::directory_iterator(samples_dir()))
        if (e.is_directory() && fs::exists(e.path() / "witness.json") && fs::exists(e.path() / "block.json")) {
            const std::string n = e.path().filename().string();
            if (!n.empty() && n.find_first_not_of("0123456789") == std::string::npos) nums.push_back(std::stoull(n));
        }
    std::sort(nums.begin(), nums.end());
    for (size_t i = 0; i + want <= nums.size(); ++i) {
        bool ok = true;
        for (size_t k = 1; k < want; ++k) ok = ok && nums[i + k] == nums[i] + k;
        if (ok) return std::vector<uint64_t>(nums.data() + i, nums.data() + i + want);
    }
    FAIL("need " << want << " consecutive samples under " << samples_dir());
    return {};
}

fs::path script(const std::string& name, const std::string& body) {
    const fs::path p = tmp_dir() / name;
    std::ofstream(p) << "#!/bin/sh\n" << body << "\n";
    chmod(p.c_str(), 0755);
    return p;
}

GuestRun job(const std::string& name) {
    GuestRun j;
    j.mfbd = tmp_dir() / "dummy.mfbd";
    std::ofstream(j.mfbd) << "x";
    j.witness_json = tmp_dir() / "dummy.json";
    std::ofstream(j.witness_json) << "{}";
    j.out = tmp_dir() / (name + ".stream");
    fs::remove(j.out);
    return j;
}

ExternalCommandOptions opts(std::vector<std::string> argv, int secs = 20, const char* tag = "external") {
    ExternalCommandOptions o;
    o.guest_tag = tag;
    o.argv = std::move(argv);
    o.timeout = std::chrono::seconds(secs);
    return o;
}

bool alive(long pid) {
    std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    if (!std::getline(in, line)) return false;
    const auto close = line.rfind(')');
    return close != std::string::npos && close + 2 < line.size() && line[close + 2] != 'Z';
}

bool gone_within(long pid, int ms) {
    for (int waited = 0; waited < ms; waited += 20) {
        if (!alive(pid)) return true;
        usleep(20000);
    }
    return !alive(pid);
}

std::string wait_text(const fs::path& p, int ms = 10000) {
    for (int waited = 0; waited < ms; waited += 20) {
        std::string t = slurp(p);
        if (!t.empty() && t.back() == '\n') return t;
        usleep(20000);
    }
    return {};
}

uint64_t hex_u64(const std::string& s) { return std::stoull(s, nullptr, 16); }

}  // namespace

TEST_CASE("fake guest on consecutive real samples", "[guest][fake]") {
    const auto nums = consecutive_samples(5);
    std::vector<RangePublics> pubs;
    for (const uint64_t n : nums) {
        const fs::path dir = samples_dir() / std::to_string(n);
        const json block = json::parse(slurp(dir / "block.json"))["result"];
        GuestRun j;
        j.mfbd = dir / "witness.json";  // stand-in file that exists
        j.witness_json = dir / "witness.json";
        j.out = tmp_dir() / ("fake_" + std::to_string(n) + ".stream");
        ExternalCommandGuestExecutor ex(opts({ROLLUP_FAKE_GUEST, kFlag}, 20, "fake"));
        const auto r = ex.run(j);
        INFO("block " << n << ": " << (r ? "" : r.error().message + " | " + r.error().stderr_tail));
        REQUIRE(r.has_value());
        const auto d = decode(*r, kChiadoChainId);
        REQUIRE(d.has_value());
        CHECK(d->terminal.number == n);
        CHECK(d->anchor.number == n - 1);
        CHECK(to_hex(d->terminal.hash) == block["hash"].get<std::string>());
        CHECK(to_hex(d->terminal.state_root) == block["stateRoot"].get<std::string>());
        CHECK(to_hex(d->anchor.hash) == block["parentHash"].get<std::string>());
        CHECK(d->terminal.number == hex_u64(block["number"].get<std::string>()));
        pubs.push_back(*d);
    }
    for (size_t i = 1; i < pubs.size(); ++i) {
        CHECK(pubs[i - 1].terminal == pubs[i].anchor);
        const auto f = fold(to_slots(encode(pubs[i - 1])), to_slots(encode(pubs[i])), kChiadoChainId);
        CHECK(f.has_value());
    }
    const auto f = fold(to_slots(encode(pubs[0])), to_slots(encode(pubs[2])), kChiadoChainId);
    CHECK_FALSE(f.has_value());  // non-adjacent block proofs must not fold
}

TEST_CASE("fake guest refuses without the flag and checks the parent", "[guest][fake]") {
    const auto nums = consecutive_samples(5);
    const std::string w = (samples_dir() / std::to_string(nums[0]) / "witness.json").string();
    const std::string out = (tmp_dir() / "refused.stream").string();
    fs::remove(out);

    ExternalCommandGuestExecutor ex(opts({ROLLUP_FAKE_GUEST}));
    GuestRun j = job("refuse");
    j.witness_json = w;
    const auto r = ex.run(j);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == GuestErrorKind::exit_nonzero);
    CHECK(r.error().exit_code == 64);
    CHECK(r.error().stderr_tail.find("FAKE GUEST: proves nothing") != std::string::npos);
    CHECK_FALSE(fs::exists(j.out));

    // Wrong parent: second sample's block with first sample's headers.
    json a = json::parse(slurp(w));
    const json b = json::parse(slurp(samples_dir() / std::to_string(nums[2]) / "witness.json"));
    a["block"] = b["block"];
    const fs::path bad = tmp_dir() / "bad_parent.json";
    std::ofstream(bad) << a.dump();
    ExternalCommandGuestExecutor ex2(opts({ROLLUP_FAKE_GUEST, kFlag}, 20, "fake"));
    GuestRun j2 = job("badparent");
    j2.witness_json = bad;
    const auto r2 = ex2.run(j2);
    REQUIRE_FALSE(r2.has_value());
    CHECK(r2.error().kind == GuestErrorKind::exit_nonzero);
    CHECK(r2.error().stderr_tail.find("parentHash") != std::string::npos);
}

TEST_CASE("external executor classifies every failure", "[guest][external]") {
    SECTION("exit_nonzero") {
        auto j = job("nz");
        ExternalCommandGuestExecutor ex(opts({script("nz.sh", "echo boom >&2; exit 3").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::exit_nonzero);
        CHECK(r.error().exit_code == 3);
        CHECK(r.error().stderr_tail.find("boom") != std::string::npos);
    }
    SECTION("timeout") {
        auto j = job("to");
        ExternalCommandGuestExecutor ex(opts({script("to.sh", "sleep 30").string()}, 1));
        const auto t0 = std::chrono::steady_clock::now();
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::timeout);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10));
    }
    SECTION("no_output") {
        auto j = job("no");
        ExternalCommandGuestExecutor ex(opts({script("no.sh", "exit 0").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::no_output);
    }
    SECTION("wrong_size") {
        auto j = job("ws");
        ExternalCommandGuestExecutor ex(
            opts({script("ws.sh", "head -c 255 /dev/zero | tr '\\0' 'a' > \"$6\"").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::wrong_size);
        CHECK_FALSE(fs::exists(j.out));
    }
    SECTION("all_zero") {
        auto j = job("az");
        ExternalCommandGuestExecutor ex(opts({script("az.sh", "head -c 256 /dev/zero > \"$6\"").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::all_zero);
    }
    SECTION("decode_failed on bad schema") {
        auto j = job("bs");
        ExternalCommandGuestExecutor ex(
            opts({script("bs.sh", "head -c 256 /dev/zero | tr '\\0' 'a' > \"$6\"").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::decode_failed);
    }
    SECTION("large stderr is bounded and success") {
        const auto nums = consecutive_samples(5);
        GuestRun j = job("bigerr");
        j.witness_json = samples_dir() / std::to_string(nums[0]) / "witness.json";
        const fs::path s = script("bigerr.sh", std::string("head -c 100000 /dev/zero | tr '\\0' 'e' >&2\nexec ") +
                                                    ROLLUP_FAKE_GUEST + " " + kFlag + " \"$@\"");
        ExternalCommandGuestExecutor ex(opts({s.string()}, 20, "fake"));
        const auto r = ex.run(j);
        REQUIRE(r.has_value());
        CHECK(fs::exists(j.out));
    }
    SECTION("background child holding the pipe does not block success") {
        const auto nums = consecutive_samples(5);
        GuestRun j = job("bg");
        j.witness_json = samples_dir() / std::to_string(nums[0]) / "witness.json";
        const fs::path pidfile = tmp_dir() / "bg.pid";
        const fs::path s = script("bg.sh", "sleep 300 &\necho $! > " + pidfile.string() + "\nexec " + ROLLUP_FAKE_GUEST +
                                               " " + kFlag + " \"$@\"");
        ExternalCommandGuestExecutor ex(opts({s.string()}, 20, "fake"));
        const auto t0 = std::chrono::steady_clock::now();
        const auto r = ex.run(j);
        REQUIRE(r.has_value());
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10));
        const long pid = std::stol(slurp(pidfile));
        usleep(200000);
        CHECK(kill(static_cast<pid_t>(pid), 0) != 0);  // reaped by init or gone
    }
    SECTION("oversized output is wrong_size") {
        auto j = job("big");
        ExternalCommandGuestExecutor ex(
            opts({script("big.sh", "head -c 100000 /dev/zero | tr '\\0' 'a' > \"$6\"").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::wrong_size);
    }
    SECTION("stale output is removed on failure") {
        auto j = job("stale");
        std::ofstream(j.out) << "old";
        ExternalCommandGuestExecutor ex(opts({script("stale.sh", "exit 1").string()}));
        REQUIRE_FALSE(ex.run(j).has_value());
        CHECK_FALSE(fs::exists(j.out));
    }
    SECTION("spawn_failed") {
        auto j = job("sf");
        ExternalCommandGuestExecutor ex(opts({(tmp_dir() / "no_such_binary").string()}));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::spawn_failed);
    }
    SECTION("chain id mismatch is decode_failed") {
        const auto nums = consecutive_samples(5);
        GuestRun j = job("chain");
        j.witness_json = samples_dir() / std::to_string(nums[0]) / "witness.json";
        j.chain_id = 1;
        // the script pins the stream to chain 10200 whatever the driver passes
        const fs::path pin = script("pin.sh", std::string("exec ") + ROLLUP_FAKE_GUEST + " \"$@\" " + kFlag + " --chain-id 10200");
        ExternalCommandGuestExecutor ex(opts({pin.string()}, 20, "fake"));
        const auto r = ex.run(j);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == GuestErrorKind::decode_failed);
    }
}

TEST_CASE("the executor passes the chain id to the guest", "[guest][external]") {
    const fs::path seen = tmp_dir() / "argv.txt";
    fs::remove(seen);
    auto j = job("argv");
    j.chain_id = 10200;
    ExternalCommandGuestExecutor ex(opts({script("argv.sh", "echo \"$@\" > " + seen.string() + "; exit 1").string()}));
    REQUIRE_FALSE(ex.run(j).has_value());
    const std::string text = slurp(seen);
    CHECK(text.find("--chain-id 10200") != std::string::npos);
    CHECK(text.find("--out " + j.out.string() + ".guest.tmp.") != std::string::npos);
}

TEST_CASE("fake-guest output under a non-fake tag is refused", "[guest][external]") {
    const auto nums = consecutive_samples(5);
    const fs::path wrap = script("wrapfake.sh", std::string("exec ") + ROLLUP_FAKE_GUEST + " \"$@\" " + kFlag);
    GuestRun j = job("spoof");
    j.witness_json = samples_dir() / std::to_string(nums[0]) / "witness.json";
    ExternalCommandGuestExecutor plain(opts({wrap.string()}));
    const auto r = plain.run(j);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == GuestErrorKind::fake_untagged);
    CHECK_FALSE(fs::exists(j.out));
    auto o = opts({wrap.string()});
    o.guest_tag = "fake";
    ExternalCommandGuestExecutor tagged(o);
    CHECK(tagged.run(j).has_value());
}

TEST_CASE("the guest inherits no fd above 2", "[guest][external]") {
    int sv[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);  // deliberately not close-on-exec
    const fs::path seen = tmp_dir() / "fds.txt";
    fs::remove(seen);
    auto j = job("fds");
    ExternalCommandGuestExecutor ex(opts({script("fds.sh", "for f in /proc/$$/fd/*; do readlink \"$f\"; done > " + seen.string() + "; exit 1").string()}));
    REQUIRE_FALSE(ex.run(j).has_value());
    close(sv[0]);
    close(sv[1]);
    const std::string all = slurp(seen);
    CHECK_FALSE(all.empty());
    CHECK(all.find("socket:") == std::string::npos);
    CHECK(all.find(".stream") == std::string::npos);
}

TEST_CASE("a stop signal kills the guest's whole process group", "[guest][signal]") {
    ScopedStopHandlers handlers;
    const fs::path pids = tmp_dir() / "sig_pids.txt";
    fs::remove(pids);
    auto j = job("sig");
    ExternalCommandGuestExecutor ex(opts({script("sig.sh", "sleep 60 &\necho $$ $! > " + pids.string() + "\nwait").string()}, 120));
    std::thread t([&] {
        wait_text(pids);
        kill(getpid(), SIGTERM);
    });
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = ex.run(j);
    t.join();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == GuestErrorKind::interrupted);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(20));
    std::istringstream in(slurp(pids));
    long sh = 0, sleeper = 0;
    in >> sh >> sleeper;
    REQUIRE(sh > 0);
    CHECK(gone_within(sh, 3000));
    CHECK(gone_within(sleeper, 3000));
    CHECK(ScopedStopHandlers::stop_requested());
    // Later guest runs refuse to start.
    const auto again = ex.run(job("sig2"));
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().kind == GuestErrorKind::interrupted);
}

TEST_CASE("a guest spawned from a thread with stop signals blocked can be stopped by SIGTERM", "[guest][signal]") {
    const fs::path dir = tmp_dir();
    fs::remove(dir / "mask_pid.txt");
    fs::remove(dir / "mask_blk.txt");
    auto j = job("mask");
    ExternalCommandGuestExecutor ex(opts({script("mask.sh", "grep SigBlk /proc/$$/status > " + (dir / "mask_blk.txt").string() +
                                                               "\necho $$ > " + (dir / "mask_pid.txt").string() + "\nexec sleep 60")
                                             .string()},
                                        120));
    std::optional<std::expected<Stream256, GuestError>> r;
    std::thread ahead([&] {
        sigset_t set;
        sigemptyset(&set);
        for (const int sg : {SIGINT, SIGTERM, SIGHUP}) sigaddset(&set, sg);
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        r = ex.run(j);
    });
    const long guest = std::stol(wait_text(dir / "mask_pid.txt"));
    const auto t0 = std::chrono::steady_clock::now();
    kill(guest, SIGTERM);
    ahead.join();
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
    CHECK(slurp(dir / "mask_blk.txt").find("0000000000000000") != std::string::npos);
    REQUIRE(r.has_value());
    REQUIRE_FALSE(r->has_value());
    CHECK(r->error().kind == GuestErrorKind::exit_nonzero);
    CHECK(r->error().exit_code == 128 + SIGTERM);
}

TEST_CASE("GuestRun::cancel kills the guest group and reports interrupted", "[guest][signal]") {
    const fs::path pids = tmp_dir() / "cancel_pids.txt";
    fs::remove(pids);
    auto j = job("cancel");
    std::atomic<bool> cancel{false};
    j.cancel = &cancel;
    ExternalCommandGuestExecutor ex(opts({script("cancel.sh", "sleep 60 &\necho $$ $! > " + pids.string() + "\nwait").string()}, 120));
    std::chrono::steady_clock::time_point set_at;
    std::thread t([&] {
        wait_text(pids);
        set_at = std::chrono::steady_clock::now();
        cancel.store(true);
    });
    const auto r = ex.run(j);
    const auto done = std::chrono::steady_clock::now();
    t.join();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == GuestErrorKind::interrupted);
    CHECK(done - set_at < std::chrono::milliseconds(1000));
    CHECK_FALSE(ScopedStopHandlers::stop_requested());
    std::istringstream in(slurp(pids));
    long sh = 0, sleeper = 0;
    in >> sh >> sleeper;
    REQUIRE(sh > 0);
    CHECK(gone_within(sh, 3000));
    CHECK(gone_within(sleeper, 3000));
    CHECK_FALSE(fs::exists(j.out));
}

TEST_CASE("the direct guest child dies with the driver", "[guest][signal]") {
    const fs::path pids = tmp_dir() / "pdeath_pids.txt";
    fs::remove(pids);
    const pid_t driver = fork();
    REQUIRE(driver >= 0);
    if (driver == 0) {
        auto j = job("pdeath");
        ExternalCommandGuestExecutor ex(opts({script("pdeath.sh", "echo $$ > " + pids.string() + "\nexec sleep 60").string()}, 120));
        (void)ex.run(j);
        _exit(0);
    }
    const long guest = std::stol(wait_text(pids));
    REQUIRE(guest > 0);
    CHECK(alive(guest));
    kill(driver, SIGKILL);
    int st = 0;
    waitpid(driver, &st, 0);
    CHECK(gone_within(guest, 3000));
}

TEST_CASE("a bare command name is resolved through PATH", "[guest][external]") {
    const fs::path seen = tmp_dir() / "path_seen.txt";
    fs::remove(seen);
    script("bare_guest_cmd.sh", "echo ran > " + seen.string() + "; exit 1");
    const std::string old = std::getenv("PATH") != nullptr ? std::getenv("PATH") : "";
    setenv("PATH", (tmp_dir().string() + ":" + old).c_str(), 1);
    ExternalCommandGuestExecutor ex(opts({"bare_guest_cmd.sh"}));
    const auto r = ex.run(job("bare"));
    setenv("PATH", old.c_str(), 1);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == GuestErrorKind::exit_nonzero);
    CHECK(fs::exists(seen));
}

TEST_CASE("a guest that closes its output does not make the executor spin", "[guest][external]") {
    auto cpu = [] {
        rusage ru{};
        getrusage(RUSAGE_SELF, &ru);
        return ru.ru_utime.tv_sec + ru.ru_stime.tv_sec + 1e-6 * (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec);
    };
    ExternalCommandGuestExecutor ex(opts({script("quiet.sh", "exec >/dev/null 2>&1\nsleep 2\nexit 1").string()}, 30));
    const double before = cpu();
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = ex.run(job("quiet"));
    const double wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == GuestErrorKind::exit_nonzero);
    CHECK(wall > 1.5);
    CHECK(cpu() - before < 0.3);
}

TEST_CASE("an ignored SIGCHLD does not break the executor", "[guest][external]") {
    const auto nums = consecutive_samples(5);
    GuestRun j = job("sigchld");
    j.witness_json = samples_dir() / std::to_string(nums[0]) / "witness.json";
    signal(SIGCHLD, SIG_IGN);
    ExternalCommandGuestExecutor ex(opts({ROLLUP_FAKE_GUEST, kFlag}, 20, "fake"));
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = ex.run(j);
    signal(SIGCHLD, SIG_DFL);
    INFO((r ? std::string() : r.error().message));
    CHECK(r.has_value());
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10));
}

TEST_CASE("resolve_command accepts only executable files", "[guest][external]") {
    const fs::path file = tmp_dir() / "plain.txt";
    std::ofstream(file) << "x";
    chmod(file.c_str(), 0644);
    CHECK(resolve_command(file.string()).empty());
    CHECK(resolve_command(tmp_dir().string()).empty());
    CHECK(resolve_command((tmp_dir() / "nonesuch").string()).empty());
    CHECK(resolve_command("sh").size() > 2);
}

TEST_CASE("the executor parses the steps line from the guest output", "[guest][external]") {
    const auto nums = consecutive_samples(5);
    GuestRun j = job("steps");
    j.witness_json = samples_dir() / std::to_string(nums[0]) / "witness.json";
    std::optional<uint64_t> steps = 7;
    j.steps = &steps;
    auto run_with = [&](const std::string& extra) {
        const fs::path s = script("steps.sh", extra + "\nexec " + ROLLUP_FAKE_GUEST + " \"$@\" " + kFlag);
        ExternalCommandGuestExecutor ex(opts({s.string()}, 20, "fake"));
        return ex.run(j).has_value();
    };
    SECTION("last well-formed line wins") {
        REQUIRE(run_with("echo 'z6m_zisk_guest: steps 5'; echo 'z6m_zisk_guest: steps 462768'"));
        CHECK(steps == 462768);
    }
    SECTION("no line clears the value") {
        REQUIRE(run_with("true"));
        CHECK_FALSE(steps.has_value());
    }
    SECTION("malformed lines are ignored") {
        REQUIRE(run_with("echo 'z6m_zisk_guest: steps 12x'; echo ' z6m_zisk_guest: steps 9'; echo 'z6m_zisk_guest: steps '"));
        CHECK_FALSE(steps.has_value());
    }
}

TEST_CASE("MFBD-derived fake publics equal the witness-JSON ones on every sample", "[guest][fake]") {
    size_t checked = 0;
    for (const auto& e : fs::directory_iterator(samples_dir())) {
        if (!fs::exists(e.path() / "witness.mfbd") || !fs::exists(e.path() / "witness.json")) continue;
        const std::string mfbd = slurp(e.path() / "witness.mfbd");
        const std::span<const uint8_t> raw(reinterpret_cast<const uint8_t*>(mfbd.data()), mfbd.size());
        const auto from_json = derive_fake_publics(slurp(e.path() / "witness.json"), kChiadoChainId);
        const auto from_mfbd = derive_fake_publics_mfbd(raw, kChiadoChainId);
        INFO(e.path().string());
        REQUIRE(from_json);
        REQUIRE(from_mfbd);
        CHECK(encode(*from_mfbd) == encode(*from_json));
        std::string framed(8, '\0');
        for (size_t i = 0; i < 8; ++i) framed[i] = static_cast<char>(static_cast<uint64_t>(mfbd.size()) >> (8 * i));
        framed += mfbd;
        const auto from_framed =
            derive_fake_publics_mfbd({reinterpret_cast<const uint8_t*>(framed.data()), framed.size()}, kChiadoChainId);
        REQUIRE(from_framed);
        CHECK(encode(*from_framed) == encode(*from_json));
        ++checked;
    }
    CHECK(checked > 100);
}

TEST_CASE("a mutilated MFBD is refused by the fake guest", "[guest][fake]") {
    std::string good;
    for (const auto& e : fs::directory_iterator(samples_dir()))
        if (fs::exists(e.path() / "witness.mfbd")) {
            good = slurp(e.path() / "witness.mfbd");
            break;
        }
    REQUIRE(good.size() > 200);
    auto refused = [](const std::string& b) {
        return !derive_fake_publics_mfbd({reinterpret_cast<const uint8_t*>(b.data()), b.size()}, kChiadoChainId);
    };
    CHECK(refused(good.substr(0, 60)));
    std::string bad_offset = good;
    bad_offset[16 + 16 + 3] = static_cast<char>(0x7f);  // blocks section offset far past the end
    CHECK(refused(bad_offset));
    std::string empty_ancestors = good;
    uint32_t anc = 0;
    for (int k = 3; k >= 0; --k) anc = anc << 8 | static_cast<uint8_t>(good[static_cast<size_t>(16 + 24 + k)]);
    empty_ancestors[16 + anc] = static_cast<char>(0xc0);
    CHECK(refused(empty_ancestors));
    std::string garbled = good;
    garbled[0] = 'X';
    CHECK(refused(garbled));
}
